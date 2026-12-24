//! Zero-dependency strict TOML subset parser, OKLCH color math, WCAG/APCA/CVD validator,
//! and zero-relocation `.rodata` Rust emitter (`schema_version = 2`, multi-file).

use crate::check::Severity;
use crate::glossary::{parse_quoted_string, strip_toml_comment};
use crate::sha256::sha256_manifest_files_hex;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::sync::OnceLock;

pub const FAMILY_COUNT: usize = 11;
pub const THEME_COUNT: usize = 24;
pub const SAFETY_CAPSULE_COUNT: usize = 4;
pub const C8_LUT_MAX_ENTRIES: usize = 256;

pub const FAMILY_SLUGS: &[&str] = &[
    "sharbh", "patra", "sandhya", "shunya", "sutra", "aranya", "loha", "yantra", "shulni",
    "prangri", "mandrh",
];

pub const HC_BASELINES: &[&str] = &["hc-dark", "hc-light"];

pub const SAFETY_CAPSULE_VARIANTS: &[&str] = &["dark", "light", "hc-dark", "hc-light"];

pub const POLARITY_THEMES: &[&str] = &[
    "sharbh-dark",
    "sharbh-light",
    "patra-dark",
    "patra-light",
    "sandhya-dark",
    "sandhya-light",
    "shunya-dark",
    "shunya-light",
    "sutra-dark",
    "sutra-light",
    "aranya-dark",
    "aranya-light",
    "loha-dark",
    "loha-light",
    "yantra-dark",
    "yantra-light",
    "shulni-dark",
    "shulni-light",
    "prangri-dark",
    "prangri-light",
    "mandrh-dark",
    "mandrh-light",
    "hc-dark",
    "hc-light",
];

pub const REQUIRED_ANCHORS_OKLCH: &[&str] = &[
    "obsidian-slate",
    "deep-void",
    "forged-rust",
    "molten-amber",
    "luminous-gold",
    "crimson-fury",
    "storm-cobalt",
    "emerald-seal",
    "silver-crescent",
    "muted-ash",
];

pub const REQUIRED_ANCHORS_HEX: &[&str] = &[
    "obsidian-slate-dark",
    "obsidian-slate-light",
    "deep-void-dark",
    "deep-void-light",
    "forged-rust-dark",
    "forged-rust-light",
    "molten-amber-dark",
    "molten-amber-light",
    "luminous-gold-dark",
    "luminous-gold-light",
    "crimson-fury-dark",
    "crimson-fury-light",
    "crimson-fill",
    "storm-cobalt-dark",
    "storm-cobalt-light",
    "emerald-seal-dark",
    "emerald-seal-light",
    "silver-crescent-dark",
    "silver-crescent-light",
    "muted-ash-dark",
    "muted-ash-light",
    "elevated-slate",
    "iron-border",
    "light-elevated",
    "light-border",
    "slate-panel",
    "muted-steel",
    "light-rule",
    "light-steel",
];

const SYNTAX_KEYS: &[&str] = &[
    "keyword",
    "keyword_control",
    "function",
    "function_builtin",
    "type",
    "type_builtin",
    "string",
    "string_escape",
    "number",
    "constant",
    "comment",
    "comment_doc",
    "operator",
    "punctuation",
    "variable",
    "variable_parameter",
    "property",
    "attribute",
    "macro",
    "tag",
];

const CHROME_COLOR_KEYS: &[&str] = &[
    "bg_canvas",
    "bg_recessed",
    "bg_elevated",
    "bg_overlay",
    "bg_hover",
    "bg_selection",
    "fg_primary",
    "fg_secondary",
    "fg_muted",
    "fg_inverse",
    "fg_disabled",
    "border_subtle",
    "border_default",
    "focus_ring",
    "focus_ring_outer",
    "accent_primary",
    "accent_on_primary",
    "status_pass",
    "status_warn",
    "status_fail",
    "status_info",
    "mermaid_bg",
    "mermaid_fg",
    "mermaid_edge",
    "mermaid_accent",
];

const CHROME_ALPHA_KEYS: &[&str] = &["bg_hover_alpha", "bg_selection_alpha"];

const SAFETY_COLOR_KEYS: &[&str] = &[
    "outer_halo",
    "cedar_bg",
    "cedar_fg",
    "cedar_border",
    "cedar_non_reversible",
    "cedar_deny",
    "cedar_allow",
    "tainted_bg",
    "tainted_fg",
    "tainted_border",
    "tier1_bg",
    "tier1_fg",
    "tier1_border",
    "tier2_bg",
    "tier2_fg",
    "tier2_border",
    "tier3_bg",
    "tier3_fg",
    "tier3_border",
    "egress_bg",
    "egress_fg",
    "egress_border",
    "breaker_bg",
    "breaker_fg",
    "breaker_border",
    "punycode_bg",
    "punycode_fg",
    "punycode_border",
    "toolgate_bg",
    "toolgate_fg",
    "toolgate_border",
    "tv_readonly_bg",
    "tv_readonly_fg",
    "tv_readonly_border",
    "focus_ring_fg",
    "focus_ring_border",
];

const DIFF_COLOR_KEYS: &[&str] = &[
    "add_bg",
    "add_fg",
    "add_word_bg",
    "add_gutter",
    "del_bg",
    "del_fg",
    "del_word_bg",
    "del_gutter",
    "change_bg",
    "change_fg",
    "change_word_bg",
    "change_gutter",
    "conflict_bg",
    "conflict_fg",
    "conflict_word_bg",
    "conflict_gutter",
    "hunk_bg",
    "hunk_fg",
];

const DIFF_ALPHA_KEYS: &[&str] = &[
    "add_bg_alpha",
    "add_word_bg_alpha",
    "del_bg_alpha",
    "del_word_bg_alpha",
    "change_bg_alpha",
    "change_word_bg_alpha",
    "conflict_bg_alpha",
    "conflict_word_bg_alpha",
    "hunk_bg_alpha",
];

const ANSI_COLOR_KEYS: &[&str] = &[
    "color_0",
    "color_1",
    "color_2",
    "color_3",
    "color_4",
    "color_5",
    "color_6",
    "color_7",
    "color_8",
    "color_9",
    "color_10",
    "color_11",
    "color_12",
    "color_13",
    "color_14",
    "color_15",
    "terminal_bg",
    "terminal_fg",
    "cursor_bg",
    "cursor_fg",
    "selection_bg",
];

const ANSI_ROLE_KEYS: &[&str] = &[
    "role_pass",
    "role_warn",
    "role_fail",
    "role_info",
    "role_accent",
    "role_muted",
    "role_tainted",
    "role_diff_add",
    "role_diff_del",
    "role_diff_change",
    "role_hunk",
    "role_selection",
];

const CVD_OVERRIDE_KEYS: &[&str] = &[
    "status_pass",
    "status_warn",
    "status_fail",
    "status_info",
    "diff_add_fg",
    "diff_del_fg",
    "diff_change_fg",
    "diff_add_gutter",
    "diff_del_gutter",
    "diff_change_gutter",
    "diff_add_bg",
];

const XTERM_CUBE: [u8; 6] = [0, 95, 135, 175, 215, 255];

const MACHADO_PROTAN: [[f64; 3]; 3] = [
    [0.152_286, 1.052_583, -0.204_868],
    [0.114_503, 0.786_281, 0.099_216],
    [-0.003_882, -0.048_116, 1.051_998],
];

const MACHADO_DEUTAN: [[f64; 3]; 3] = [
    [0.367_322, 0.860_646, -0.227_968],
    [0.280_085, 0.672_501, 0.047_413],
    [-0.011_820, 0.042_940, 0.968_881],
];

const MACHADO_TRITAN: [[f64; 3]; 3] = [
    [1.255_528, -0.076_749, -0.178_779],
    [-0.078_411, 0.930_809, 0.147_602],
    [0.004_733, 0.691_367, 0.303_900],
];

const MIN_CAMOUFLAGE_DELTA_E_OK: f64 = 0.08;
const MIN_CANVAS_PAIRWISE_DELTA_E_OK: f64 = 0.020;
const MIN_DIFF_CANVAS_DELTA_E_OK: f64 = 0.035;
const MIN_DIFF_ELEVATED_DELTA_E_OK: f64 = 0.025;
const MIN_DIFF_WORD_DELTA_E_OK: f64 = 0.035;

fn min_all_delta_e_ok(a: Rgb8, b: Rgb8) -> f64 {
    delta_e_ok(a, b)
        .min(cvd_delta_e_ok(a, b, CvdKind::Protan))
        .min(cvd_delta_e_ok(a, b, CvdKind::Deutan))
        .min(cvd_delta_e_ok(a, b, CvdKind::Tritan))
}

/// Checks blended diff line/word background separation for the given theme slugs (`TOKEN_DIFF_WASHOUT`).
pub fn audit_diff_washout(tokens: &BrandTokens, slugs: &[&str]) -> Vec<TokenDiagnostic> {
    let mut diags = Vec::new();
    for slug in slugs {
        let Some(t) = tokens.themes.get(*slug) else {
            continue;
        };
        let (Some(bg_c), Some(bg_e)) = (t.chrome.get("bg_canvas"), t.chrome.get("bg_elevated"))
        else {
            continue;
        };
        let bg_c_565 = quantize_rgb565(bg_c.rgb);
        let bg_e_565 = quantize_rgb565(bg_e.rgb);
        let eff_add_bg = t
            .cvd_overrides
            .get("diff_add_bg")
            .or_else(|| t.diff.get("add_bg"));
        type WashoutEntry<'a> = (&'a str, Option<&'a ResolvedColor>, &'a str, Option<&'a ResolvedColor>, &'a str);
        let checks: [WashoutEntry<'_>; 4] = [
            (
                "diff.add_bg",
                t.diff.get("add_bg"),
                "add_bg_alpha",
                t.diff.get("add_word_bg"),
                "add_word_bg_alpha",
            ),
            (
                "diff.del_bg",
                t.diff.get("del_bg"),
                "del_bg_alpha",
                t.diff.get("del_word_bg"),
                "del_word_bg_alpha",
            ),
            (
                "diff.change_bg",
                t.diff.get("change_bg"),
                "change_bg_alpha",
                t.diff.get("change_word_bg"),
                "change_word_bg_alpha",
            ),
            (
                "cvd_overrides.diff_add_bg",
                eff_add_bg,
                "add_bg_alpha",
                None,
                "",
            ),
        ];
        for (name, bg_opt, alpha_k, word_opt, word_alpha_k) in checks {
            let (Some(dbg), Some(alpha)) = (bg_opt, t.diff_alpha.get(alpha_k)) else {
                continue;
            };
            let bc = blend_srgb(dbg.rgb, *alpha, bg_c.rgb);
            let be = blend_srgb(dbg.rgb, *alpha, bg_e.rgb);
            let bc_565 = quantize_rgb565(bc);
            let be_565 = quantize_rgb565(be);
            let de_c = min_all_delta_e_ok(bc, bg_c.rgb);
            let de_c_565 = min_all_delta_e_ok(bc_565, bg_c_565);
            let de_e = min_all_delta_e_ok(be, bg_e.rgb);
            let de_e_565 = min_all_delta_e_ok(be_565, bg_e_565);
            if de_c + 1e-6 < MIN_DIFF_CANVAS_DELTA_E_OK {
                diags.push(TokenDiagnostic {
                    file: dbg.file.clone(),
                    line: dbg.line,
                    severity: Severity::Error,
                    code: "TOKEN_DIFF_WASHOUT",
                    message: format!(
                        "theme={slug} {name} sRGB8 vs bg_canvas min_cvd_de={de_c:.4} < {MIN_DIFF_CANVAS_DELTA_E_OK:.3}"
                    ),
                });
            }
            if de_c_565 + 1e-6 < MIN_DIFF_CANVAS_DELTA_E_OK {
                diags.push(TokenDiagnostic {
                    file: dbg.file.clone(),
                    line: dbg.line,
                    severity: Severity::Error,
                    code: "TOKEN_DIFF_WASHOUT",
                    message: format!(
                        "theme={slug} {name} RGB565 vs bg_canvas min_cvd_de={de_c_565:.4} < {MIN_DIFF_CANVAS_DELTA_E_OK:.3}"
                    ),
                });
            }
            if de_e + 1e-6 < MIN_DIFF_ELEVATED_DELTA_E_OK {
                diags.push(TokenDiagnostic {
                    file: dbg.file.clone(),
                    line: dbg.line,
                    severity: Severity::Error,
                    code: "TOKEN_DIFF_WASHOUT",
                    message: format!(
                        "theme={slug} {name} sRGB8 vs bg_elevated min_cvd_de={de_e:.4} < {MIN_DIFF_ELEVATED_DELTA_E_OK:.3}"
                    ),
                });
            }
            if de_e_565 + 1e-6 < MIN_DIFF_ELEVATED_DELTA_E_OK {
                diags.push(TokenDiagnostic {
                    file: dbg.file.clone(),
                    line: dbg.line,
                    severity: Severity::Error,
                    code: "TOKEN_DIFF_WASHOUT",
                    message: format!(
                        "theme={slug} {name} RGB565 vs bg_elevated min_cvd_de={de_e_565:.4} < {MIN_DIFF_ELEVATED_DELTA_E_OK:.3}"
                    ),
                });
            }
            if let (Some(wbg), Some(walpha)) = (word_opt, t.diff_alpha.get(word_alpha_k)) {
                let wc = blend_srgb(wbg.rgb, *walpha, bg_c.rgb);
                let de_w = min_all_delta_e_ok(wc, bc);
                if de_w + 1e-6 < MIN_DIFF_WORD_DELTA_E_OK {
                    diags.push(TokenDiagnostic {
                        file: wbg.file.clone(),
                        line: wbg.line,
                        severity: Severity::Error,
                        code: "TOKEN_DIFF_WASHOUT",
                        message: format!(
                            "theme={slug} {name} word_bg vs line_bg min_cvd_de={de_w:.4} < {MIN_DIFF_WORD_DELTA_E_OK:.3}"
                        ),
                    });
                }
            }
        }
    }

    diags
}

/// Checks `accent_primary` vs `status_warn` and `status_warn` vs `safety.cedar_border` (`TOKEN_ACCENT_WARN_COLLISION`).
pub fn audit_accent_warn_collision(tokens: &BrandTokens, slugs: &[&str]) -> Vec<TokenDiagnostic> {
    let mut diags = Vec::new();
    for slug in slugs {
        let Some(t) = tokens.themes.get(*slug) else {
            continue;
        };
        let (Some(acc), Some(warn)) = (t.chrome.get("accent_primary"), t.chrome.get("status_warn"))
        else {
            continue;
        };
        let de_aw = min_all_delta_e_ok(acc.rgb, warn.rgb);
        if de_aw + 1e-6 < MIN_CAMOUFLAGE_DELTA_E_OK {
            diags.push(TokenDiagnostic {
                file: warn.file.clone(),
                line: warn.line,
                severity: Severity::Error,
                code: "TOKEN_ACCENT_WARN_COLLISION",
                message: format!(
                    "theme={slug} (accent_primary, status_warn) min_cvd_de={de_aw:.4} < {MIN_CAMOUFLAGE_DELTA_E_OK:.2}"
                ),
            });
        }
        if let Some(cedar_br) = t.safety.get("cedar_border") {
            let de_wc = min_all_delta_e_ok(warn.rgb, cedar_br.rgb);
            if de_wc + 1e-6 < MIN_CAMOUFLAGE_DELTA_E_OK {
                diags.push(TokenDiagnostic {
                    file: warn.file.clone(),
                    line: warn.line,
                    severity: Severity::Error,
                    code: "TOKEN_ACCENT_WARN_COLLISION",
                    message: format!(
                        "theme={slug} (status_warn, safety.cedar_border) min_cvd_de={de_wc:.4} < {MIN_CAMOUFLAGE_DELTA_E_OK:.2}"
                    ),
                });
            }
        }
    }

    diags
}

static XTERM_OKLAB_CACHE: OnceLock<[(f64, f64, f64); 240]> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenError {
    pub file: String,
    pub line: usize,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenDiagnostic {
    pub file: String,
    pub line: usize,
    pub severity: Severity,
    pub code: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CvdKind {
    Protan,
    Deutan,
    Tritan,
}

#[derive(Debug, Clone)]
enum TomlVal {
    Str(String, usize),
    Int(i64, usize),
    Float(f64, usize),
    Bool(bool, usize),
    Float3([f64; 3], usize),
    StrArray(Vec<String>, usize),
}

impl TomlVal {
    fn line(&self) -> usize {
        match self {
            Self::Str(_, l)
            | Self::Int(_, l)
            | Self::Float(_, l)
            | Self::Bool(_, l)
            | Self::Float3(_, l)
            | Self::StrArray(_, l) => *l,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb8 {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb8 {
    pub fn to_hex(self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    pub fn to_array_tuple(self) -> (u8, u8, u8) {
        (self.r, self.g, self.b)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedColor {
    pub rgb: Rgb8,
    pub oklch: [f64; 3],
    pub file: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FamilySpec {
    pub slug: String,
    pub dark: String,
    pub light: String,
    pub subtitle: String,
    pub syntax_strategy: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SafetyCapsuleResolved {
    pub variant: String,
    pub safety_locked: bool,
    pub modal_scrim_min_alpha: u8,
    pub outer_halo_px: u8,
    pub colors: BTreeMap<String, ResolvedColor>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FloorSpec {
    pub contrast_floor: f64,
    pub graphics_floor: f64,
    pub disabled_floor: f64,
    pub focus_ring_floor: f64,
    pub ink_max_l: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ThemeResolved {
    pub slug: String,
    pub source_file: String,
    pub polarity: String,
    pub family: Option<String>,
    pub capsule_variant: String,
    pub contrast_floor: f64,
    pub graphics_floor: f64,
    pub disabled_floor: f64,
    pub focus_ring_floor: f64,
    pub ink_max_l: f64,
    pub true_black_canvas: bool,
    pub safety_locked: bool,
    pub modal_scrim_min_alpha: u8,
    pub outer_halo_px: u8,
    pub chrome: BTreeMap<String, ResolvedColor>,
    pub chrome_alpha: BTreeMap<String, f64>,
    pub safety: BTreeMap<String, ResolvedColor>,
    pub diff: BTreeMap<String, ResolvedColor>,
    pub diff_alpha: BTreeMap<String, f64>,
    pub ansi: BTreeMap<String, ResolvedColor>,
    pub ansi_roles: BTreeMap<String, i64>,
    pub syntax: BTreeMap<String, ResolvedColor>,
    pub cvd_overrides: BTreeMap<String, ResolvedColor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontProfile {
    pub slug: String,
    pub source: String,
    pub spdx: Option<String>,
    pub ui_family: String,
    pub mono_family: String,
    pub sans_stack: Vec<String>,
    pub mono_stack: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BrandTokens {
    pub schema_version: i64,
    pub schema_sha256: String,
    pub default_family: String,
    pub default_theme: String,
    pub system_resolver: String,
    pub cvd_preset_alias: String,
    pub brand_register_mode: Option<String>,
    pub family_slugs: Vec<String>,
    pub hc_baselines: Vec<String>,
    pub families: BTreeMap<String, FamilySpec>,
    pub aliases: BTreeMap<String, String>,
    pub deprecated_aliases: BTreeMap<String, String>,
    pub polarity_themes: Vec<String>,
    pub anchors_oklch: BTreeMap<String, ([f64; 3], usize)>,
    pub anchors_hex: BTreeMap<String, (Rgb8, usize)>,
    pub ramps: BTreeMap<String, BTreeMap<String, ([f64; 3], usize)>>,
    pub safety_capsules: BTreeMap<String, SafetyCapsuleResolved>,
    pub themes: BTreeMap<String, ThemeResolved>,
    pub min_delta_e_ok: f64,
    pub font_profiles: BTreeMap<String, FontProfile>,
    pub spacing_unit_px: i64,
    pub radius_sm_px: i64,
    pub radius_md_px: i64,
    pub radius_lg_px: i64,
    pub reduced_motion_ms: i64,
    pub transition_fast_ms: i64,
    pub transition_normal_ms: i64,
    pub max_flash_hz: i64,
    pub diagnostics: Vec<TokenDiagnostic>,
}

// ---------- Deterministic f64 Color Math ----------

pub fn oklch_to_oklab(l: f64, c: f64, h_deg: f64) -> (f64, f64, f64) {
    let h_rad = h_deg.to_radians();
    (l, c * h_rad.cos(), c * h_rad.sin())
}

pub fn oklab_to_linear_srgb(l: f64, a: f64, b: f64) -> (f64, f64, f64) {
    let l_ = l + 0.396_337_777_4 * a + 0.215_803_757_3 * b;
    let m_ = l - 0.105_561_345_8 * a - 0.063_854_172_8 * b;
    let s_ = l - 0.089_484_177_5 * a - 1.291_485_548_0 * b;

    let ll = l_ * l_ * l_;
    let mm = m_ * m_ * m_;
    let ss = s_ * s_ * s_;

    (
        4.076_741_662_1 * ll - 3.307_711_591_3 * mm + 0.230_969_929_2 * ss,
        -1.268_438_004_6 * ll + 2.609_757_401_1 * mm - 0.341_319_396_5 * ss,
        -0.004_196_086_3 * ll - 0.703_418_614_7 * mm + 1.707_614_701_0 * ss,
    )
}

pub fn linear_srgb_to_oklab(r: f64, g: f64, b: f64) -> (f64, f64, f64) {
    let l = 0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b;
    let m = 0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b;
    let s = 0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b;

    let l_ = l.cbrt();
    let m_ = m.cbrt();
    let s_ = s.cbrt();

    (
        0.210_454_255_3 * l_ + 0.793_617_785_0 * m_ - 0.004_072_046_8 * s_,
        1.977_998_495_1 * l_ - 2.428_592_205_0 * m_ + 0.450_593_709_9 * s_,
        0.025_904_037_1 * l_ + 0.782_771_766_2 * m_ - 0.808_675_766_0 * s_,
    )
}

pub fn rgb8_to_oklab(rgb: Rgb8) -> (f64, f64, f64) {
    linear_srgb_to_oklab(
        srgb_to_linear_wcag(f64::from(rgb.r) / 255.0),
        srgb_to_linear_wcag(f64::from(rgb.g) / 255.0),
        srgb_to_linear_wcag(f64::from(rgb.b) / 255.0),
    )
}

pub fn delta_e_ok(a: Rgb8, b: Rgb8) -> f64 {
    let (l1, a1, b1) = rgb8_to_oklab(a);
    let (l2, a2, b2) = rgb8_to_oklab(b);
    let dl = l1 - l2;
    let da = a1 - a2;
    let db = b1 - b2;
    (dl * dl + da * da + db * db).sqrt()
}

pub fn rgb8_to_oklch(rgb: Rgb8) -> [f64; 3] {
    let (l, a, bb) = rgb8_to_oklab(rgb);
    let c = (a * a + bb * bb).sqrt();
    let mut h = bb.atan2(a).to_degrees();
    if h < 0.0 {
        h += 360.0;
    }
    [l, c, h]
}

fn linear_to_srgb_iec(c: f64) -> f64 {
    if c <= 0.003_130_8 {
        12.92 * c
    } else {
        1.055 * c.powf(1.0 / 2.4) - 0.055
    }
}

fn srgb_to_linear_wcag(c: f64) -> f64 {
    if c <= 0.040_45 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

fn round_half_away_u8(x: f64) -> u8 {
    let scaled = if x >= 0.0 {
        (x * 255.0 + 0.5).floor()
    } else {
        (x * 255.0 - 0.5).ceil()
    };
    if scaled <= 0.0 {
        0
    } else if scaled >= 255.0 {
        255
    } else {
        scaled as u8
    }
}

fn in_linear_gamut(rgb: (f64, f64, f64)) -> bool {
    (0.0..=1.0).contains(&rgb.0) && (0.0..=1.0).contains(&rgb.1) && (0.0..=1.0).contains(&rgb.2)
}

pub fn clamp_chroma_to_srgb(l: f64, c: f64, h_deg: f64) -> Rgb8 {
    if l <= 0.0 {
        return Rgb8 { r: 0, g: 0, b: 0 };
    }
    if l >= 1.0 {
        return Rgb8 {
            r: 255,
            g: 255,
            b: 255,
        };
    }
    let direct = {
        let (ll, a, b) = oklch_to_oklab(l, c, h_deg);
        oklab_to_linear_srgb(ll, a, b)
    };
    let linear = if in_linear_gamut(direct) {
        direct
    } else {
        let mut lo = 0.0_f64;
        let mut hi = c.max(0.0);
        for _ in 0..32 {
            let mid = (lo + hi) * 0.5;
            let (ll, a, b) = oklch_to_oklab(l, mid, h_deg);
            if in_linear_gamut(oklab_to_linear_srgb(ll, a, b)) {
                lo = mid;
            } else {
                hi = mid;
            }
            if hi - lo <= 1e-4 {
                break;
            }
        }
        let (ll, a, b) = oklch_to_oklab(l, lo, h_deg);
        oklab_to_linear_srgb(ll, a, b)
    };

    Rgb8 {
        r: round_half_away_u8(linear_to_srgb_iec(linear.0.clamp(0.0, 1.0))),
        g: round_half_away_u8(linear_to_srgb_iec(linear.1.clamp(0.0, 1.0))),
        b: round_half_away_u8(linear_to_srgb_iec(linear.2.clamp(0.0, 1.0))),
    }
}

pub fn blend_srgb(fg: Rgb8, alpha: f64, bg: Rgb8) -> Rgb8 {
    let a = alpha.clamp(0.0, 1.0);
    let blend = |f: u8, b: u8| -> u8 {
        let v = f64::from(f) * a + f64::from(b) * (1.0 - a);
        (v + 0.5).floor().clamp(0.0, 255.0) as u8
    };
    Rgb8 {
        r: blend(fg.r, bg.r),
        g: blend(fg.g, bg.g),
        b: blend(fg.b, bg.b),
    }
}

/// Composites `fg` over `bg` at opacity `alpha` in linear-light sRGB space.
pub fn blend_linear_srgb(fg: Rgb8, alpha: f64, bg: Rgb8) -> Rgb8 {
    let a = alpha.clamp(0.0, 1.0);
    let blend = |f: u8, b: u8| -> u8 {
        let fl = srgb_to_linear_wcag(f64::from(f) / 255.0);
        let bl = srgb_to_linear_wcag(f64::from(b) / 255.0);
        let lin = (fl * a + bl * (1.0 - a)).clamp(0.0, 1.0);
        round_half_away_u8(linear_to_srgb_iec(lin))
    };
    Rgb8 {
        r: blend(fg.r, bg.r),
        g: blend(fg.g, bg.g),
        b: blend(fg.b, bg.b),
    }
}

/// Zone-1 scrim minimum alpha threshold above which values snap to opaque `1.0`.
pub const ZONE1_SCRIM_OPAQUE_SNAP: f64 = 0.92;

/// Solves the minimum linear-light scrim opacity `alpha` against `#000000` and `#FFFFFF`.
pub fn solve_scrim_alpha_min(fg: Rgb8, scrim: Rgb8, contrast_floor: f64) -> f64 {
    const BLACK: Rgb8 = Rgb8 { r: 0, g: 0, b: 0 };
    const WHITE: Rgb8 = Rgb8 {
        r: 255,
        g: 255,
        b: 255,
    };
    let passes = |a: f64| -> bool {
        contrast_ratio(fg, blend_linear_srgb(scrim, a, BLACK)) >= contrast_floor
            && contrast_ratio(fg, blend_linear_srgb(scrim, a, WHITE)) >= contrast_floor
    };
    if !passes(1.0) {
        return 1.0;
    }
    if passes(0.0) {
        return 0.0;
    }
    let mut lo = 0.0_f64;
    let mut hi = 1.0_f64;
    for _ in 0..24 {
        let mid = 0.5 * (lo + hi);
        if passes(mid) {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    let rounded = (hi * 100.0).ceil().clamp(0.0, 100.0) / 100.0;
    if rounded >= ZONE1_SCRIM_OPAQUE_SNAP {
        1.0
    } else {
        rounded
    }
}

pub fn relative_luminance(rgb: Rgb8) -> f64 {
    let r = srgb_to_linear_wcag(f64::from(rgb.r) / 255.0);
    let g = srgb_to_linear_wcag(f64::from(rgb.g) / 255.0);
    let b = srgb_to_linear_wcag(f64::from(rgb.b) / 255.0);
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

pub fn contrast_ratio(a: Rgb8, b: Rgb8) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Minimum APCA-W3 `|Lc|` threshold for UI chrome and muted labels.
pub const APCA_LC_UI_MIN: f64 = 45.0;

/// Minimum APCA-W3 `|Lc|` threshold for fluent body text.
pub const APCA_LC_BODY_MIN: f64 = 60.0;

/// Minimum APCA-W3 `|Lc|` threshold for code and primary UI text.
pub const APCA_LC_CODE_MIN: f64 = 75.0;

/// Minimum APCA-W3 `|Lc|` threshold for high-contrast primary text.
pub const APCA_LC_HC_MIN: f64 = 90.0;

const APCA_MAIN_TRC: f64 = 2.4;
const APCA_S_RCO: f64 = 0.2126729;
const APCA_S_GCO: f64 = 0.7151522;
const APCA_S_BCO: f64 = 0.0721750;
const APCA_BLK_THRS: f64 = 0.022;
const APCA_BLK_CLMP: f64 = 1.414;
const APCA_DELTA_Y_MIN: f64 = 0.0005;
const APCA_NORM_BG: f64 = 0.56;
const APCA_NORM_TXT: f64 = 0.57;
const APCA_REV_BG: f64 = 0.65;
const APCA_REV_TXT: f64 = 0.62;
const APCA_SCALE_BOW: f64 = 1.14;
const APCA_SCALE_WOB: f64 = 1.14;
const APCA_LO_BOW_OFFSET: f64 = 0.027;
const APCA_LO_WOB_OFFSET: f64 = 0.027;
const APCA_LO_CLIP: f64 = 0.1;

fn apca_luminance(rgb: Rgb8) -> f64 {
    let y = APCA_S_RCO * (f64::from(rgb.r) / 255.0).powf(APCA_MAIN_TRC)
        + APCA_S_GCO * (f64::from(rgb.g) / 255.0).powf(APCA_MAIN_TRC)
        + APCA_S_BCO * (f64::from(rgb.b) / 255.0).powf(APCA_MAIN_TRC);
    if y > APCA_BLK_THRS {
        y
    } else {
        y + (APCA_BLK_THRS - y).powf(APCA_BLK_CLMP)
    }
}

/// Computes signed W3C APCA-W3 (0.0.98G-4g) lightness contrast `Lc` in `[-108.0, 106.0]`.
///
/// Positive values indicate dark text on a light background.
/// Negative values indicate light text on a dark background.
pub fn apca_lc(text: Rgb8, bg: Rgb8) -> f64 {
    let y_txt = apca_luminance(text);
    let y_bg = apca_luminance(bg);
    if (y_bg - y_txt).abs() < APCA_DELTA_Y_MIN {
        return 0.0;
    }
    if y_bg > y_txt {
        let sapc = (y_bg.powf(APCA_NORM_BG) - y_txt.powf(APCA_NORM_TXT)) * APCA_SCALE_BOW;
        if sapc < APCA_LO_CLIP {
            0.0
        } else {
            (sapc - APCA_LO_BOW_OFFSET) * 100.0
        }
    } else {
        let sapc = (y_bg.powf(APCA_REV_BG) - y_txt.powf(APCA_REV_TXT)) * APCA_SCALE_WOB;
        if sapc > -APCA_LO_CLIP {
            0.0
        } else {
            (sapc + APCA_LO_WOB_OFFSET) * 100.0
        }
    }
}

/// Computes absolute W3C APCA-W3 (0.0.98G-4g) lightness contrast `|Lc|`.
pub fn apca_lc_abs(text: Rgb8, bg: Rgb8) -> f64 {
    apca_lc(text, bg).abs()
}

pub fn suggest_oklch_l_shift(fg_oklch: [f64; 3], bg: Rgb8, required: f64) -> Option<f64> {
    let base_l = fg_oklch[0];
    let c = fg_oklch[1];
    let h = fg_oklch[2];
    let bg_lum = relative_luminance(bg);

    let search_dir = |go_lighter: bool| -> Option<f64> {
        let mut lo = base_l;
        let mut hi = if go_lighter { 1.0 } else { 0.0 };
        let end_rgb = clamp_chroma_to_srgb(hi, c, h);
        if contrast_ratio(end_rgb, bg) < required {
            return None;
        }
        for _ in 0..24 {
            let mid = (lo + hi) * 0.5;
            if contrast_ratio(clamp_chroma_to_srgb(mid, c, h), bg) >= required {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        Some(hi - base_l)
    };

    if bg_lum < 0.5 {
        search_dir(true).or_else(|| search_dir(false))
    } else {
        search_dir(false).or_else(|| search_dir(true))
    }
}

pub fn simulate_cvd_machado(rgb: Rgb8, kind: CvdKind) -> (f64, f64, f64) {
    let m = match kind {
        CvdKind::Protan => MACHADO_PROTAN,
        CvdKind::Deutan => MACHADO_DEUTAN,
        CvdKind::Tritan => MACHADO_TRITAN,
    };
    let r = srgb_to_linear_wcag(f64::from(rgb.r) / 255.0);
    let g = srgb_to_linear_wcag(f64::from(rgb.g) / 255.0);
    let b = srgb_to_linear_wcag(f64::from(rgb.b) / 255.0);
    let sr = (m[0][0] * r + m[0][1] * g + m[0][2] * b).clamp(0.0, 1.0);
    let sg = (m[1][0] * r + m[1][1] * g + m[1][2] * b).clamp(0.0, 1.0);
    let sb = (m[2][0] * r + m[2][1] * g + m[2][2] * b).clamp(0.0, 1.0);
    linear_srgb_to_oklab(sr, sg, sb)
}

pub fn cvd_delta_e_ok(a: Rgb8, b: Rgb8, kind: CvdKind) -> f64 {
    let (l1, a1, b1) = simulate_cvd_machado(a, kind);
    let (l2, a2, b2) = simulate_cvd_machado(b, kind);
    let dl = l1 - l2;
    let da = a1 - a2;
    let db = b1 - b2;
    (dl * dl + da * da + db * db).sqrt()
}

pub fn xterm256_rgb(idx: u8) -> Rgb8 {
    if idx < 16 {
        return Rgb8 { r: 0, g: 0, b: 0 };
    }
    if idx <= 231 {
        let n = (idx - 16) as usize;
        let r = XTERM_CUBE[n / 36];
        let g = XTERM_CUBE[(n / 6) % 6];
        let b = XTERM_CUBE[n % 6];
        return Rgb8 { r, g, b };
    }
    let v = 8 + 10 * (idx - 232);
    Rgb8 { r: v, g: v, b: v }
}

fn xterm_oklab_table() -> &'static [(f64, f64, f64); 240] {
    XTERM_OKLAB_CACHE.get_or_init(|| {
        let mut table = [(0.0, 0.0, 0.0); 240];
        for (offset, slot) in table.iter_mut().enumerate() {
            let idx = (offset + 16) as u8;
            *slot = rgb8_to_oklab(xterm256_rgb(idx));
        }
        table
    })
}

pub fn quantize_ansi256(rgb: Rgb8) -> u8 {
    let target = rgb8_to_oklab(rgb);
    let table = xterm_oklab_table();
    let mut best_idx = 16u8;
    let mut best_dist = f64::INFINITY;
    for (offset, lab) in table.iter().enumerate() {
        let dl = target.0 - lab.0;
        let da = target.1 - lab.1;
        let db = target.2 - lab.2;
        let d2 = dl * dl + da * da + db * db;
        if d2 < best_dist {
            best_dist = d2;
            best_idx = (offset + 16) as u8;
        }
    }
    best_idx
}

/// Packs an 8-bit RGB triple into RGB565 via hardware bit-shift, matching `sbc_pack_rgb565`.
pub const fn pack_rgb565(rgb: Rgb8) -> u16 {
    ((rgb.r as u16 >> 3) << 11) | ((rgb.g as u16 >> 2) << 5) | (rgb.b as u16 >> 3)
}

/// Unpacks an RGB565 pixel back to 8-bit sRGB using bit replication.
pub const fn unpack_rgb565(packed: u16) -> Rgb8 {
    let r5 = ((packed >> 11) & 0x1f) as u8;
    let g6 = ((packed >> 5) & 0x3f) as u8;
    let b5 = (packed & 0x1f) as u8;
    Rgb8 {
        r: (r5 << 3) | (r5 >> 2),
        g: (g6 << 2) | (g6 >> 4),
        b: (b5 << 3) | (b5 >> 2),
    }
}

/// Round-trips an 8-bit sRGB color through RGB565 quantization.
pub const fn quantize_rgb565(rgb: Rgb8) -> Rgb8 {
    unpack_rgb565(pack_rgb565(rgb))
}

/// Quantizes `rgb` to RGB565 and steps down clipped channels until OKLCH `L <= ink_max_l`.
pub fn quantize_rgb565_with_ink_cap(rgb: Rgb8, ink_max_l: f64) -> Rgb8 {
    let mut r5 = rgb.r >> 3;
    let mut g6 = rgb.g >> 2;
    let mut b5 = rgb.b >> 3;
    loop {
        let packed = ((r5 as u16) << 11) | ((g6 as u16) << 5) | (b5 as u16);
        let cand = unpack_rgb565(packed);
        if rgb8_to_oklch(cand)[0] <= ink_max_l + 1e-4 {
            return cand;
        }
        let prev = (r5, g6, b5);
        if r5 == 31 {
            r5 -= 1;
        }
        if g6 == 63 {
            g6 -= 1;
        }
        if b5 == 31 {
            b5 -= 1;
        }
        if (r5, g6, b5) == prev {
            if g6 > 0 {
                g6 -= 1;
            } else if r5 > 0 {
                r5 -= 1;
            } else if b5 > 0 {
                b5 -= 1;
            } else {
                return cand;
            }
        }
    }
}

/// 256-entry `DRM_FORMAT_C8` lookup table materialized for one theme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct C8ThemeLut {
    pub slug: String,
    pub entries: Vec<Rgb8>,
}

impl C8ThemeLut {
    pub fn index_of(&self, rgb: Rgb8) -> Option<u8> {
        self.entries
            .iter()
            .position(|entry| *entry == rgb)
            .and_then(|idx| u8::try_from(idx).ok())
    }
}

/// Report returned by `audit_sbc_quantized_tokens` (`G13`).
#[derive(Debug, Clone)]
pub struct SbcQuantReport {
    pub theme_count: usize,
    pub max_c8_lut_entries: usize,
    pub rgb565_diagnostics: Vec<TokenDiagnostic>,
    pub c8_diagnostics: Vec<TokenDiagnostic>,
}

fn collect_theme_blended_surfaces(theme: &ThemeResolved) -> Vec<(String, Rgb8)> {
    let mut surfaces = Vec::new();
    let Some(bg_canvas) = theme.chrome.get("bg_canvas") else {
        return surfaces;
    };
    if let (Some(hover), Some(alpha)) = (
        theme.chrome.get("bg_hover"),
        theme.chrome_alpha.get("bg_hover_alpha"),
    ) {
        surfaces.push((
            "blend(bg_hover,bg_canvas)".to_owned(),
            blend_srgb(hover.rgb, *alpha, bg_canvas.rgb),
        ));
    }
    if let (Some(sel), Some(alpha)) = (
        theme.chrome.get("bg_selection"),
        theme.chrome_alpha.get("bg_selection_alpha"),
    ) {
        surfaces.push((
            "blend(bg_selection,bg_canvas)".to_owned(),
            blend_srgb(sel.rgb, *alpha, bg_canvas.rgb),
        ));
    }
    for prefix in ["add", "del", "change", "conflict", "hunk"] {
        let bg_key = format!("{prefix}_bg");
        let alpha_key = format!("{prefix}_bg_alpha");
        if let (Some(dbg), Some(alpha)) =
            (theme.diff.get(&bg_key), theme.diff_alpha.get(&alpha_key))
        {
            surfaces.push((
                format!("blend({bg_key})"),
                blend_srgb(dbg.rgb, *alpha, bg_canvas.rgb),
            ));
        }
        let wbg_key = format!("{prefix}_word_bg");
        let wa_key = format!("{prefix}_word_bg_alpha");
        if let (Some(wbg), Some(alpha)) = (theme.diff.get(&wbg_key), theme.diff_alpha.get(&wa_key))
        {
            surfaces.push((
                format!("blend({wbg_key})"),
                blend_srgb(wbg.rgb, *alpha, bg_canvas.rgb),
            ));
        }
    }
    surfaces
}

/// Builds a deterministic 256-entry `DRM_FORMAT_C8` LUT for one theme with `bg_canvas` at slot `0`.
pub fn build_c8_theme_lut(theme: &ThemeResolved) -> Result<C8ThemeLut, String> {
    let mut entries = Vec::new();
    let mut seen: BTreeSet<(u8, u8, u8)> = BTreeSet::new();
    if let Some(bg_canvas) = theme.chrome.get("bg_canvas") {
        entries.push(bg_canvas.rgb);
        seen.insert(bg_canvas.rgb.to_array_tuple());
    }
    let mut unique: BTreeSet<(u8, u8, u8)> = BTreeSet::new();
    for map in [
        &theme.chrome,
        &theme.safety,
        &theme.diff,
        &theme.ansi,
        &theme.syntax,
        &theme.cvd_overrides,
    ] {
        for col in map.values() {
            unique.insert(col.rgb.to_array_tuple());
        }
    }
    for (_label, rgb) in collect_theme_blended_surfaces(theme) {
        unique.insert(rgb.to_array_tuple());
    }
    for (r, g, b) in unique {
        if seen.insert((r, g, b)) {
            entries.push(Rgb8 { r, g, b });
        }
    }
    if entries.len() > C8_LUT_MAX_ENTRIES {
        return Err(format!(
            "theme={} requires {} C8 LUT entries, exceeding maximum {C8_LUT_MAX_ENTRIES}",
            theme.slug,
            entries.len()
        ));
    }
    Ok(C8ThemeLut {
        slug: theme.slug.clone(),
        entries,
    })
}

fn map_theme_colors<F>(theme: &ThemeResolved, mut f: F) -> Result<ThemeResolved, String>
where
    F: FnMut(Rgb8) -> Result<Rgb8, String>,
{
    let mut mapped = theme.clone();
    for map in [
        &mut mapped.chrome,
        &mut mapped.safety,
        &mut mapped.diff,
        &mut mapped.ansi,
        &mut mapped.syntax,
        &mut mapped.cvd_overrides,
    ] {
        for col in map.values_mut() {
            let next = f(col.rgb)?;
            col.rgb = next;
            col.oklch = rgb8_to_oklch(next);
        }
    }
    Ok(mapped)
}

fn check_rgb565_quantized_blended_pairs(tokens: &BrandTokens, diags: &mut Vec<TokenDiagnostic>) {
    for slug in POLARITY_THEMES {
        let Some(t) = tokens.themes.get(*slug) else {
            continue;
        };
        let Some(bg_canvas) = t.chrome.get("bg_canvas") else {
            continue;
        };
        if let (Some(hover), Some(alpha), Some(fg)) = (
            t.chrome.get("bg_hover"),
            t.chrome_alpha.get("bg_hover_alpha"),
            t.chrome.get("fg_primary"),
        ) {
            let qcomp = quantize_rgb565(blend_srgb(hover.rgb, *alpha, bg_canvas.rgb));
            check_pair(
                diags,
                slug,
                "rgb565(fg_primary)",
                fg,
                "rgb565(blend(bg_hover,bg_canvas))",
                qcomp,
                t.contrast_floor,
            );
        }
        let qsel = t
            .chrome
            .get("bg_selection")
            .zip(t.chrome_alpha.get("bg_selection_alpha"))
            .map(|(sel, alpha)| quantize_rgb565(blend_srgb(sel.rgb, *alpha, bg_canvas.rgb)));
        if let (Some(comp), Some(fg)) = (qsel, t.chrome.get("fg_primary")) {
            check_pair(
                diags,
                slug,
                "rgb565(fg_primary)",
                fg,
                "rgb565(blend(bg_selection,bg_canvas))",
                comp,
                t.contrast_floor,
            );
        }
        for key in SYNTAX_KEYS {
            if let (Some(fg), Some(comp)) = (t.syntax.get(*key), qsel) {
                check_pair(
                    diags,
                    slug,
                    &format!("rgb565({key})"),
                    fg,
                    "rgb565(blend(bg_selection,bg_canvas))",
                    comp,
                    t.contrast_floor,
                );
            }
        }
        for prefix in ["add", "del", "change", "conflict", "hunk"] {
            let bg_key = format!("{prefix}_bg");
            let alpha_key = format!("{prefix}_bg_alpha");
            let fg_key = format!("{prefix}_fg");
            if let (Some(dbg), Some(da), Some(dfg)) = (
                t.diff.get(&bg_key),
                t.diff_alpha.get(&alpha_key),
                t.diff.get(&fg_key),
            ) {
                let qcomp = quantize_rgb565(blend_srgb(dbg.rgb, *da, bg_canvas.rgb));
                check_pair(
                    diags,
                    slug,
                    &format!("rgb565({fg_key})"),
                    dfg,
                    &format!("rgb565(blend({bg_key}))"),
                    qcomp,
                    t.contrast_floor,
                );
            }
            let wbg_key = format!("{prefix}_word_bg");
            let wa_key = format!("{prefix}_word_bg_alpha");
            if let (Some(wbg), Some(wa), Some(dfg)) = (
                t.diff.get(&wbg_key),
                t.diff_alpha.get(&wa_key),
                t.diff.get(&fg_key),
            ) {
                let qcomp = quantize_rgb565(blend_srgb(wbg.rgb, *wa, bg_canvas.rgb));
                check_pair(
                    diags,
                    slug,
                    &format!("rgb565({fg_key})"),
                    dfg,
                    &format!("rgb565(blend({wbg_key}))"),
                    qcomp,
                    t.contrast_floor,
                );
            }
        }
    }
}

fn check_rgb565_ansi_non_collision(tokens: &BrandTokens, diags: &mut Vec<TokenDiagnostic>) {
    for slug in POLARITY_THEMES {
        let Some(t) = tokens.themes.get(*slug) else {
            continue;
        };
        let mut codes: Vec<(u8, u16, &ResolvedColor)> = Vec::new();
        for role_idx in 1..=4u8 {
            if let Some(col) = t.ansi.get(&format!("color_{role_idx}")) {
                codes.push((role_idx, pack_rgb565(col.rgb), col));
            }
        }
        for i in 0..codes.len() {
            for j in (i + 1)..codes.len() {
                if codes[i].1 == codes[j].1 {
                    diags.push(TokenDiagnostic {
                        file: codes[i].2.file.clone(),
                        line: codes[i].2.line,
                        severity: Severity::Error,
                        code: "TOKEN_RGB565_ANSI_COLLISION",
                        message: format!(
                            "theme={slug} rgb565(color_{}) and rgb565(color_{}) collide on 0x{:04X}",
                            codes[i].0, codes[j].0, codes[i].1
                        ),
                    });
                }
            }
        }
    }
}

/// Audits all themes after `RGB565` and 256-entry `DRM_FORMAT_C8` LUT quantization (`G13`).
pub fn audit_sbc_quantized_tokens(tokens: &BrandTokens) -> Result<SbcQuantReport, String> {
    let mut rgb565_tokens = tokens.clone();
    for (slug, theme) in &mut rgb565_tokens.themes {
        let Some(orig_theme) = tokens.themes.get(slug) else {
            continue;
        };
        let mut qtheme = map_theme_colors(theme, |rgb| Ok(quantize_rgb565(rgb)))?;
        if let (Some(orig_fg), Some(qfg)) = (
            orig_theme.chrome.get("fg_primary"),
            qtheme.chrome.get_mut("fg_primary"),
        ) {
            let capped = quantize_rgb565_with_ink_cap(orig_fg.rgb, orig_theme.ink_max_l);
            qfg.rgb = capped;
            qfg.oklch = rgb8_to_oklch(capped);
        }
        *theme = qtheme;
    }
    // `srx-sbc` renders RGB565 directly; do not double-quantize RGB565 -> xterm-256.
    let mut rgb565_diagnostics: Vec<TokenDiagnostic> = run_audits(&rgb565_tokens)
        .into_iter()
        .filter(|d| d.code != "TOKEN_ANSI256_COLLISION" && !d.message.contains("ansi256("))
        .collect();
    check_rgb565_ansi_non_collision(&rgb565_tokens, &mut rgb565_diagnostics);
    check_rgb565_quantized_blended_pairs(&rgb565_tokens, &mut rgb565_diagnostics);

    let mut c8_tokens = tokens.clone();
    let mut max_c8_lut_entries = 0usize;
    for slug in POLARITY_THEMES {
        let Some(orig_theme) = tokens.themes.get(*slug) else {
            continue;
        };
        let lut = build_c8_theme_lut(orig_theme)?;
        if lut.entries.len() > max_c8_lut_entries {
            max_c8_lut_entries = lut.entries.len();
        }
        let roundtripped = map_theme_colors(orig_theme, |rgb| {
            let idx = lut.index_of(rgb).ok_or_else(|| {
                format!("theme={slug} color {} missing from C8 LUT", rgb.to_hex())
            })?;
            lut.entries
                .get(idx as usize)
                .copied()
                .ok_or_else(|| format!("theme={slug} C8 LUT index {idx} out of bounds"))
        })?;
        c8_tokens.themes.insert((*slug).to_owned(), roundtripped);
    }
    let c8_diagnostics = run_audits(&c8_tokens);

    Ok(SbcQuantReport {
        theme_count: tokens.themes.len(),
        max_c8_lut_entries,
        rgb565_diagnostics,
        c8_diagnostics,
    })
}

pub fn parse_hex_rgb(raw: &str) -> Option<Rgb8> {
    let bytes = raw.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' || !bytes[1..].iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let r = u8::from_str_radix(&raw[1..3], 16).ok()?;
    let g = u8::from_str_radix(&raw[3..5], 16).ok()?;
    let b = u8::from_str_radix(&raw[5..7], 16).ok()?;
    Some(Rgb8 { r, g, b })
}

// ---------- Strict TOML 1.0 Subset Parser ----------

fn ferr(file: &str, line: usize, code: &'static str, message: impl Into<String>) -> TokenError {
    TokenError {
        file: file.to_owned(),
        line,
        code,
        message: message.into(),
    }
}

fn perr(file: &str, line: usize, message: impl Into<String>) -> TokenError {
    ferr(file, line, "TOKEN_PARSE", message)
}

fn is_valid_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn parse_key_and_val<'a>(
    file: &str,
    line: &'a str,
    line_no: usize,
) -> Result<(String, &'a str), TokenError> {
    let trimmed = line.trim();
    if trimmed.starts_with('"') {
        let mut escaped = false;
        let mut end_quote = None;
        for (i, ch) in trimmed.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end_quote = Some(i);
                break;
            }
        }
        let Some(q) = end_quote else {
            return Err(perr(file, line_no, "unclosed quoted key"));
        };
        let key =
            parse_quoted_string(&trimmed[..=q], line_no).map_err(|m| perr(file, line_no, m))?;
        let rest = trimmed[q + 1..].trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            return Err(perr(file, line_no, "expected `=` after quoted key"));
        };
        return Ok((key, after_eq.trim()));
    }

    let Some((k, v)) = trimmed.split_once('=') else {
        return Err(perr(
            file,
            line_no,
            format!("expected `key = value`, got `{trimmed}`"),
        ));
    };
    let key = k.trim();
    if key.contains('.') {
        return Err(perr(
            file,
            line_no,
            format!("dotted key `{key}` is forbidden"),
        ));
    }
    if !is_valid_key(key) {
        return Err(perr(file, line_no, format!("invalid key `{key}`")));
    }
    Ok((key.to_owned(), v.trim()))
}

fn parse_value(file: &str, raw: &str, line_no: usize) -> Result<TomlVal, TokenError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(perr(file, line_no, "empty value"));
    }
    if s.starts_with('{') {
        return Err(perr(file, line_no, "inline tables are forbidden"));
    }
    if s.starts_with("\"\"\"") || s.starts_with("'''") {
        return Err(perr(file, line_no, "multiline strings are forbidden"));
    }
    if s.starts_with('#') {
        return Err(perr(file, line_no, "unquoted hex code is forbidden"));
    }
    if s.starts_with('\'') {
        return Err(perr(file, line_no, "single-quoted strings are forbidden"));
    }
    if s.starts_with('"') {
        let parsed = parse_quoted_string(s, line_no).map_err(|m| perr(file, line_no, m))?;
        return Ok(TomlVal::Str(parsed, line_no));
    }
    if s == "true" {
        return Ok(TomlVal::Bool(true, line_no));
    }
    if s == "false" {
        return Ok(TomlVal::Bool(false, line_no));
    }
    if s.starts_with('[') && s.ends_with(']') {
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(TomlVal::StrArray(Vec::new(), line_no));
        }
        if inner.contains('"') {
            let mut items = Vec::new();
            for part in split_array_items(file, inner, line_no)? {
                let val = parse_quoted_string(part.trim(), line_no)
                    .map_err(|m| perr(file, line_no, m))?;
                items.push(val);
            }
            return Ok(TomlVal::StrArray(items, line_no));
        }
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(perr(
                file,
                line_no,
                "numeric array must have exactly 3 finite floats",
            ));
        }
        let mut nums = [0.0_f64; 3];
        for (i, part) in parts.iter().enumerate() {
            let lower = part.to_ascii_lowercase();
            if lower.contains("nan") || lower.contains("inf") {
                return Err(perr(
                    file,
                    line_no,
                    format!("non-finite float `{part}` is forbidden"),
                ));
            }
            let val = part
                .parse::<f64>()
                .map_err(|_| perr(file, line_no, format!("invalid float `{part}`")))?;
            if !val.is_finite() {
                return Err(perr(
                    file,
                    line_no,
                    format!("non-finite float `{part}` is forbidden"),
                ));
            }
            nums[i] = val;
        }
        return Ok(TomlVal::Float3(nums, line_no));
    }
    if s.contains(':') || (s.len() >= 8 && s.bytes().filter(|&b| b == b'-').count() >= 2) {
        return Err(perr(
            file,
            line_no,
            format!("date or time value `{s}` is forbidden"),
        ));
    }
    let lower = s.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "nan" | "inf" | "+inf" | "-inf" | "+nan" | "-nan"
    ) {
        return Err(perr(
            file,
            line_no,
            format!("non-finite float `{s}` is forbidden"),
        ));
    }
    if s.contains('.') || s.contains('e') || s.contains('E') {
        let val = s
            .parse::<f64>()
            .map_err(|_| perr(file, line_no, format!("invalid float `{s}`")))?;
        if !val.is_finite() {
            return Err(perr(
                file,
                line_no,
                format!("non-finite float `{s}` is forbidden"),
            ));
        }
        return Ok(TomlVal::Float(val, line_no));
    }
    if let Ok(iv) = s.parse::<i64>() {
        return Ok(TomlVal::Int(iv, line_no));
    }
    Err(perr(file, line_no, format!("unsupported value `{s}`")))
}

fn split_array_items<'a>(
    file: &str,
    inner: &'a str,
    line_no: usize,
) -> Result<Vec<&'a str>, TokenError> {
    let mut items = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let part = inner[start..idx].trim();
                if !part.is_empty() {
                    items.push(part);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quotes {
        return Err(perr(file, line_no, "unclosed quote in array"));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    Ok(items)
}

type RawTables = BTreeMap<String, BTreeMap<String, TomlVal>>;

fn parse_raw_tables(file: &str, text: &str) -> Result<RawTables, Vec<TokenError>> {
    let mut tables: RawTables = BTreeMap::new();
    let mut seen_sections: BTreeSet<String> = BTreeSet::new();
    let mut errors = Vec::new();
    let mut current_section = String::new();
    tables.insert(String::new(), BTreeMap::new());
    seen_sections.insert(String::new());

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed_raw = raw_line.trim();
        if trimmed_raw.contains("\"\"\"") || trimmed_raw.contains("'''") {
            errors.push(perr(file, line_no, "multiline strings are forbidden"));
            continue;
        }
        if let Some((_, rhs)) = trimmed_raw.split_once('=')
            && rhs.trim_start().starts_with('#')
            && !trimmed_raw.starts_with('#')
            && !trimmed_raw.starts_with('[')
        {
            errors.push(perr(file, line_no, "unquoted hex code is forbidden"));
            continue;
        }

        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            if line.starts_with("[[") || line.ends_with("]]") {
                errors.push(perr(
                    file,
                    line_no,
                    "array tables `[[...]]` are not allowed in brand token files",
                ));
                continue;
            }
            let section = line[1..line.len() - 1].trim();
            if section.is_empty()
                || section
                    .split('.')
                    .any(|seg| !is_valid_key(seg.trim()) || seg.trim() != seg)
            {
                errors.push(perr(
                    file,
                    line_no,
                    format!("invalid table header `[{section}]`"),
                ));
                continue;
            }
            if !seen_sections.insert(section.to_owned()) {
                errors.push(perr(
                    file,
                    line_no,
                    format!("duplicate table header `[{section}]`"),
                ));
                continue;
            }
            current_section = section.to_owned();
            tables.insert(current_section.clone(), BTreeMap::new());
            continue;
        }

        let (key, rhs) = match parse_key_and_val(file, line, line_no) {
            Ok(pair) => pair,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let val = match parse_value(file, rhs, line_no) {
            Ok(v) => v,
            Err(e) => {
                errors.push(e);
                continue;
            }
        };
        let map = tables.entry(current_section.clone()).or_default();
        if map.contains_key(&key) {
            errors.push(perr(
                file,
                line_no,
                format!("duplicate key `{key}` in section `[{current_section}]`"),
            ));
            continue;
        }
        map.insert(key, val);
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(tables)
}

fn require_table<'a>(
    file: &str,
    tables: &'a RawTables,
    section: &str,
    errors: &mut Vec<TokenError>,
) -> Option<&'a BTreeMap<String, TomlVal>> {
    let found = tables.get(section);
    if found.is_none() {
        errors.push(perr(
            file,
            1,
            format!("missing required section `[{section}]`"),
        ));
    }
    found
}

fn check_allowed_keys(
    file: &str,
    section: &str,
    table: &BTreeMap<String, TomlVal>,
    allowed: &[&str],
    errors: &mut Vec<TokenError>,
) {
    for (k, v) in table {
        if !allowed.contains(&k.as_str()) {
            errors.push(perr(
                file,
                v.line(),
                format!("unknown key `{k}` in section `[{section}]`"),
            ));
        }
    }
}

fn get_str(
    file: &str,
    section: &str,
    table: &BTreeMap<String, TomlVal>,
    key: &str,
    errors: &mut Vec<TokenError>,
) -> Option<(String, usize)> {
    match table.get(key) {
        Some(TomlVal::Str(s, l)) => Some((s.clone(), *l)),
        Some(other) => {
            errors.push(perr(
                file,
                other.line(),
                format!("`{section}.{key}` must be a double-quoted string"),
            ));
            None
        }
        None => {
            errors.push(perr(
                file,
                1,
                format!("missing required key `{section}.{key}`"),
            ));
            None
        }
    }
}

fn get_int(
    file: &str,
    section: &str,
    table: &BTreeMap<String, TomlVal>,
    key: &str,
    errors: &mut Vec<TokenError>,
) -> Option<i64> {
    match table.get(key) {
        Some(TomlVal::Int(i, _)) => Some(*i),
        Some(other) => {
            errors.push(perr(
                file,
                other.line(),
                format!("`{section}.{key}` must be an integer"),
            ));
            None
        }
        None => {
            errors.push(perr(
                file,
                1,
                format!("missing required key `{section}.{key}`"),
            ));
            None
        }
    }
}

fn get_float(
    file: &str,
    section: &str,
    table: &BTreeMap<String, TomlVal>,
    key: &str,
    errors: &mut Vec<TokenError>,
) -> Option<f64> {
    match table.get(key) {
        Some(TomlVal::Float(f, _)) => Some(*f),
        Some(TomlVal::Int(i, _)) => Some(*i as f64),
        Some(other) => {
            errors.push(perr(
                file,
                other.line(),
                format!("`{section}.{key}` must be a number"),
            ));
            None
        }
        None => {
            errors.push(perr(
                file,
                1,
                format!("missing required key `{section}.{key}`"),
            ));
            None
        }
    }
}

fn get_bool(
    file: &str,
    section: &str,
    table: &BTreeMap<String, TomlVal>,
    key: &str,
    errors: &mut Vec<TokenError>,
) -> Option<bool> {
    match table.get(key) {
        Some(TomlVal::Bool(b, _)) => Some(*b),
        Some(other) => {
            errors.push(perr(
                file,
                other.line(),
                format!("`{section}.{key}` must be a boolean"),
            ));
            None
        }
        None => {
            errors.push(perr(
                file,
                1,
                format!("missing required key `{section}.{key}`"),
            ));
            None
        }
    }
}

fn get_str_array(
    file: &str,
    section: &str,
    table: &BTreeMap<String, TomlVal>,
    key: &str,
    errors: &mut Vec<TokenError>,
) -> Option<Vec<String>> {
    match table.get(key) {
        Some(TomlVal::StrArray(arr, _)) => Some(arr.clone()),
        Some(other) => {
            errors.push(perr(
                file,
                other.line(),
                format!("`{section}.{key}` must be a string array"),
            ));
            None
        }
        None => {
            errors.push(perr(
                file,
                1,
                format!("missing required key `{section}.{key}`"),
            ));
            None
        }
    }
}

fn resolve_color_ref(
    file: &str,
    raw: &str,
    line: usize,
    anchors_oklch: &BTreeMap<String, ([f64; 3], usize)>,
    anchors_hex: &BTreeMap<String, (Rgb8, usize)>,
    ramps: &BTreeMap<String, BTreeMap<String, ([f64; 3], usize)>>,
    visited: &mut HashSet<String>,
) -> Result<ResolvedColor, TokenError> {
    if raw.starts_with('#') {
        let Some(rgb) = parse_hex_rgb(raw) else {
            return Err(perr(file, line, format!("invalid hex color `{raw}`")));
        };
        return Ok(ResolvedColor {
            rgb,
            oklch: rgb8_to_oklch(rgb),
            file: file.to_owned(),
            line,
        });
    }
    if !raw.starts_with('@') {
        return Err(perr(
            file,
            line,
            format!(
                "color must be `#RRGGBB`, `@ramp.<hue>.<step>`, or `@anchor.<name>`, got `{raw}`"
            ),
        ));
    }
    if !visited.insert(raw.to_owned()) {
        return Err(perr(file, line, format!("cyclic color alias `{raw}`")));
    }
    if let Some(rest) = raw.strip_prefix("@ramp.") {
        let Some((hue, step)) = rest.split_once('.') else {
            return Err(perr(file, line, format!("invalid ramp alias `{raw}`")));
        };
        let Some(hue_map) = ramps.get(hue) else {
            return Err(perr(
                file,
                line,
                format!("unknown ramp hue `{hue}` in `{raw}`"),
            ));
        };
        let Some((lch, _)) = hue_map.get(step) else {
            return Err(perr(
                file,
                line,
                format!("unknown ramp step `{step}` in `{raw}`"),
            ));
        };
        let rgb = clamp_chroma_to_srgb(lch[0], lch[1], lch[2]);
        return Ok(ResolvedColor {
            rgb,
            oklch: *lch,
            file: file.to_owned(),
            line,
        });
    }
    if let Some(name) = raw.strip_prefix("@anchor.") {
        if let Some((rgb, _)) = anchors_hex.get(name) {
            return Ok(ResolvedColor {
                rgb: *rgb,
                oklch: rgb8_to_oklch(*rgb),
                file: file.to_owned(),
                line,
            });
        }
        if let Some((lch, _)) = anchors_oklch.get(name) {
            let rgb = clamp_chroma_to_srgb(lch[0], lch[1], lch[2]);
            return Ok(ResolvedColor {
                rgb,
                oklch: *lch,
                file: file.to_owned(),
                line,
            });
        }
        return Err(perr(file, line, format!("unknown anchor alias `{raw}`")));
    }
    Err(perr(file, line, format!("unknown alias prefix in `{raw}`")))
}

fn validate_manifest_section_names(file: &str, tables: &RawTables, errors: &mut Vec<TokenError>) {
    for section in tables.keys() {
        if section.is_empty()
            || section == "meta"
            || section == "meta.aliases"
            || section == "meta.deprecated_aliases"
            || section == "anchors.oklch"
            || section == "anchors.hex"
            || section == "defaults.ansi_roles"
            || section == "defaults.diff_alphas"
            || section == "defaults.floors.standard"
            || section == "defaults.floors.hc"
            || section == "cvd_overlay"
            || section == "spacing"
            || section == "radii"
            || section == "motion"
        {
            continue;
        }
        if let Some(fam) = section.strip_prefix("families.")
            && is_valid_key(fam)
        {
            continue;
        }
        if let Some(hue) = section.strip_prefix("ramps.")
            && is_valid_key(hue)
        {
            continue;
        }
        if let Some(variant) = section.strip_prefix("safety_capsules.")
            && SAFETY_CAPSULE_VARIANTS.contains(&variant)
        {
            continue;
        }
        if let Some(slug) = section.strip_prefix("typography.profiles.")
            && is_valid_key(slug)
        {
            continue;
        }
        let line = tables
            .get(section)
            .and_then(|m| m.values().next().map(TomlVal::line))
            .unwrap_or(1);
        errors.push(perr(file, line, format!("unknown section `[{section}]`")));
    }
}

struct ColorLookup<'a> {
    anchors_oklch: &'a BTreeMap<String, ([f64; 3], usize)>,
    anchors_hex: &'a BTreeMap<String, (Rgb8, usize)>,
    ramps: &'a BTreeMap<String, BTreeMap<String, ([f64; 3], usize)>>,
}

fn resolve_color_map(
    file: &str,
    tables: &RawTables,
    section: &str,
    keys: &[&str],
    lookup: &ColorLookup<'_>,
    errors: &mut Vec<TokenError>,
) -> BTreeMap<String, ResolvedColor> {
    let mut out = BTreeMap::new();
    let Some(tbl) = require_table(file, tables, section, errors) else {
        return out;
    };
    for k in keys {
        if let Some((raw, l)) = get_str(file, section, tbl, k, errors) {
            let mut visited = HashSet::new();
            match resolve_color_ref(
                file,
                &raw,
                l,
                lookup.anchors_oklch,
                lookup.anchors_hex,
                lookup.ramps,
                &mut visited,
            ) {
                Ok(rc) => {
                    out.insert((*k).to_owned(), rc);
                }
                Err(e) => errors.push(e),
            }
        }
    }
    out
}

pub fn parse_tokens_toml(text: &str) -> Result<BrandTokens, Vec<TokenError>> {
    parse_brand_tokens(text, &[])
}

pub fn parse_brand_tokens(
    manifest_text: &str,
    theme_files: &[(&str, &str)],
) -> Result<BrandTokens, Vec<TokenError>> {
    let mfile = "brand/tokens.toml";
    let tables = parse_raw_tables(mfile, manifest_text)?;
    let mut errors = Vec::new();
    validate_manifest_section_names(mfile, &tables, &mut errors);

    // Root table
    let root = tables
        .get("")
        .ok_or_else(|| vec![perr(mfile, 1, "missing root table")])?;
    check_allowed_keys(mfile, "", root, &["schema_version"], &mut errors);
    let schema_version = get_int(mfile, "", root, "schema_version", &mut errors).unwrap_or(0);
    if schema_version != 2 {
        errors.push(perr(
            mfile,
            1,
            format!("schema_version must be 2, got {schema_version}"),
        ));
    }

    // [meta]
    let mut default_family = String::new();
    let mut default_theme = String::new();
    let mut system_resolver = String::new();
    let mut cvd_preset_alias = String::new();
    let mut brand_register_mode = None;
    let mut family_slugs = Vec::new();
    let mut hc_baselines = Vec::new();
    if let Some(meta) = require_table(mfile, &tables, "meta", &mut errors) {
        check_allowed_keys(
            mfile,
            "meta",
            meta,
            &[
                "default_family",
                "default_theme",
                "system_resolver",
                "cvd_preset_alias",
                "brand_register_mode",
                "families",
                "hc_baselines",
            ],
            &mut errors,
        );
        if let Some((v, _)) = get_str(mfile, "meta", meta, "default_family", &mut errors) {
            default_family = v;
        }
        if let Some((v, _)) = get_str(mfile, "meta", meta, "default_theme", &mut errors) {
            default_theme = v;
        }
        if let Some((v, _)) = get_str(mfile, "meta", meta, "system_resolver", &mut errors) {
            system_resolver = v;
        }
        if let Some((v, _)) = get_str(mfile, "meta", meta, "cvd_preset_alias", &mut errors) {
            cvd_preset_alias = v;
        }
        if meta.contains_key("brand_register_mode")
            && let Some((v, _)) = get_str(mfile, "meta", meta, "brand_register_mode", &mut errors)
        {
            brand_register_mode = Some(v);
        }
        if let Some(arr) = get_str_array(mfile, "meta", meta, "families", &mut errors) {
            family_slugs = arr;
        }
        if let Some(arr) = get_str_array(mfile, "meta", meta, "hc_baselines", &mut errors) {
            hc_baselines = arr;
        }
    }

    if family_slugs.len() != FAMILY_COUNT {
        errors.push(ferr(
            mfile,
            1,
            "TOKEN_FAMILY_ASYMMETRY",
            format!(
                "meta.families must declare exactly {FAMILY_COUNT} families, got {}",
                family_slugs.len()
            ),
        ));
    }
    for req in FAMILY_SLUGS {
        if !family_slugs.iter().any(|s| s == req) {
            errors.push(ferr(
                mfile,
                1,
                "TOKEN_FAMILY_ASYMMETRY",
                format!("meta.families missing canonical family `{req}`"),
            ));
        }
    }
    for req in HC_BASELINES {
        if !hc_baselines.iter().any(|s| s == req) {
            errors.push(perr(mfile, 1, format!("meta.hc_baselines missing `{req}`")));
        }
    }

    // Build set of valid alias targets (canonical themes + bare family slugs).
    let mut valid_alias_targets: BTreeSet<String> = BTreeSet::new();
    for slug in POLARITY_THEMES {
        valid_alias_targets.insert((*slug).to_owned());
    }
    for fam in FAMILY_SLUGS {
        valid_alias_targets.insert((*fam).to_owned());
    }

    let mut aliases = BTreeMap::new();
    if let Some(tbl) = require_table(mfile, &tables, "meta.aliases", &mut errors) {
        for (k, v) in tbl {
            match v {
                TomlVal::Str(target, l) => {
                    if !valid_alias_targets.contains(target) {
                        errors.push(perr(
                            mfile,
                            *l,
                            format!("alias `{k}` targets unknown theme or family `{target}`"),
                        ));
                    }
                    aliases.insert(k.clone(), target.clone());
                }
                other => errors.push(perr(
                    mfile,
                    other.line(),
                    format!("alias `{k}` must be a string"),
                )),
            }
        }
    }

    let mut deprecated_aliases = BTreeMap::new();
    if let Some(dep) = require_table(mfile, &tables, "meta.deprecated_aliases", &mut errors) {
        for (k, v) in dep {
            match v {
                TomlVal::Str(target, l) => {
                    if !valid_alias_targets.contains(target) {
                        errors.push(perr(
                            mfile,
                            *l,
                            format!(
                                "deprecated alias `{k}` targets unknown theme or family `{target}`"
                            ),
                        ));
                    }
                    deprecated_aliases.insert(k.clone(), target.clone());
                }
                other => errors.push(perr(
                    mfile,
                    other.line(),
                    format!("deprecated alias `{k}` must be a string"),
                )),
            }
        }
    }

    // [families.<slug>]
    let mut families = BTreeMap::new();
    let mut theme_to_family: BTreeMap<String, String> = BTreeMap::new();
    for fam in &family_slugs {
        let sec = format!("families.{fam}");
        let Some(tbl) = require_table(mfile, &tables, &sec, &mut errors) else {
            errors.push(ferr(
                mfile,
                1,
                "TOKEN_FAMILY_ASYMMETRY",
                format!("missing family table `[{sec}]`"),
            ));
            continue;
        };
        check_allowed_keys(
            mfile,
            &sec,
            tbl,
            &["dark", "light", "subtitle", "syntax_strategy"],
            &mut errors,
        );
        let dark = get_str(mfile, &sec, tbl, "dark", &mut errors)
            .map(|(s, _)| s)
            .unwrap_or_default();
        let light = get_str(mfile, &sec, tbl, "light", &mut errors)
            .map(|(s, _)| s)
            .unwrap_or_default();
        let subtitle = get_str(mfile, &sec, tbl, "subtitle", &mut errors)
            .map(|(s, _)| s)
            .unwrap_or_default();
        let syntax_strategy = get_str(mfile, &sec, tbl, "syntax_strategy", &mut errors)
            .map(|(s, _)| s)
            .unwrap_or_default();
        if dark.is_empty() || light.is_empty() || dark == light {
            errors.push(ferr(
                mfile,
                1,
                "TOKEN_FAMILY_ASYMMETRY",
                format!("family `{fam}` must declare distinct dark and light theme slugs"),
            ));
        } else {
            theme_to_family.insert(dark.clone(), fam.clone());
            theme_to_family.insert(light.clone(), fam.clone());
        }
        families.insert(
            fam.clone(),
            FamilySpec {
                slug: fam.clone(),
                dark,
                light,
                subtitle,
                syntax_strategy,
            },
        );
    }

    // [anchors.oklch] and [anchors.hex]
    let mut anchors_oklch = BTreeMap::new();
    if let Some(tbl) = require_table(mfile, &tables, "anchors.oklch", &mut errors) {
        for (k, v) in tbl {
            match v {
                TomlVal::Float3(arr, l) => {
                    anchors_oklch.insert(k.clone(), (*arr, *l));
                }
                other => errors.push(perr(
                    mfile,
                    other.line(),
                    format!("anchor `{k}` must be `[L, C, H]`"),
                )),
            }
        }
    }
    for req in REQUIRED_ANCHORS_OKLCH {
        if !anchors_oklch.contains_key(*req) {
            errors.push(perr(mfile, 1, format!("anchors.oklch missing `{req}`")));
        }
    }

    let mut anchors_hex = BTreeMap::new();
    if let Some(tbl) = require_table(mfile, &tables, "anchors.hex", &mut errors) {
        for (k, v) in tbl {
            match v {
                TomlVal::Str(s, l) => match parse_hex_rgb(s) {
                    Some(rgb) => {
                        anchors_hex.insert(k.clone(), (rgb, *l));
                    }
                    None => errors.push(perr(
                        mfile,
                        *l,
                        format!("invalid hex `{s}` for anchor `{k}`"),
                    )),
                },
                other => errors.push(perr(
                    mfile,
                    other.line(),
                    format!("hex anchor `{k}` must be `#RRGGBB`"),
                )),
            }
        }
    }
    for req in REQUIRED_ANCHORS_HEX {
        if !anchors_hex.contains_key(*req) {
            errors.push(perr(mfile, 1, format!("anchors.hex missing `{req}`")));
        }
    }

    // [ramps.<hue>]
    let mut ramps: BTreeMap<String, BTreeMap<String, ([f64; 3], usize)>> = BTreeMap::new();
    for (section, tbl) in &tables {
        if let Some(hue) = section.strip_prefix("ramps.") {
            let mut steps = BTreeMap::new();
            for (step, v) in tbl {
                match v {
                    TomlVal::Float3(arr, l) => {
                        steps.insert(step.clone(), (*arr, *l));
                    }
                    other => errors.push(perr(
                        mfile,
                        other.line(),
                        format!("ramp `{hue}.{step}` must be `[L, C, H]`"),
                    )),
                }
            }
            ramps.insert(hue.to_owned(), steps);
        }
    }

    // Hoisted [safety_capsules.{dark,light,hc-dark,hc-light}]
    let mut safety_capsules = BTreeMap::new();
    for variant in SAFETY_CAPSULE_VARIANTS {
        let sec = format!("safety_capsules.{variant}");
        let mut safety_locked = false;
        let mut modal_scrim_min_alpha = 140u8;
        let mut outer_halo_px = 2u8;
        if let Some(tbl) = tables.get(&sec) {
            let mut allowed = Vec::from(SAFETY_COLOR_KEYS);
            allowed.extend_from_slice(&["safety_locked", "modal_scrim_min_alpha", "outer_halo_px"]);
            check_allowed_keys(mfile, &sec, tbl, &allowed, &mut errors);
            safety_locked =
                get_bool(mfile, &sec, tbl, "safety_locked", &mut errors).unwrap_or(false);
            if !safety_locked {
                errors.push(ferr(
                    mfile,
                    1,
                    "TOKEN_SAFETY_CAPSULE_DRIFT",
                    format!("{sec}.safety_locked must be true"),
                ));
            }
            let scrim_f =
                get_float(mfile, &sec, tbl, "modal_scrim_min_alpha", &mut errors).unwrap_or(0.55);
            if scrim_f + 1e-6 < 0.55 {
                errors.push(ferr(
                    mfile,
                    1,
                    "TOKEN_SAFETY_CAPSULE_DRIFT",
                    format!("{sec}.modal_scrim_min_alpha must be >= 0.55, got {scrim_f}"),
                ));
            }
            modal_scrim_min_alpha = ((scrim_f.clamp(0.0, 1.0) * 255.0) + 0.5).floor() as u8;
            let halo_i = get_int(mfile, &sec, tbl, "outer_halo_px", &mut errors).unwrap_or(2);
            if halo_i != 2 {
                errors.push(ferr(
                    mfile,
                    1,
                    "TOKEN_SAFETY_CAPSULE_DRIFT",
                    format!("{sec}.outer_halo_px must be 2, got {halo_i}"),
                ));
            }
            outer_halo_px = halo_i.clamp(0, 255) as u8;
        }
        let colors = resolve_color_map(
            mfile,
            &tables,
            &sec,
            SAFETY_COLOR_KEYS,
            &ColorLookup {
                anchors_oklch: &anchors_oklch,
                anchors_hex: &anchors_hex,
                ramps: &ramps,
            },
            &mut errors,
        );
        safety_capsules.insert(
            (*variant).to_owned(),
            SafetyCapsuleResolved {
                variant: (*variant).to_owned(),
                safety_locked,
                modal_scrim_min_alpha,
                outer_halo_px,
                colors,
            },
        );
    }

    // [defaults.*]
    let mut default_ansi_roles = BTreeMap::new();
    if let Some(tbl) = require_table(mfile, &tables, "defaults.ansi_roles", &mut errors) {
        check_allowed_keys(
            mfile,
            "defaults.ansi_roles",
            tbl,
            ANSI_ROLE_KEYS,
            &mut errors,
        );
        for k in ANSI_ROLE_KEYS {
            if let Some(v) = get_int(mfile, "defaults.ansi_roles", tbl, k, &mut errors) {
                if !(-1..=15).contains(&v) {
                    errors.push(perr(
                        mfile,
                        1,
                        format!("defaults.ansi_roles.{k} must be in -1..=15"),
                    ));
                }
                default_ansi_roles.insert((*k).to_owned(), v);
            }
        }
    }

    let mut default_diff_alphas = BTreeMap::new();
    if let Some(tbl) = require_table(mfile, &tables, "defaults.diff_alphas", &mut errors) {
        check_allowed_keys(
            mfile,
            "defaults.diff_alphas",
            tbl,
            DIFF_ALPHA_KEYS,
            &mut errors,
        );
        for k in DIFF_ALPHA_KEYS {
            if let Some(v) = get_float(mfile, "defaults.diff_alphas", tbl, k, &mut errors) {
                default_diff_alphas.insert((*k).to_owned(), v);
            }
        }
    }

    let parse_floor_table = |section: &str, errors: &mut Vec<TokenError>| -> FloorSpec {
        let fallback = FloorSpec {
            contrast_floor: 4.5,
            graphics_floor: 3.0,
            disabled_floor: 3.0,
            focus_ring_floor: 3.0,
            ink_max_l: 0.99,
        };
        let Some(tbl) = require_table(mfile, &tables, section, errors) else {
            return fallback;
        };
        check_allowed_keys(
            mfile,
            section,
            tbl,
            &[
                "contrast_floor",
                "graphics_floor",
                "disabled_floor",
                "focus_ring_floor",
                "ink_max_l",
            ],
            errors,
        );
        FloorSpec {
            contrast_floor: get_float(mfile, section, tbl, "contrast_floor", errors).unwrap_or(4.5),
            graphics_floor: get_float(mfile, section, tbl, "graphics_floor", errors).unwrap_or(3.0),
            disabled_floor: get_float(mfile, section, tbl, "disabled_floor", errors).unwrap_or(3.0),
            focus_ring_floor: get_float(mfile, section, tbl, "focus_ring_floor", errors)
                .unwrap_or(3.0),
            ink_max_l: get_float(mfile, section, tbl, "ink_max_l", errors).unwrap_or(0.99),
        }
    };
    let floor_std = parse_floor_table("defaults.floors.standard", &mut errors);
    let floor_hc = parse_floor_table("defaults.floors.hc", &mut errors);

    // [cvd_overlay]
    let mut min_delta_e_ok = 0.12_f64;
    if let Some(cvd) = require_table(mfile, &tables, "cvd_overlay", &mut errors) {
        check_allowed_keys(mfile, "cvd_overlay", cvd, &["min_delta_e_ok"], &mut errors);
        if let Some(v) = get_float(mfile, "cvd_overlay", cvd, "min_delta_e_ok", &mut errors) {
            min_delta_e_ok = v;
        }
    }

    // Typography profiles
    let mut font_profiles = BTreeMap::new();
    for (section, tbl) in &tables {
        if let Some(slug) = section.strip_prefix("typography.profiles.") {
            check_allowed_keys(
                mfile,
                section,
                tbl,
                &[
                    "source",
                    "spdx",
                    "ui_family",
                    "mono_family",
                    "sans_stack",
                    "mono_stack",
                ],
                &mut errors,
            );
            let source = get_str(mfile, section, tbl, "source", &mut errors)
                .map(|(s, _)| s)
                .unwrap_or_default();
            let spdx = match tbl.get("spdx") {
                Some(TomlVal::Str(s, _)) => Some(s.clone()),
                Some(other) => {
                    errors.push(perr(
                        mfile,
                        other.line(),
                        format!("{section}.spdx must be a string"),
                    ));
                    None
                }
                None => None,
            };
            let ui_family = get_str(mfile, section, tbl, "ui_family", &mut errors)
                .map(|(s, _)| s)
                .unwrap_or_default();
            let mono_family = get_str(mfile, section, tbl, "mono_family", &mut errors)
                .map(|(s, _)| s)
                .unwrap_or_default();
            let sans_stack =
                get_str_array(mfile, section, tbl, "sans_stack", &mut errors).unwrap_or_default();
            let mono_stack =
                get_str_array(mfile, section, tbl, "mono_stack", &mut errors).unwrap_or_default();
            font_profiles.insert(
                slug.to_owned(),
                FontProfile {
                    slug: slug.to_owned(),
                    source,
                    spdx,
                    ui_family,
                    mono_family,
                    sans_stack,
                    mono_stack,
                },
            );
        }
    }
    for req in ["system-native", "sharbh-go", "sharbh-nf", "sharbh-nf-mono"] {
        if !font_profiles.contains_key(req) {
            errors.push(perr(
                mfile,
                1,
                format!("missing required typography profile `{req}`"),
            ));
        }
    }

    // [spacing], [radii], [motion]
    let spacing_unit_px = require_table(mfile, &tables, "spacing", &mut errors)
        .and_then(|t| {
            check_allowed_keys(mfile, "spacing", t, &["unit_px"], &mut errors);
            get_int(mfile, "spacing", t, "unit_px", &mut errors)
        })
        .unwrap_or(4);

    let (radius_sm_px, radius_md_px, radius_lg_px) =
        match require_table(mfile, &tables, "radii", &mut errors) {
            Some(t) => {
                check_allowed_keys(mfile, "radii", t, &["sm_px", "md_px", "lg_px"], &mut errors);
                (
                    get_int(mfile, "radii", t, "sm_px", &mut errors).unwrap_or(4),
                    get_int(mfile, "radii", t, "md_px", &mut errors).unwrap_or(6),
                    get_int(mfile, "radii", t, "lg_px", &mut errors).unwrap_or(10),
                )
            }
            None => (4, 6, 10),
        };

    let (reduced_motion_ms, transition_fast_ms, transition_normal_ms, max_flash_hz) =
        match require_table(mfile, &tables, "motion", &mut errors) {
            Some(t) => {
                check_allowed_keys(
                    mfile,
                    "motion",
                    t,
                    &[
                        "reduced_motion_ms",
                        "transition_fast_ms",
                        "transition_normal_ms",
                        "max_flash_hz",
                    ],
                    &mut errors,
                );
                (
                    get_int(mfile, "motion", t, "reduced_motion_ms", &mut errors).unwrap_or(0),
                    get_int(mfile, "motion", t, "transition_fast_ms", &mut errors).unwrap_or(120),
                    get_int(mfile, "motion", t, "transition_normal_ms", &mut errors).unwrap_or(200),
                    get_int(mfile, "motion", t, "max_flash_hz", &mut errors).unwrap_or(3),
                )
            }
            None => (0, 120, 200, 3),
        };

    if max_flash_hz > 3 {
        errors.push(perr(
            mfile,
            1,
            "motion.max_flash_hz must be <= 3 (WCAG 2.3.1)",
        ));
    }

    // Parse all theme files under brand/themes/*.toml
    let mut themes: BTreeMap<String, ThemeResolved> = BTreeMap::new();
    let mut sorted_theme_files: Vec<(&str, &str)> = theme_files.to_vec();
    sorted_theme_files.sort_by(|a, b| a.0.cmp(b.0));

    for (tfile, ttext) in &sorted_theme_files {
        let ttables = match parse_raw_tables(tfile, ttext) {
            Ok(t) => t,
            Err(mut e) => {
                errors.append(&mut e);
                continue;
            }
        };

        let mut file_theme_slugs: Vec<String> = Vec::new();
        for section in ttables.keys() {
            if section.is_empty() {
                if let Some(root_tbl) = ttables.get("")
                    && !root_tbl.is_empty()
                {
                    let line = root_tbl.values().next().map(TomlVal::line).unwrap_or(1);
                    errors.push(perr(
                        tfile,
                        line,
                        "theme files must not contain top-level keys",
                    ));
                }
                continue;
            }
            if let Some(rest) = section.strip_prefix("themes.") {
                if let Some((slug, sub)) = rest.split_once('.') {
                    if sub == "safety_capsule" {
                        let line = ttables
                            .get(section)
                            .and_then(|m| m.values().next().map(TomlVal::line))
                            .unwrap_or(1);
                        errors.push(ferr(
                            tfile,
                            line,
                            "TOKEN_SAFETY_CAPSULE_DRIFT",
                            format!("per-theme section `[{section}]` is forbidden; safety capsules live in brand/tokens.toml"),
                        ));
                    } else if !matches!(sub, "chrome" | "diff" | "ansi" | "syntax") {
                        let line = ttables
                            .get(section)
                            .and_then(|m| m.values().next().map(TomlVal::line))
                            .unwrap_or(1);
                        errors.push(perr(tfile, line, format!("unknown section `[{section}]`")));
                    }
                    let _ = slug;
                } else {
                    if !POLARITY_THEMES.contains(&rest) {
                        let line = ttables
                            .get(section)
                            .and_then(|m| m.values().next().map(TomlVal::line))
                            .unwrap_or(1);
                        errors.push(perr(tfile, line, format!("unknown theme slug `{rest}`")));
                    }
                    file_theme_slugs.push(rest.to_owned());
                }
                continue;
            }
            if let Some(slug) = section.strip_prefix("cvd_overlay.") {
                if !POLARITY_THEMES.contains(&slug) {
                    let line = ttables
                        .get(section)
                        .and_then(|m| m.values().next().map(TomlVal::line))
                        .unwrap_or(1);
                    errors.push(perr(
                        tfile,
                        line,
                        format!("unknown cvd_overlay theme slug `{slug}`"),
                    ));
                }
                continue;
            }
            let line = ttables
                .get(section)
                .and_then(|m| m.values().next().map(TomlVal::line))
                .unwrap_or(1);
            errors.push(perr(tfile, line, format!("unknown section `[{section}]`")));
        }

        for slug in file_theme_slugs {
            if themes.contains_key(&slug) {
                errors.push(perr(
                    tfile,
                    1,
                    format!("duplicate theme definition `{slug}`"),
                ));
                continue;
            }
            let base_sec = format!("themes.{slug}");
            let Some(base_tbl) = ttables.get(&base_sec) else {
                continue;
            };
            check_allowed_keys(
                tfile,
                &base_sec,
                base_tbl,
                &[
                    "polarity",
                    "contrast_floor",
                    "graphics_floor",
                    "disabled_floor",
                    "focus_ring_floor",
                    "ink_max_l",
                    "true_black_canvas",
                ],
                &mut errors,
            );
            let polarity = get_str(tfile, &base_sec, base_tbl, "polarity", &mut errors)
                .map(|(s, _)| s)
                .unwrap_or_default();
            if !matches!(polarity.as_str(), "dark" | "light") {
                errors.push(perr(
                    tfile,
                    1,
                    format!("{base_sec}.polarity must be `dark` or `light`"),
                ));
            }
            let is_hc = HC_BASELINES.contains(&slug.as_str());
            let dfl = if is_hc { &floor_hc } else { &floor_std };

            let contrast_floor = match base_tbl.get("contrast_floor") {
                Some(_) => get_float(tfile, &base_sec, base_tbl, "contrast_floor", &mut errors)
                    .unwrap_or(dfl.contrast_floor),
                None => dfl.contrast_floor,
            };
            let graphics_floor = match base_tbl.get("graphics_floor") {
                Some(_) => get_float(tfile, &base_sec, base_tbl, "graphics_floor", &mut errors)
                    .unwrap_or(dfl.graphics_floor),
                None => dfl.graphics_floor,
            };
            let disabled_floor = match base_tbl.get("disabled_floor") {
                Some(_) => get_float(tfile, &base_sec, base_tbl, "disabled_floor", &mut errors)
                    .unwrap_or(dfl.disabled_floor),
                None => dfl.disabled_floor,
            };
            let focus_ring_floor = match base_tbl.get("focus_ring_floor") {
                Some(_) => get_float(tfile, &base_sec, base_tbl, "focus_ring_floor", &mut errors)
                    .unwrap_or(dfl.focus_ring_floor),
                None => dfl.focus_ring_floor,
            };
            let ink_max_l = match base_tbl.get("ink_max_l") {
                Some(_) => get_float(tfile, &base_sec, base_tbl, "ink_max_l", &mut errors)
                    .unwrap_or(dfl.ink_max_l),
                None => dfl.ink_max_l,
            };
            let true_black_canvas = match base_tbl.get("true_black_canvas") {
                Some(_) => get_bool(tfile, &base_sec, base_tbl, "true_black_canvas", &mut errors)
                    .unwrap_or(false),
                None => false,
            };

            let chrome_sec = format!("themes.{slug}.chrome");
            if let Some(tbl) = ttables.get(&chrome_sec) {
                let mut allowed = Vec::from(CHROME_COLOR_KEYS);
                allowed.extend_from_slice(CHROME_ALPHA_KEYS);
                check_allowed_keys(tfile, &chrome_sec, tbl, &allowed, &mut errors);
            }
            let chrome = resolve_color_map(
                tfile,
                &ttables,
                &chrome_sec,
                CHROME_COLOR_KEYS,
                &ColorLookup {
                    anchors_oklch: &anchors_oklch,
                    anchors_hex: &anchors_hex,
                    ramps: &ramps,
                },
                &mut errors,
            );
            let mut chrome_alpha = BTreeMap::new();
            if let Some(tbl) = ttables.get(&chrome_sec) {
                for k in CHROME_ALPHA_KEYS {
                    if let Some(v) = get_float(tfile, &chrome_sec, tbl, k, &mut errors) {
                        chrome_alpha.insert((*k).to_owned(), v);
                    }
                }
            }

            let capsule_variant = match (polarity == "dark", is_hc) {
                (true, true) => "hc-dark",
                (true, false) => "dark",
                (false, true) => "hc-light",
                (false, false) => "light",
            }
            .to_owned();
            let cap_ref = safety_capsules.get(&capsule_variant);
            let (safety_locked, modal_scrim_min_alpha, outer_halo_px, safety) = match cap_ref {
                Some(cap) => (
                    cap.safety_locked,
                    cap.modal_scrim_min_alpha,
                    cap.outer_halo_px,
                    cap.colors.clone(),
                ),
                None => (false, 140, 2, BTreeMap::new()),
            };

            let diff_sec = format!("themes.{slug}.diff");
            if let Some(tbl) = ttables.get(&diff_sec) {
                let mut allowed = Vec::from(DIFF_COLOR_KEYS);
                allowed.extend_from_slice(DIFF_ALPHA_KEYS);
                check_allowed_keys(tfile, &diff_sec, tbl, &allowed, &mut errors);
            }
            let diff = resolve_color_map(
                tfile,
                &ttables,
                &diff_sec,
                DIFF_COLOR_KEYS,
                &ColorLookup {
                    anchors_oklch: &anchors_oklch,
                    anchors_hex: &anchors_hex,
                    ramps: &ramps,
                },
                &mut errors,
            );
            let mut diff_alpha = BTreeMap::new();
            if let Some(tbl) = ttables.get(&diff_sec) {
                for k in DIFF_ALPHA_KEYS {
                    if let Some(v) = get_float(tfile, &diff_sec, tbl, k, &mut errors) {
                        diff_alpha.insert((*k).to_owned(), v);
                    }
                }
            }

            let ansi_sec = format!("themes.{slug}.ansi");
            if let Some(tbl) = ttables.get(&ansi_sec) {
                let mut allowed = Vec::from(ANSI_COLOR_KEYS);
                allowed.extend_from_slice(ANSI_ROLE_KEYS);
                check_allowed_keys(tfile, &ansi_sec, tbl, &allowed, &mut errors);
            }
            let ansi = resolve_color_map(
                tfile,
                &ttables,
                &ansi_sec,
                ANSI_COLOR_KEYS,
                &ColorLookup {
                    anchors_oklch: &anchors_oklch,
                    anchors_hex: &anchors_hex,
                    ramps: &ramps,
                },
                &mut errors,
            );
            let mut ansi_roles = default_ansi_roles.clone();
            if let Some(tbl) = ttables.get(&ansi_sec) {
                for k in ANSI_ROLE_KEYS {
                    if tbl.contains_key(*k)
                        && let Some(v) = get_int(tfile, &ansi_sec, tbl, k, &mut errors)
                    {
                        if !(-1..=15).contains(&v) {
                            errors.push(perr(
                                tfile,
                                1,
                                format!("{ansi_sec}.{k} must be in -1..=15"),
                            ));
                        }
                        ansi_roles.insert((*k).to_owned(), v);
                    }
                }
            }

            let syntax_sec = format!("themes.{slug}.syntax");
            if let Some(tbl) = ttables.get(&syntax_sec) {
                check_allowed_keys(tfile, &syntax_sec, tbl, SYNTAX_KEYS, &mut errors);
            }
            let syntax = resolve_color_map(
                tfile,
                &ttables,
                &syntax_sec,
                SYNTAX_KEYS,
                &ColorLookup {
                    anchors_oklch: &anchors_oklch,
                    anchors_hex: &anchors_hex,
                    ramps: &ramps,
                },
                &mut errors,
            );

            let cvd_sec = format!("cvd_overlay.{slug}");
            let mut cvd_overrides = BTreeMap::new();
            if let Some(tbl) = ttables.get(&cvd_sec) {
                check_allowed_keys(tfile, &cvd_sec, tbl, CVD_OVERRIDE_KEYS, &mut errors);
                for k in CVD_OVERRIDE_KEYS {
                    if let Some(TomlVal::Str(raw, l)) = tbl.get(*k) {
                        let mut visited = HashSet::new();
                        match resolve_color_ref(
                            tfile,
                            raw,
                            *l,
                            &anchors_oklch,
                            &anchors_hex,
                            &ramps,
                            &mut visited,
                        ) {
                            Ok(rc) => {
                                cvd_overrides.insert((*k).to_owned(), rc);
                            }
                            Err(e) => errors.push(e),
                        }
                    }
                }
            }

            themes.insert(
                slug.clone(),
                ThemeResolved {
                    slug: slug.clone(),
                    source_file: (*tfile).to_owned(),
                    polarity,
                    family: theme_to_family.get(&slug).cloned(),
                    capsule_variant,
                    contrast_floor,
                    graphics_floor,
                    disabled_floor,
                    focus_ring_floor,
                    ink_max_l,
                    true_black_canvas,
                    safety_locked,
                    modal_scrim_min_alpha,
                    outer_halo_px,
                    chrome,
                    chrome_alpha,
                    safety,
                    diff,
                    diff_alpha,
                    ansi,
                    ansi_roles,
                    syntax,
                    cvd_overrides,
                },
            );
        }
    }

    // Verify FAMILY_COUNT x 2 + 2 = THEME_COUNT symmetry
    for fam in families.values() {
        if !themes.contains_key(&fam.dark) {
            errors.push(ferr(
                mfile,
                1,
                "TOKEN_FAMILY_ASYMMETRY",
                format!("family `{}` missing dark theme `{}`", fam.slug, fam.dark),
            ));
        }
        if !themes.contains_key(&fam.light) {
            errors.push(ferr(
                mfile,
                1,
                "TOKEN_FAMILY_ASYMMETRY",
                format!("family `{}` missing light theme `{}`", fam.slug, fam.light),
            ));
        }
    }
    for slug in POLARITY_THEMES {
        if !themes.contains_key(*slug) {
            errors.push(ferr(
                mfile,
                1,
                "TOKEN_FAMILY_ASYMMETRY",
                format!("missing canonical theme `{slug}`"),
            ));
        }
    }
    if themes.len() != THEME_COUNT {
        errors.push(ferr(
            mfile,
            1,
            "TOKEN_FAMILY_ASYMMETRY",
            format!(
                "expected exactly {THEME_COUNT} themes, got {}",
                themes.len()
            ),
        ));
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut hash_entries = Vec::with_capacity(1 + sorted_theme_files.len());
    hash_entries.push((mfile, manifest_text));
    for (tfile, ttext) in &sorted_theme_files {
        hash_entries.push((*tfile, *ttext));
    }

    let mut tokens = BrandTokens {
        schema_version,
        schema_sha256: sha256_manifest_files_hex(&hash_entries),
        default_family,
        default_theme,
        system_resolver,
        cvd_preset_alias,
        brand_register_mode,
        family_slugs,
        hc_baselines,
        families,
        aliases,
        deprecated_aliases,
        polarity_themes: POLARITY_THEMES.iter().map(|s| (*s).to_owned()).collect(),
        anchors_oklch,
        anchors_hex,
        ramps,
        safety_capsules,
        themes,
        min_delta_e_ok,
        font_profiles,
        spacing_unit_px,
        radius_sm_px,
        radius_md_px,
        radius_lg_px,
        reduced_motion_ms,
        transition_fast_ms,
        transition_normal_ms,
        max_flash_hz,
        diagnostics: Vec::new(),
    };
    tokens.diagnostics = run_audits(&tokens);
    Ok(tokens)
}

fn check_pair(
    diagnostics: &mut Vec<TokenDiagnostic>,
    theme_slug: &str,
    fg_name: &str,
    fg: &ResolvedColor,
    bg_name: &str,
    bg: Rgb8,
    required: f64,
) {
    let ratio = contrast_ratio(fg.rgb, bg);
    if ratio + 1e-6 < required {
        let shift_msg = match suggest_oklch_l_shift(fg.oklch, bg, required) {
            Some(dl) => format!("; adjust fg OKLCH L by {dl:+.3}"),
            None => String::new(),
        };
        diagnostics.push(TokenDiagnostic {
            file: fg.file.clone(),
            line: fg.line,
            severity: Severity::Error,
            code: "TOKEN_CONTRAST",
            message: format!(
                "theme={theme_slug} pair=({fg_name}, {bg_name}) hex=({}, {}) ratio={ratio:.2} < {required:.2}{shift_msg}",
                fg.rgb.to_hex(),
                bg.to_hex(),
            ),
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn check_apca_pair(
    diagnostics: &mut Vec<TokenDiagnostic>,
    theme_slug: &str,
    fg_name: &str,
    fg: &ResolvedColor,
    bg_name: &str,
    bg: Rgb8,
    required_abs_lc: f64,
    expected_polarity: Option<&str>,
) {
    let lc = apca_lc(fg.rgb, bg);
    let abs_lc = lc.abs();
    let ok = match expected_polarity {
        Some("dark") => lc <= -required_abs_lc + 1e-6,
        Some("light") => lc >= required_abs_lc - 1e-6,
        _ => abs_lc + 1e-6 >= required_abs_lc,
    };
    if !ok {
        diagnostics.push(TokenDiagnostic {
            file: fg.file.clone(),
            line: fg.line,
            severity: Severity::Error,
            code: "TOKEN_APCA",
            message: format!(
                "theme={theme_slug} pair=({fg_name}, {bg_name}) hex=({}, {}) apca_lc={lc:+.2} (|Lc|={abs_lc:.2} < {required_abs_lc:.1})",
                fg.rgb.to_hex(),
                bg.to_hex(),
            ),
        });
    }
}

fn run_audits(tokens: &BrandTokens) -> Vec<TokenDiagnostic> {
    let mut diags = Vec::new();
    let cvd_kinds = [
        ("protan", CvdKind::Protan),
        ("deutan", CvdKind::Deutan),
        ("tritan", CvdKind::Tritan),
    ];

    // Pairwise canvas separation across all 10 dark family canvases and 10 light family canvases.
    for is_dark in [true, false] {
        let mut canvases: Vec<(&str, &ResolvedColor)> = Vec::new();
        for fam in tokens.families.values() {
            let slug = if is_dark { &fam.dark } else { &fam.light };
            if let Some(t) = tokens.themes.get(slug)
                && let Some(bg) = t.chrome.get("bg_canvas")
            {
                canvases.push((slug.as_str(), bg));
            }
        }
        for i in 0..canvases.len() {
            for j in (i + 1)..canvases.len() {
                let (s1, c1) = canvases[i];
                let (s2, c2) = canvases[j];
                let de = delta_e_ok(c1.rgb, c2.rgb);
                if de + 1e-6 < MIN_CANVAS_PAIRWISE_DELTA_E_OK {
                    diags.push(TokenDiagnostic {
                        file: c1.file.clone(),
                        line: c1.line,
                        severity: Severity::Error,
                        code: "TOKEN_CANVAS_COLLISION",
                        message: format!(
                            "themes ({s1}, {s2}) canvases ({}, {}) delta_e_ok={de:.4} < {MIN_CANVAS_PAIRWISE_DELTA_E_OK:.3}",
                            c1.rgb.to_hex(),
                            c2.rgb.to_hex(),
                        ),
                    });
                }
            }
        }
    }

    for slug in POLARITY_THEMES {
        let Some(t) = tokens.themes.get(*slug) else {
            continue;
        };
        let Some(bg_canvas) = t.chrome.get("bg_canvas") else {
            continue;
        };
        let Some(bg_elevated) = t.chrome.get("bg_elevated") else {
            continue;
        };
        let Some(bg_recessed) = t.chrome.get("bg_recessed") else {
            continue;
        };
        let Some(bg_overlay) = t.chrome.get("bg_overlay") else {
            continue;
        };

        let all_surfaces = [
            ("bg_canvas", bg_canvas.rgb),
            ("bg_recessed", bg_recessed.rgb),
            ("bg_elevated", bg_elevated.rgb),
            ("bg_overlay", bg_overlay.rgb),
        ];

        // Enforce true_black_canvas flag (e.g. shunya-dark OLED canvas must be #000000).
        if t.true_black_canvas && bg_canvas.rgb != (Rgb8 { r: 0, g: 0, b: 0 }) {
            diags.push(TokenDiagnostic {
                file: bg_canvas.file.clone(),
                line: bg_canvas.line,
                severity: Severity::Error,
                code: "TOKEN_CONTRAST",
                message: format!(
                    "theme={slug} sets true_black_canvas=true so bg_canvas must be #000000, got {}",
                    bg_canvas.rgb.to_hex()
                ),
            });
        }

        // Generic ink_max_l ceiling on fg_primary (protects OLED and low-halation themes).
        if let Some(fg_primary) = t.chrome.get("fg_primary") {
            let l = rgb8_to_oklch(fg_primary.rgb)[0];
            if l > t.ink_max_l + 1e-4 {
                diags.push(TokenDiagnostic {
                    file: fg_primary.file.clone(),
                    line: fg_primary.line,
                    severity: Severity::Error,
                    code: "TOKEN_CONTRAST",
                    message: format!(
                        "theme={slug} fg_primary OKLCH L={l:.3} exceeds ink_max_l={:.3}",
                        t.ink_max_l
                    ),
                });
            }
        }

        // Standard chrome text checks across all 4 elevation surfaces
        for (bg_name, bg) in all_surfaces {
            for fg_key in ["fg_primary", "fg_secondary", "fg_muted"] {
                if let Some(fg) = t.chrome.get(fg_key) {
                    check_pair(&mut diags, slug, fg_key, fg, bg_name, bg, t.contrast_floor);
                }
            }
        }
        // Perceptual APCA-W3 (0.0.98G-4g) chrome text checks
        let primary_apca_floor = if HC_BASELINES.contains(slug) {
            APCA_LC_HC_MIN
        } else {
            APCA_LC_CODE_MIN
        };
        if let Some(fg) = t.chrome.get("fg_primary") {
            for (bg_name, bg) in [
                ("bg_canvas", bg_canvas.rgb),
                ("bg_recessed", bg_recessed.rgb),
            ] {
                check_apca_pair(
                    &mut diags,
                    slug,
                    "fg_primary",
                    fg,
                    bg_name,
                    bg,
                    primary_apca_floor,
                    Some(t.polarity.as_str()),
                );
            }
        }
        for fg_key in ["fg_secondary", "fg_muted"] {
            if let Some(fg) = t.chrome.get(fg_key) {
                check_apca_pair(
                    &mut diags,
                    slug,
                    fg_key,
                    fg,
                    "bg_canvas",
                    bg_canvas.rgb,
                    APCA_LC_UI_MIN,
                    Some(t.polarity.as_str()),
                );
            }
        }
        if let (Some(fg), Some(bg)) = (t.chrome.get("fg_inverse"), t.chrome.get("fg_primary")) {
            check_pair(
                &mut diags,
                slug,
                "fg_inverse",
                fg,
                "fg_primary",
                bg.rgb,
                t.contrast_floor,
            );
        }
        if let (Some(fg), Some(bg)) = (
            t.chrome.get("accent_on_primary"),
            t.chrome.get("accent_primary"),
        ) {
            check_pair(
                &mut diags,
                slug,
                "accent_on_primary",
                fg,
                "accent_primary",
                bg.rgb,
                t.contrast_floor,
            );
        }
        if let Some(fg) = t.chrome.get("fg_disabled") {
            check_pair(
                &mut diags,
                slug,
                "fg_disabled",
                fg,
                "bg_canvas",
                bg_canvas.rgb,
                t.disabled_floor,
            );
        }
        for key in ["border_subtle", "border_default"] {
            if let Some(border) = t.chrome.get(key) {
                check_pair(
                    &mut diags,
                    slug,
                    key,
                    border,
                    "bg_canvas",
                    bg_canvas.rgb,
                    t.graphics_floor,
                );
            }
        }
        if let Some(fr) = t.chrome.get("focus_ring") {
            for (bg_name, bg) in [
                ("bg_canvas", bg_canvas.rgb),
                ("bg_elevated", bg_elevated.rgb),
            ] {
                check_pair(
                    &mut diags,
                    slug,
                    "focus_ring",
                    fr,
                    bg_name,
                    bg,
                    t.focus_ring_floor,
                );
            }
        }
        // Status checks across bg_canvas, bg_recessed, AND bg_elevated.
        for key in ["status_pass", "status_warn", "status_fail", "status_info"] {
            if let Some(fg) = t.chrome.get(key) {
                for (bg_name, bg) in [
                    ("bg_canvas", bg_canvas.rgb),
                    ("bg_recessed", bg_recessed.rgb),
                    ("bg_elevated", bg_elevated.rgb),
                ] {
                    check_pair(&mut diags, slug, key, fg, bg_name, bg, t.contrast_floor);
                }
            }
        }
        if let Some(mbg) = t.chrome.get("mermaid_bg") {
            if let Some(mfg) = t.chrome.get("mermaid_fg") {
                check_pair(
                    &mut diags,
                    slug,
                    "mermaid_fg",
                    mfg,
                    "mermaid_bg",
                    mbg.rgb,
                    t.contrast_floor,
                );
            }
            if let Some(medge) = t.chrome.get("mermaid_edge") {
                check_pair(
                    &mut diags,
                    slug,
                    "mermaid_edge",
                    medge,
                    "mermaid_bg",
                    mbg.rgb,
                    t.graphics_floor,
                );
            }
            if let Some(macc) = t.chrome.get("mermaid_accent") {
                check_pair(
                    &mut diags,
                    slug,
                    "mermaid_accent",
                    macc,
                    "mermaid_bg",
                    mbg.rgb,
                    t.contrast_floor,
                );
            }
        }

        // Alpha-blended hover and selection surfaces
        if let (Some(hover), Some(alpha), Some(fg)) = (
            t.chrome.get("bg_hover"),
            t.chrome_alpha.get("bg_hover_alpha"),
            t.chrome.get("fg_primary"),
        ) {
            let comp = blend_srgb(hover.rgb, *alpha, bg_canvas.rgb);
            check_pair(
                &mut diags,
                slug,
                "fg_primary",
                fg,
                "blend(bg_hover,bg_canvas)",
                comp,
                t.contrast_floor,
            );
        }
        let sel_blended = t
            .chrome
            .get("bg_selection")
            .zip(t.chrome_alpha.get("bg_selection_alpha"))
            .map(|(sel, alpha)| blend_srgb(sel.rgb, *alpha, bg_canvas.rgb));
        if let (Some(comp), Some(fg)) = (sel_blended, t.chrome.get("fg_primary")) {
            check_pair(
                &mut diags,
                slug,
                "fg_primary",
                fg,
                "blend(bg_selection,bg_canvas)",
                comp,
                t.contrast_floor,
            );
        }

        // Syntax roles on bg_canvas AND blended bg_selection
        for key in SYNTAX_KEYS {
            if let Some(fg) = t.syntax.get(*key) {
                check_pair(
                    &mut diags,
                    slug,
                    key,
                    fg,
                    "bg_canvas",
                    bg_canvas.rgb,
                    t.contrast_floor,
                );
                if let Some(comp) = sel_blended {
                    check_pair(
                        &mut diags,
                        slug,
                        key,
                        fg,
                        "blend(bg_selection,bg_canvas)",
                        comp,
                        t.contrast_floor,
                    );
                }
            }
        }

        // ANSI 0..=15 + terminal fg + ANSI-256 contrast & role non-collision
        if let Some(term_bg) = t.ansi.get("terminal_bg") {
            if let Some(term_fg) = t.ansi.get("terminal_fg") {
                check_pair(
                    &mut diags,
                    slug,
                    "terminal_fg",
                    term_fg,
                    "terminal_bg",
                    term_bg.rgb,
                    t.contrast_floor,
                );
            }
            if let (Some(cbg), Some(cfg)) = (t.ansi.get("cursor_bg"), t.ansi.get("cursor_fg")) {
                check_pair(
                    &mut diags,
                    slug,
                    "cursor_fg",
                    cfg,
                    "cursor_bg",
                    cbg.rgb,
                    t.contrast_floor,
                );
            }
            let q_bg = xterm256_rgb(quantize_ansi256(term_bg.rgb));
            for idx in 0..=15u8 {
                let key = format!("color_{idx}");
                if let Some(col) = t.ansi.get(&key) {
                    if idx == 0 && col.rgb == term_bg.rgb {
                        continue;
                    }
                    check_pair(
                        &mut diags,
                        slug,
                        &key,
                        col,
                        "terminal_bg",
                        term_bg.rgb,
                        t.contrast_floor,
                    );
                    if idx >= 1 {
                        let q_col = xterm256_rgb(quantize_ansi256(col.rgb));
                        let ratio = contrast_ratio(q_col, q_bg);
                        if ratio + 1e-6 < t.graphics_floor {
                            diags.push(TokenDiagnostic {
                                file: col.file.clone(),
                                line: col.line,
                                severity: Severity::Error,
                                code: "TOKEN_CONTRAST",
                                message: format!(
                                    "theme={slug} ansi256({key}) {} on ansi256(terminal_bg) {} ratio={ratio:.2} < {:.2}",
                                    q_col.to_hex(),
                                    q_bg.to_hex(),
                                    t.graphics_floor,
                                ),
                            });
                        }
                    }
                }
            }
            // Semantic ANSI-256 non-collision check for color_1..=4 (fail/pass/warn/info).
            let mut sem_indices: Vec<(u8, u8, &ResolvedColor)> = Vec::new();
            for role_idx in 1..=4u8 {
                if let Some(col) = t.ansi.get(&format!("color_{role_idx}")) {
                    sem_indices.push((role_idx, quantize_ansi256(col.rgb), col));
                }
            }
            for i in 0..sem_indices.len() {
                for j in (i + 1)..sem_indices.len() {
                    if sem_indices[i].1 == sem_indices[j].1 {
                        diags.push(TokenDiagnostic {
                            file: sem_indices[i].2.file.clone(),
                            line: sem_indices[i].2.line,
                            severity: Severity::Error,
                            code: "TOKEN_ANSI256_COLLISION",
                            message: format!(
                                "theme={slug} ansi256(color_{}) and ansi256(color_{}) collide on index {}",
                                sem_indices[i].0, sem_indices[j].0, sem_indices[i].1
                            ),
                        });
                    }
                }
            }
            if let Some(term_fg) = t.ansi.get("terminal_fg") {
                let q_fg = xterm256_rgb(quantize_ansi256(term_fg.rgb));
                let ratio = contrast_ratio(q_fg, q_bg);
                if ratio + 1e-6 < t.contrast_floor {
                    diags.push(TokenDiagnostic {
                        file: term_fg.file.clone(),
                        line: term_fg.line,
                        severity: Severity::Error,
                        code: "TOKEN_CONTRAST",
                        message: format!(
                            "theme={slug} ansi256(terminal_fg) {} on ansi256(terminal_bg) {} ratio={ratio:.2} < {:.2}",
                            q_fg.to_hex(),
                            q_bg.to_hex(),
                            t.contrast_floor,
                        ),
                    });
                }
            }
        }

        // Diff blended pairs (*_bg, *_word_bg, and *_gutter on bg_canvas)
        for prefix in ["add", "del", "change", "conflict", "hunk"] {
            let bg_key = format!("{prefix}_bg");
            let alpha_key = format!("{prefix}_bg_alpha");
            let fg_key = format!("{prefix}_fg");
            if let (Some(dbg), Some(da), Some(dfg)) = (
                t.diff.get(&bg_key),
                t.diff_alpha.get(&alpha_key),
                t.diff.get(&fg_key),
            ) {
                let comp = blend_srgb(dbg.rgb, *da, bg_canvas.rgb);
                check_pair(
                    &mut diags,
                    slug,
                    &fg_key,
                    dfg,
                    &format!("blend({bg_key})"),
                    comp,
                    t.contrast_floor,
                );
            }
            let wbg_key = format!("{prefix}_word_bg");
            let wa_key = format!("{prefix}_word_bg_alpha");
            if let (Some(wbg), Some(wa), Some(dfg)) = (
                t.diff.get(&wbg_key),
                t.diff_alpha.get(&wa_key),
                t.diff.get(&fg_key),
            ) {
                let comp = blend_srgb(wbg.rgb, *wa, bg_canvas.rgb);
                check_pair(
                    &mut diags,
                    slug,
                    &fg_key,
                    dfg,
                    &format!("blend({wbg_key})"),
                    comp,
                    t.contrast_floor,
                );
            }
            let gutter_key = format!("{prefix}_gutter");
            if let Some(gutter) = t.diff.get(&gutter_key) {
                check_pair(
                    &mut diags,
                    slug,
                    &gutter_key,
                    gutter,
                    "bg_canvas",
                    bg_canvas.rgb,
                    t.graphics_floor,
                );
            }
        }

        // Safety Capsule pairs (hoisted capsule checked against every theme using it!)
        let cap_floor = if HC_BASELINES.contains(slug) {
            7.0
        } else {
            4.5
        };
        let capsule_triples = [
            ("cedar_fg", "cedar_bg", "cedar_border"),
            ("tainted_fg", "tainted_bg", "tainted_border"),
            ("tier1_fg", "tier1_bg", "tier1_border"),
            ("tier2_fg", "tier2_bg", "tier2_border"),
            ("tier3_fg", "tier3_bg", "tier3_border"),
            ("egress_fg", "egress_bg", "egress_border"),
            ("breaker_fg", "breaker_bg", "breaker_border"),
            ("punycode_fg", "punycode_bg", "punycode_border"),
            ("toolgate_fg", "toolgate_bg", "toolgate_border"),
            ("tv_readonly_fg", "tv_readonly_bg", "tv_readonly_border"),
        ];
        for (fg_k, bg_k, br_k) in capsule_triples {
            if let (Some(fg), Some(bg), Some(br)) =
                (t.safety.get(fg_k), t.safety.get(bg_k), t.safety.get(br_k))
            {
                check_pair(&mut diags, slug, fg_k, fg, bg_k, bg.rgb, cap_floor);
                check_apca_pair(
                    &mut diags,
                    slug,
                    fg_k,
                    fg,
                    bg_k,
                    bg.rgb,
                    APCA_LC_CODE_MIN,
                    None,
                );
                check_pair(&mut diags, slug, br_k, br, bg_k, bg.rgb, t.graphics_floor);
            }
        }
        for key in ["cedar_non_reversible", "cedar_deny", "cedar_allow"] {
            if let (Some(fg), Some(bg)) = (t.safety.get(key), t.safety.get("cedar_bg")) {
                check_pair(&mut diags, slug, key, fg, "cedar_bg", bg.rgb, cap_floor);
                check_apca_pair(
                    &mut diags,
                    slug,
                    key,
                    fg,
                    "cedar_bg",
                    bg.rgb,
                    APCA_LC_CODE_MIN,
                    None,
                );
            }
        }
        // outer_halo and focus_ring_fg across all 4 elevation surfaces of this theme
        if let Some(halo) = t.safety.get("outer_halo") {
            for (bg_name, bg) in all_surfaces {
                check_pair(
                    &mut diags,
                    slug,
                    "safety.outer_halo",
                    halo,
                    bg_name,
                    bg,
                    t.graphics_floor,
                );
            }
        }
        if let Some(fr) = t.safety.get("focus_ring_fg") {
            for (bg_name, bg) in all_surfaces {
                check_pair(
                    &mut diags,
                    slug,
                    "safety.focus_ring_fg",
                    fr,
                    bg_name,
                    bg,
                    t.focus_ring_floor,
                );
            }
        }
        // Anti-camouflage separation between chrome accents/borders and capsule cedar_border
        if let Some(cedar_br) = t.safety.get("cedar_border") {
            for chrome_key in ["accent_primary", "border_default"] {
                if let Some(ch) = t.chrome.get(chrome_key) {
                    let de = delta_e_ok(ch.rgb, cedar_br.rgb);
                    if de + 1e-6 < MIN_CAMOUFLAGE_DELTA_E_OK {
                        diags.push(TokenDiagnostic {
                            file: ch.file.clone(),
                            line: ch.line,
                            severity: Severity::Error,
                            code: "TOKEN_CAMOUFLAGE",
                            message: format!(
                                "theme={slug} ({chrome_key}, safety.cedar_border) normal delta_e_ok={de:.3} < {MIN_CAMOUFLAGE_DELTA_E_OK:.2}"
                            ),
                        });
                    }
                    for (cvd_name, kind) in cvd_kinds {
                        let cde = cvd_delta_e_ok(ch.rgb, cedar_br.rgb, kind);
                        if cde + 1e-6 < MIN_CAMOUFLAGE_DELTA_E_OK {
                            diags.push(TokenDiagnostic {
                                file: ch.file.clone(),
                                line: ch.line,
                                severity: Severity::Error,
                                code: "TOKEN_CAMOUFLAGE",
                                message: format!(
                                    "theme={slug} ({cvd_name}) ({chrome_key}, safety.cedar_border) delta_e_ok={cde:.3} < {MIN_CAMOUFLAGE_DELTA_E_OK:.2}"
                                ),
                            });
                        }
                    }
                }
            }
        }

        // CVD audit — base theme (advisory warnings)
        for (a_k, b_k) in [
            ("status_pass", "status_fail"),
            ("status_pass", "status_warn"),
        ] {
            if let (Some(a), Some(b)) = (t.chrome.get(a_k), t.chrome.get(b_k)) {
                for (cvd_name, kind) in cvd_kinds {
                    let de = cvd_delta_e_ok(a.rgb, b.rgb, kind);
                    if de < tokens.min_delta_e_ok {
                        diags.push(TokenDiagnostic {
                            file: a.file.clone(),
                            line: a.line,
                            severity: Severity::Warning,
                            code: "TOKEN_CVD",
                            message: format!(
                                "theme={slug} ({cvd_name}) base pair ({a_k}, {b_k}) delta_e_ok={de:.3} < {:.2} (use cvd_safe=true)",
                                tokens.min_delta_e_ok
                            ),
                        });
                    }
                }
            }
        }

        // CVD audit — Safety Capsule pairs (hard error)
        if let (Some(allow), Some(deny)) = (t.safety.get("cedar_allow"), t.safety.get("cedar_deny"))
        {
            for (cvd_name, kind) in cvd_kinds {
                let de = cvd_delta_e_ok(allow.rgb, deny.rgb, kind);
                if de < tokens.min_delta_e_ok {
                    diags.push(TokenDiagnostic {
                        file: allow.file.clone(),
                        line: allow.line,
                        severity: Severity::Error,
                        code: "TOKEN_CVD",
                        message: format!(
                            "theme={slug} ({cvd_name}) safety_capsule (cedar_allow, cedar_deny) delta_e_ok={de:.3} < {:.2}",
                            tokens.min_delta_e_ok
                        ),
                    });
                }
            }
        }

        // CVD-safe materialized overlay checks (hard errors)
        let eff_pass = t
            .cvd_overrides
            .get("status_pass")
            .or_else(|| t.chrome.get("status_pass"));
        let eff_fail = t
            .cvd_overrides
            .get("status_fail")
            .or_else(|| t.chrome.get("status_fail"));
        let eff_warn = t
            .cvd_overrides
            .get("status_warn")
            .or_else(|| t.chrome.get("status_warn"));
        let eff_info = t
            .cvd_overrides
            .get("status_info")
            .or_else(|| t.chrome.get("status_info"));
        let eff_add = t
            .cvd_overrides
            .get("diff_add_fg")
            .or_else(|| t.diff.get("add_fg"));
        let eff_del = t
            .cvd_overrides
            .get("diff_del_fg")
            .or_else(|| t.diff.get("del_fg"));
        let eff_chg = t
            .cvd_overrides
            .get("diff_change_fg")
            .or_else(|| t.diff.get("change_fg"));
        let eff_add_gutter = t
            .cvd_overrides
            .get("diff_add_gutter")
            .or_else(|| t.diff.get("add_gutter"));
        let eff_del_gutter = t
            .cvd_overrides
            .get("diff_del_gutter")
            .or_else(|| t.diff.get("del_gutter"));
        let eff_chg_gutter = t
            .cvd_overrides
            .get("diff_change_gutter")
            .or_else(|| t.diff.get("change_gutter"));
        let eff_add_bg = t
            .cvd_overrides
            .get("diff_add_bg")
            .or_else(|| t.diff.get("add_bg"));

        for (name, col_opt) in [
            ("cvd.status_pass", eff_pass),
            ("cvd.status_fail", eff_fail),
            ("cvd.status_warn", eff_warn),
            ("cvd.status_info", eff_info),
        ] {
            if let Some(col) = col_opt {
                for (bg_name, bg) in [
                    ("bg_canvas", bg_canvas.rgb),
                    ("bg_recessed", bg_recessed.rgb),
                    ("bg_elevated", bg_elevated.rgb),
                ] {
                    check_pair(&mut diags, slug, name, col, bg_name, bg, t.contrast_floor);
                }
            }
        }
        for (name, col_opt) in [
            ("cvd.diff_add_gutter", eff_add_gutter),
            ("cvd.diff_del_gutter", eff_del_gutter),
            ("cvd.diff_change_gutter", eff_chg_gutter),
        ] {
            if let Some(col) = col_opt {
                check_pair(
                    &mut diags,
                    slug,
                    name,
                    col,
                    "bg_canvas",
                    bg_canvas.rgb,
                    t.graphics_floor,
                );
            }
        }
        for (name, col_opt, dbg_opt, a_k) in [
            ("cvd.diff_add_fg", eff_add, eff_add_bg, "add_bg_alpha"),
            (
                "cvd.diff_del_fg",
                eff_del,
                t.diff.get("del_bg"),
                "del_bg_alpha",
            ),
            (
                "cvd.diff_change_fg",
                eff_chg,
                t.diff.get("change_bg"),
                "change_bg_alpha",
            ),
        ] {
            if let (Some(col), Some(dbg), Some(da)) = (col_opt, dbg_opt, t.diff_alpha.get(a_k)) {
                let comp = blend_srgb(dbg.rgb, *da, bg_canvas.rgb);
                check_pair(
                    &mut diags,
                    slug,
                    name,
                    col,
                    "blend(diff_bg)",
                    comp,
                    t.contrast_floor,
                );
            }
        }

        for (pair_label, a_opt, b_opt) in [
            ("cvd(status_pass, status_fail)", eff_pass, eff_fail),
            ("cvd(status_pass, status_warn)", eff_pass, eff_warn),
            ("cvd(diff_add_fg, diff_del_fg)", eff_add, eff_del),
            (
                "cvd(diff_add_gutter, diff_del_gutter)",
                eff_add_gutter,
                eff_del_gutter,
            ),
        ] {
            if let (Some(a), Some(b)) = (a_opt, b_opt) {
                for (cvd_name, kind) in cvd_kinds {
                    let de = cvd_delta_e_ok(a.rgb, b.rgb, kind);
                    if de < tokens.min_delta_e_ok {
                        diags.push(TokenDiagnostic {
                            file: a.file.clone(),
                            line: a.line,
                            severity: Severity::Error,
                            code: "TOKEN_CVD",
                            message: format!(
                                "theme={slug} ({cvd_name}) {pair_label} delta_e_ok={de:.3} < {:.2}",
                                tokens.min_delta_e_ok
                            ),
                        });
                    }
                }
            }
        }
    }

    let all_slugs: Vec<&str> = POLARITY_THEMES
        .iter()
        .chain(HC_BASELINES.iter())
        .copied()
        .collect();
    diags.extend(audit_diff_washout(tokens, &all_slugs));
    diags.extend(audit_accent_warn_collision(
        tokens,
        &["sharbh-dark", "sharbh-light"],
    ));

    diags
}

fn insert_anchor_and_ramp_hexes(tokens: &BrandTokens, set: &mut HashSet<String>) {
    for (rgb, _) in tokens.anchors_hex.values() {
        set.insert(rgb.to_hex());
    }
    for (lch, _) in tokens.anchors_oklch.values() {
        set.insert(clamp_chroma_to_srgb(lch[0], lch[1], lch[2]).to_hex());
    }
    for hue_map in tokens.ramps.values() {
        for (lch, _) in hue_map.values() {
            set.insert(clamp_chroma_to_srgb(lch[0], lch[1], lch[2]).to_hex());
        }
    }
    for cap in tokens.safety_capsules.values() {
        for col in cap.colors.values() {
            set.insert(col.rgb.to_hex());
        }
    }
}

fn insert_theme_hexes(theme: &ThemeResolved, set: &mut HashSet<String>) {
    for map in [
        &theme.chrome,
        &theme.safety,
        &theme.diff,
        &theme.ansi,
        &theme.syntax,
        &theme.cvd_overrides,
    ] {
        for col in map.values() {
            set.insert(col.rgb.to_hex());
        }
    }
}

fn slug_to_theme_variant(slug: &str) -> &'static str {
    match slug {
        "sharbh-dark" => "ThemeId::SharbhDark",
        "sharbh-light" => "ThemeId::SharbhLight",
        "patra-dark" => "ThemeId::PatraDark",
        "patra-light" => "ThemeId::PatraLight",
        "sandhya-dark" => "ThemeId::SandhyaDark",
        "sandhya-light" => "ThemeId::SandhyaLight",
        "shunya-dark" => "ThemeId::ShunyaDark",
        "shunya-light" => "ThemeId::ShunyaLight",
        "sutra-dark" => "ThemeId::SutraDark",
        "sutra-light" => "ThemeId::SutraLight",
        "aranya-dark" => "ThemeId::AranyaDark",
        "aranya-light" => "ThemeId::AranyaLight",
        "loha-dark" => "ThemeId::LohaDark",
        "loha-light" => "ThemeId::LohaLight",
        "yantra-dark" => "ThemeId::YantraDark",
        "yantra-light" => "ThemeId::YantraLight",
        "shulni-dark" => "ThemeId::ShulniDark",
        "shulni-light" => "ThemeId::ShulniLight",
        "prangri-dark" => "ThemeId::PrangriDark",
        "prangri-light" => "ThemeId::PrangriLight",
        "mandrh-dark" => "ThemeId::MandrhDark",
        "mandrh-light" => "ThemeId::MandrhLight",
        "hc-dark" => "ThemeId::HcDark",
        "hc-light" => "ThemeId::HcLight",
        other => unreachable!("unexpected token slug: {other}"),
    }
}

fn slug_to_capsule_variant(variant: &str) -> &'static str {
    match variant {
        "dark" => "SafetyCapsuleVariant::Dark",
        "light" => "SafetyCapsuleVariant::Light",
        "hc-dark" => "SafetyCapsuleVariant::HcDark",
        "hc-light" => "SafetyCapsuleVariant::HcLight",
        other => unreachable!("unexpected capsule variant: {other}"),
    }
}

fn family_to_variant(fam: &str) -> &'static str {
    match fam {
        "sharbh" => "ThemeFamily::Sharbh",
        "patra" => "ThemeFamily::Patra",
        "sandhya" => "ThemeFamily::Sandhya",
        "shunya" => "ThemeFamily::Shunya",
        "sutra" => "ThemeFamily::Sutra",
        "aranya" => "ThemeFamily::Aranya",
        "loha" => "ThemeFamily::Loha",
        "yantra" => "ThemeFamily::Yantra",
        "shulni" => "ThemeFamily::Shulni",
        "prangri" => "ThemeFamily::Prangri",
        "mandrh" => "ThemeFamily::Mandrh",
        other => unreachable!("unexpected family slug: {other}"),
    }
}

impl BrandTokens {
    pub fn all_known_hexes(&self) -> HashSet<String> {
        let mut set = HashSet::new();
        insert_anchor_and_ramp_hexes(self, &mut set);
        for theme in self.themes.values() {
            insert_theme_hexes(theme, &mut set);
        }
        set
    }

    pub fn svg_known_hexes_for(&self, rel: &str) -> HashSet<String> {
        let mut set = HashSet::new();
        insert_anchor_and_ramp_hexes(self, &mut set);
        let pair = if rel.contains("mandrh-") {
            ["mandrh-dark", "mandrh-light"]
        } else if rel.contains("prangri-") {
            ["prangri-dark", "prangri-light"]
        } else if rel.contains("shulni-") {
            ["shulni-dark", "shulni-light"]
        } else {
            ["sharbh-dark", "sharbh-light"]
        };
        for slug in pair {
            if let Some(theme) = self.themes.get(slug) {
                insert_theme_hexes(theme, &mut set);
            }
        }
        set
    }

    pub fn render_design_frontmatter(&self, version: &str) -> String {
        let mut out = String::new();
        out.push_str("---\n");
        out.push_str("# GENERATED FROM brand/tokens.toml + brand/themes/*.toml\n");
        let _ = writeln!(out, "schema_version: {}", self.schema_version);
        let _ = writeln!(out, "version: \"{version}\"");
        let _ = writeln!(out, "tokens_schema_sha256: \"{}\"", self.schema_sha256);
        let _ = writeln!(out, "default_family: \"{}\"", self.default_family);
        let _ = writeln!(out, "default_theme: \"{}\"", self.default_theme);
        let _ = writeln!(out, "family_count: {}", self.family_slugs.len());
        let _ = writeln!(out, "theme_count: {}", self.themes.len());
        let _ = writeln!(out, "system_resolver: \"{}\"", self.system_resolver);
        let _ = writeln!(out, "cvd_preset_alias: \"{}\"", self.cvd_preset_alias);
        if let Some(ref mode) = self.brand_register_mode {
            let _ = writeln!(out, "brand_register_mode: \"{mode}\"");
        }
        out.push_str("families:\n");
        for slug in &self.family_slugs {
            let _ = writeln!(out, "  - \"{slug}\"");
        }
        out.push_str("hc_baselines:\n");
        for slug in &self.hc_baselines {
            let _ = writeln!(out, "  - \"{slug}\"");
        }
        out.push_str("deprecated_aliases:\n");
        for (k, v) in &self.deprecated_aliases {
            let _ = writeln!(out, "  \"{k}\": \"{v}\"");
        }
        let _ = writeln!(out, "min_delta_e_ok: {:.2}", self.min_delta_e_ok);
        out.push_str("font_profiles:\n");
        for slug in self.font_profiles.keys() {
            let _ = writeln!(out, "  - \"{slug}\"");
        }
        let _ = writeln!(out, "spacing_unit_px: {}", self.spacing_unit_px);
        let _ = writeln!(out, "reduced_motion_ms: {}", self.reduced_motion_ms);
        let _ = writeln!(out, "max_flash_hz: {}", self.max_flash_hz);
        out.push_str("---");
        out
    }

    pub fn render_palette_table(&self) -> String {
        let rows = [
            (
                "obsidian-slate",
                "Primary canvas, crest background, and desktop surface.",
            ),
            (
                "deep-void",
                "Recessed panel, terminal frame, and status bar surface.",
            ),
            (
                "forged-rust",
                "Primary brand accent, lion mane, and active selection.",
            ),
            (
                "molten-amber",
                "Golden wings, warning state, and approval wait.",
            ),
            (
                "luminous-gold",
                "Wing highlights, active focus ring, and `Tier 1` accent.",
            ),
            (
                "crimson-fury",
                "`Fail`, `Blocked`, `Non-Reversible`, and breaker open (`#DC2626` for `>= 3:1` fills only).",
            ),
            (
                "storm-cobalt",
                "`Thinking`, `Running Tool`, network activity, and cluster burst.",
            ),
            (
                "emerald-seal",
                "`Pass`, `Completed`, `Local-Full`, and airgap seal.",
            ),
            (
                "silver-crescent",
                "Primary ink, crescent moon, and Trishula steel.",
            ),
            (
                "muted-ash",
                "Secondary labels, `Skipped`, `Idle`, and inactive glyphs.",
            ),
        ];
        let mut out = String::from(
            "| Token Name | Dark Hex | Light Hex | Semantic Role |\n| :--- | :--- | :--- | :--- |",
        );
        for (name, role) in rows {
            let dark_hex = self
                .anchors_hex
                .get(&format!("{name}-dark"))
                .map(|(c, _)| c.to_hex())
                .unwrap_or_default();
            let light_hex = self
                .anchors_hex
                .get(&format!("{name}-light"))
                .map(|(c, _)| c.to_hex())
                .unwrap_or_default();
            let _ = write!(
                out,
                "\n| `{name}` | `{dark_hex}` | `{light_hex}` | {role} |"
            );
        }
        out
    }

    pub fn render_families_table(&self) -> String {
        let mut out = String::from(
            "| Family | Dark Theme | Light Theme | Syntax Strategy | Role |\n| :--- | :--- | :--- | :--- | :--- |",
        );
        for slug in &self.family_slugs {
            let Some(fam) = self.families.get(slug) else {
                continue;
            };
            let _ = write!(
                out,
                "\n| `{}` | `{}` | `{}` | `{}` | {} |",
                fam.slug, fam.dark, fam.light, fam.syntax_strategy, fam.subtitle
            );
        }
        out
    }

    pub fn render_themes_table(&self) -> String {
        let mut out = String::from(
            "| Theme Slug | Polarity | Family | Text Floor | `bg_canvas` | `fg_primary` | `accent_primary` | Capsule |\n| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        );
        for slug in POLARITY_THEMES {
            let Some(t) = self.themes.get(*slug) else {
                continue;
            };
            let family = t.family.as_deref().unwrap_or("baseline-hc");
            let bg = t
                .chrome
                .get("bg_canvas")
                .map(|c| c.rgb.to_hex())
                .unwrap_or_default();
            let fg = t
                .chrome
                .get("fg_primary")
                .map(|c| c.rgb.to_hex())
                .unwrap_or_default();
            let acc = t
                .chrome
                .get("accent_primary")
                .map(|c| c.rgb.to_hex())
                .unwrap_or_default();
            let _ = write!(
                out,
                "\n| `{slug}` | `{}` | `{family}` | `>= {:.1}:1` | `{bg}` | `{fg}` | `{acc}` | `{}` |",
                t.polarity, t.contrast_floor, t.capsule_variant
            );
        }
        out
    }

    pub fn render_fonts_table(&self) -> String {
        let mut out = String::from(
            "| Profile Slug | Source | SPDX | UI Family | Monospace Family |\n| :--- | :--- | :--- | :--- | :--- |",
        );
        for profile in self.font_profiles.values() {
            let spdx = profile.spdx.as_deref().unwrap_or("Host OS");
            let _ = write!(
                out,
                "\n| `{}` | `{}` | `{spdx}` | `{}` | `{}` |",
                profile.slug, profile.source, profile.ui_family, profile.mono_family
            );
        }
        out
    }

    pub fn sync_svg_palette_blocks(&self, svg_text: &str) -> (String, bool) {
        let mut out = svg_text.to_owned();
        let mut changed = false;
        let def_fam = self.families.get(&self.default_family);
        let dark_slug = def_fam.map(|f| f.dark.as_str()).unwrap_or("sharbh-dark");
        let light_slug = def_fam.map(|f| f.light.as_str()).unwrap_or("sharbh-light");
        for (marker, theme_slug) in [
            ("svg_palette_dark", dark_slug),
            ("svg_palette_light", light_slug),
        ] {
            let start_tag = format!("/* srx:sync:start:{marker} */");
            let end_tag = format!("/* srx:sync:end:{marker} */");
            let Some(start_pos) = out.find(&start_tag) else {
                continue;
            };
            let after_start = start_pos + start_tag.len();
            let Some(rel_end) = out[after_start..].find(&end_tag) else {
                continue;
            };
            let end_pos = after_start + rel_end;
            let Some(t) = self.themes.get(theme_slug) else {
                continue;
            };
            let get_hex = |k: &str| {
                t.chrome
                    .get(k)
                    .map(|c| c.rgb.to_hex())
                    .unwrap_or_else(|| "#000000".to_owned())
            };
            let rendered = format!(
                "\n      :root {{ --srx-bg: {}; --srx-recessed: {}; --srx-elevated: {}; --srx-border: {}; --srx-border-subtle: {}; --srx-fg: {}; --srx-muted: {}; --srx-accent: {}; --srx-pass: {}; --srx-warn: {}; --srx-fail: {}; --srx-info: {}; --srx-focus: {}; }}\n      ",
                get_hex("bg_canvas"),
                get_hex("bg_recessed"),
                get_hex("bg_elevated"),
                get_hex("border_default"),
                get_hex("border_subtle"),
                get_hex("fg_primary"),
                get_hex("fg_muted"),
                get_hex("accent_primary"),
                get_hex("status_pass"),
                get_hex("status_warn"),
                get_hex("status_fail"),
                get_hex("status_info"),
                get_hex("focus_ring"),
            );
            if out[after_start..end_pos] != rendered {
                out.replace_range(after_start..end_pos, &rendered);
                changed = true;
            }
        }
        (out, changed)
    }

    pub fn render_tokens_rs(&self) -> String {
        let mut out = String::with_capacity(64 * 1024);
        out.push_str(
            "// GENERATED FROM brand/tokens.toml + brand/themes/*.toml — DO NOT EDIT BY HAND.\n",
        );
        out.push_str("// Zero-relocation .rodata tables, no_std-friendly Rust library.\n\n");
        let _ = writeln!(
            out,
            "/// SHA-256 of LF-normalized `brand/tokens.toml` + sorted `brand/themes/*.toml`.\npub const TOKENS_SCHEMA_SHA256: &str = \"{}\";\n",
            self.schema_sha256
        );
        let _ = writeln!(out, "pub const FAMILY_COUNT: usize = {FAMILY_COUNT};");
        let _ = writeln!(out, "pub const THEME_COUNT: usize = {THEME_COUNT};");
        let _ = writeln!(
            out,
            "pub const SAFETY_CAPSULE_COUNT: usize = {SAFETY_CAPSULE_COUNT};\n"
        );

        out.push_str(
            r#"/// 8-bit sRGB color with alpha channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgba8 {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba8 {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }
}

/// Terminal color projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsiColor {
    Index16(u8),
    Index256(u8),
    TrueColor(Rgba8),
    Reset,
}

/// Terminal output capability axis (Axis 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputCapability {
    NoColor,
    Ansi16,
    Ansi256,
    TrueColor,
}

/// Theme polarity (`Dark` or `Light`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThemePolarity {
    Dark = 0,
    Light = 1,
}

impl ThemePolarity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

/// Symmetric Indic-Scholarly theme family (`10` families × `2` polarities).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThemeFamily {
    Sharbh = 0,
    Patra = 1,
    Sandhya = 2,
    Shunya = 3,
    Sutra = 4,
    Aranya = 5,
    Loha = 6,
    Yantra = 7,
    Shulni = 8,
    Prangri = 9,
    Mandrh = 10,
}

impl ThemeFamily {
    pub const ALL: [ThemeFamily; FAMILY_COUNT] = [
        Self::Sharbh,
        Self::Patra,
        Self::Sandhya,
        Self::Shunya,
        Self::Sutra,
        Self::Aranya,
        Self::Loha,
        Self::Yantra,
        Self::Shulni,
        Self::Prangri,
        Self::Mandrh,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Sharbh => "sharbh",
            Self::Patra => "patra",
            Self::Sandhya => "sandhya",
            Self::Shunya => "shunya",
            Self::Sutra => "sutra",
            Self::Aranya => "aranya",
            Self::Loha => "loha",
            Self::Yantra => "yantra",
            Self::Shulni => "shulni",
            Self::Prangri => "prangri",
            Self::Mandrh => "mandrh",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw {
            "sharbh" => Some(Self::Sharbh),
            "patra" => Some(Self::Patra),
            "sandhya" => Some(Self::Sandhya),
            "shunya" => Some(Self::Shunya),
            "sutra" => Some(Self::Sutra),
            "aranya" => Some(Self::Aranya),
            "loha" => Some(Self::Loha),
            "yantra" => Some(Self::Yantra),
            "shulni" => Some(Self::Shulni),
            "prangri" => Some(Self::Prangri),
            "mandrh" => Some(Self::Mandrh),
            _ => None,
        }
    }

    pub const fn dark_theme(self) -> ThemeId {
        match self {
            Self::Sharbh => ThemeId::SharbhDark,
            Self::Patra => ThemeId::PatraDark,
            Self::Sandhya => ThemeId::SandhyaDark,
            Self::Shunya => ThemeId::ShunyaDark,
            Self::Sutra => ThemeId::SutraDark,
            Self::Aranya => ThemeId::AranyaDark,
            Self::Loha => ThemeId::LohaDark,
            Self::Yantra => ThemeId::YantraDark,
            Self::Shulni => ThemeId::ShulniDark,
            Self::Prangri => ThemeId::PrangriDark,
            Self::Mandrh => ThemeId::MandrhDark,
        }
    }

    pub const fn light_theme(self) -> ThemeId {
        match self {
            Self::Sharbh => ThemeId::SharbhLight,
            Self::Patra => ThemeId::PatraLight,
            Self::Sandhya => ThemeId::SandhyaLight,
            Self::Shunya => ThemeId::ShunyaLight,
            Self::Sutra => ThemeId::SutraLight,
            Self::Aranya => ThemeId::AranyaLight,
            Self::Loha => ThemeId::LohaLight,
            Self::Yantra => ThemeId::YantraLight,
            Self::Shulni => ThemeId::ShulniLight,
            Self::Prangri => ThemeId::PrangriLight,
            Self::Mandrh => ThemeId::MandrhLight,
        }
    }
}

/// Sealed Safety Capsule variant index (`4` hoisted static entries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SafetyCapsuleVariant {
    Dark = 0,
    Light = 1,
    HcDark = 2,
    HcLight = 3,
}

impl SafetyCapsuleVariant {
    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dark => "dark",
            Self::Light => "light",
            Self::HcDark => "hc-dark",
            Self::HcLight => "hc-light",
        }
    }
}

/// Winning precedence source reported by `ThemeResolver::resolve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeSource {
    OrgMdm,
    OsHighContrast,
    CliFlag,
    EnvVar,
    UserGlobal,
    SystemDefault,
}

impl ThemeSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrgMdm => "org_mdm",
            Self::OsHighContrast => "os_high_contrast",
            Self::CliFlag => "cli_flag",
            Self::EnvVar => "env_var",
            Self::UserGlobal => "user_global",
            Self::SystemDefault => "system_default",
        }
    }
}

/// Built-in theme identifier (`11` symmetric families × `2` + `2` HC baselines = `24`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThemeId {
    SharbhDark = 0,
    SharbhLight = 1,
    PatraDark = 2,
    PatraLight = 3,
    SandhyaDark = 4,
    SandhyaLight = 5,
    ShunyaDark = 6,
    ShunyaLight = 7,
    SutraDark = 8,
    SutraLight = 9,
    AranyaDark = 10,
    AranyaLight = 11,
    LohaDark = 12,
    LohaLight = 13,
    YantraDark = 14,
    YantraLight = 15,
    ShulniDark = 16,
    ShulniLight = 17,
    PrangriDark = 18,
    PrangriLight = 19,
    MandrhDark = 20,
    MandrhLight = 21,
    HcDark = 22,
    HcLight = 23,
}

impl ThemeId {
    pub const ALL: [ThemeId; THEME_COUNT] = [
        Self::SharbhDark,
        Self::SharbhLight,
        Self::PatraDark,
        Self::PatraLight,
        Self::SandhyaDark,
        Self::SandhyaLight,
        Self::ShunyaDark,
        Self::ShunyaLight,
        Self::SutraDark,
        Self::SutraLight,
        Self::AranyaDark,
        Self::AranyaLight,
        Self::LohaDark,
        Self::LohaLight,
        Self::YantraDark,
        Self::YantraLight,
        Self::ShulniDark,
        Self::ShulniLight,
        Self::PrangriDark,
        Self::PrangriLight,
        Self::MandrhDark,
        Self::MandrhLight,
        Self::HcDark,
        Self::HcLight,
    ];

    pub const fn index(self) -> usize {
        self as usize
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::SharbhDark => "sharbh-dark",
            Self::SharbhLight => "sharbh-light",
            Self::PatraDark => "patra-dark",
            Self::PatraLight => "patra-light",
            Self::SandhyaDark => "sandhya-dark",
            Self::SandhyaLight => "sandhya-light",
            Self::ShunyaDark => "shunya-dark",
            Self::ShunyaLight => "shunya-light",
            Self::SutraDark => "sutra-dark",
            Self::SutraLight => "sutra-light",
            Self::AranyaDark => "aranya-dark",
            Self::AranyaLight => "aranya-light",
            Self::LohaDark => "loha-dark",
            Self::LohaLight => "loha-light",
            Self::YantraDark => "yantra-dark",
            Self::YantraLight => "yantra-light",
            Self::ShulniDark => "shulni-dark",
            Self::ShulniLight => "shulni-light",
            Self::PrangriDark => "prangri-dark",
            Self::PrangriLight => "prangri-light",
            Self::MandrhDark => "mandrh-dark",
            Self::MandrhLight => "mandrh-light",
            Self::HcDark => "hc-dark",
            Self::HcLight => "hc-light",
        }
    }

    pub fn from_slug(raw: &str) -> Option<Self> {
        match raw {
            "sharbh-dark" => Some(Self::SharbhDark),
            "sharbh-light" => Some(Self::SharbhLight),
            "patra-dark" => Some(Self::PatraDark),
            "patra-light" => Some(Self::PatraLight),
            "sandhya-dark" => Some(Self::SandhyaDark),
            "sandhya-light" => Some(Self::SandhyaLight),
            "shunya-dark" => Some(Self::ShunyaDark),
            "shunya-light" => Some(Self::ShunyaLight),
            "sutra-dark" => Some(Self::SutraDark),
            "sutra-light" => Some(Self::SutraLight),
            "aranya-dark" => Some(Self::AranyaDark),
            "aranya-light" => Some(Self::AranyaLight),
            "loha-dark" => Some(Self::LohaDark),
            "loha-light" => Some(Self::LohaLight),
            "yantra-dark" => Some(Self::YantraDark),
            "yantra-light" => Some(Self::YantraLight),
            "shulni-dark" => Some(Self::ShulniDark),
            "shulni-light" => Some(Self::ShulniLight),
            "prangri-dark" => Some(Self::PrangriDark),
            "prangri-light" => Some(Self::PrangriLight),
            "mandrh-dark" => Some(Self::MandrhDark),
            "mandrh-light" => Some(Self::MandrhLight),
            "hc-dark" => Some(Self::HcDark),
            "hc-light" => Some(Self::HcLight),
            _ => None,
        }
    }

    pub const fn polarity(self) -> ThemePolarity {
        match self {
            Self::SharbhDark
            | Self::PatraDark
            | Self::SandhyaDark
            | Self::ShunyaDark
            | Self::SutraDark
            | Self::AranyaDark
            | Self::LohaDark
            | Self::YantraDark
            | Self::ShulniDark
            | Self::PrangriDark
            | Self::MandrhDark
            | Self::HcDark => ThemePolarity::Dark,
            Self::SharbhLight
            | Self::PatraLight
            | Self::SandhyaLight
            | Self::ShunyaLight
            | Self::SutraLight
            | Self::AranyaLight
            | Self::LohaLight
            | Self::YantraLight
            | Self::ShulniLight
            | Self::PrangriLight
            | Self::MandrhLight
            | Self::HcLight => ThemePolarity::Light,
        }
    }

    pub const fn is_dark(self) -> bool {
        matches!(self.polarity(), ThemePolarity::Dark)
    }

    pub const fn is_high_contrast(self) -> bool {
        matches!(self, Self::HcDark | Self::HcLight)
    }

    pub const fn family(self) -> Option<ThemeFamily> {
        match self {
            Self::SharbhDark | Self::SharbhLight => Some(ThemeFamily::Sharbh),
            Self::PatraDark | Self::PatraLight => Some(ThemeFamily::Patra),
            Self::SandhyaDark | Self::SandhyaLight => Some(ThemeFamily::Sandhya),
            Self::ShunyaDark | Self::ShunyaLight => Some(ThemeFamily::Shunya),
            Self::SutraDark | Self::SutraLight => Some(ThemeFamily::Sutra),
            Self::AranyaDark | Self::AranyaLight => Some(ThemeFamily::Aranya),
            Self::LohaDark | Self::LohaLight => Some(ThemeFamily::Loha),
            Self::YantraDark | Self::YantraLight => Some(ThemeFamily::Yantra),
            Self::ShulniDark | Self::ShulniLight => Some(ThemeFamily::Shulni),
            Self::PrangriDark | Self::PrangriLight => Some(ThemeFamily::Prangri),
            Self::MandrhDark | Self::MandrhLight => Some(ThemeFamily::Mandrh),
            Self::HcDark | Self::HcLight => None,
        }
    }

    pub const fn counterpart(self) -> Self {
        match self {
            Self::SharbhDark => Self::SharbhLight,
            Self::SharbhLight => Self::SharbhDark,
            Self::PatraDark => Self::PatraLight,
            Self::PatraLight => Self::PatraDark,
            Self::SandhyaDark => Self::SandhyaLight,
            Self::SandhyaLight => Self::SandhyaDark,
            Self::ShunyaDark => Self::ShunyaLight,
            Self::ShunyaLight => Self::ShunyaDark,
            Self::SutraDark => Self::SutraLight,
            Self::SutraLight => Self::SutraDark,
            Self::AranyaDark => Self::AranyaLight,
            Self::AranyaLight => Self::AranyaDark,
            Self::LohaDark => Self::LohaLight,
            Self::LohaLight => Self::LohaDark,
            Self::YantraDark => Self::YantraLight,
            Self::YantraLight => Self::YantraDark,
            Self::ShulniDark => Self::ShulniLight,
            Self::ShulniLight => Self::ShulniDark,
            Self::PrangriDark => Self::PrangriLight,
            Self::PrangriLight => Self::PrangriDark,
            Self::MandrhDark => Self::MandrhLight,
            Self::MandrhLight => Self::MandrhDark,
            Self::HcDark => Self::HcLight,
            Self::HcLight => Self::HcDark,
        }
    }

    pub const fn capsule_variant(self) -> SafetyCapsuleVariant {
        match (self.is_dark(), self.is_high_contrast()) {
            (true, true) => SafetyCapsuleVariant::HcDark,
            (true, false) => SafetyCapsuleVariant::Dark,
            (false, true) => SafetyCapsuleVariant::HcLight,
            (false, false) => SafetyCapsuleVariant::Light,
        }
    }

    pub const fn true_black_canvas(self) -> bool {
        let bg = spec_for(self, false).chrome().bg_canvas;
        bg.r == 0 && bg.g == 0 && bg.b == 0
    }
}

/// Theme polarity paired with orthogonal CVD-safe modifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeSelection {
    pub id: ThemeId,
    pub cvd_safe: bool,
}

/// User-themable chrome color wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChromeColor(pub Rgba8);

/// Sealed Safety Capsule chromatic style (private fields prevent user override).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyCapsuleStyle {
    bg: Rgba8,
    fg: Rgba8,
    border: Rgba8,
    outer_halo: Rgba8,
    outer_halo_px: u8,
    scrim_min_alpha: u8,
}

impl SafetyCapsuleStyle {
    const fn sealed(
        bg: Rgba8,
        fg: Rgba8,
        border: Rgba8,
        outer_halo: Rgba8,
        outer_halo_px: u8,
        scrim_min_alpha: u8,
    ) -> Self {
        Self {
            bg,
            fg,
            border,
            outer_halo,
            outer_halo_px,
            scrim_min_alpha,
        }
    }

    pub const fn bg(&self) -> Rgba8 { self.bg }
    pub const fn fg(&self) -> Rgba8 { self.fg }
    pub const fn border(&self) -> Rgba8 { self.border }
    pub const fn outer_halo(&self) -> Rgba8 { self.outer_halo }
    pub const fn outer_halo_px(&self) -> u8 { self.outer_halo_px }
    pub const fn scrim_min_alpha(&self) -> u8 { self.scrim_min_alpha }
}

/// All 12 sealed Safety Capsule style entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafetyCapsuleSet {
    pub cedar: SafetyCapsuleStyle,
    pub cedar_non_reversible: Rgba8,
    pub cedar_deny: Rgba8,
    pub cedar_allow: Rgba8,
    pub tainted: SafetyCapsuleStyle,
    pub tier1: SafetyCapsuleStyle,
    pub tier2: SafetyCapsuleStyle,
    pub tier3: SafetyCapsuleStyle,
    pub egress: SafetyCapsuleStyle,
    pub breaker: SafetyCapsuleStyle,
    pub punycode: SafetyCapsuleStyle,
    pub toolgate: SafetyCapsuleStyle,
    pub tv_readonly: SafetyCapsuleStyle,
    pub focus_ring_fg: Rgba8,
    pub focus_ring_border: Rgba8,
}

/// Theme chrome surfaces, text, borders, status, and Mermaid colors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChromeTokens {
    pub bg_canvas: Rgba8,
    pub bg_recessed: Rgba8,
    pub bg_elevated: Rgba8,
    pub bg_overlay: Rgba8,
    pub bg_hover: Rgba8,
    pub bg_selection: Rgba8,
    pub fg_primary: Rgba8,
    pub fg_secondary: Rgba8,
    pub fg_muted: Rgba8,
    pub fg_inverse: Rgba8,
    pub fg_disabled: Rgba8,
    pub border_subtle: Rgba8,
    pub border_default: Rgba8,
    pub focus_ring: Rgba8,
    pub focus_ring_outer: Rgba8,
    pub accent_primary: Rgba8,
    pub accent_on_primary: Rgba8,
    pub status_pass: Rgba8,
    pub status_warn: Rgba8,
    pub status_fail: Rgba8,
    pub status_info: Rgba8,
    pub mermaid_bg: Rgba8,
    pub mermaid_fg: Rgba8,
    pub mermaid_edge: Rgba8,
    pub mermaid_accent: Rgba8,
}

/// Diff and hunk tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffTokens {
    pub add_bg: Rgba8,
    pub add_fg: Rgba8,
    pub add_word_bg: Rgba8,
    pub add_gutter: Rgba8,
    pub del_bg: Rgba8,
    pub del_fg: Rgba8,
    pub del_word_bg: Rgba8,
    pub del_gutter: Rgba8,
    pub change_bg: Rgba8,
    pub change_fg: Rgba8,
    pub change_word_bg: Rgba8,
    pub change_gutter: Rgba8,
    pub conflict_bg: Rgba8,
    pub conflict_fg: Rgba8,
    pub conflict_word_bg: Rgba8,
    pub conflict_gutter: Rgba8,
    pub hunk_bg: Rgba8,
    pub hunk_fg: Rgba8,
}

/// Terminal ANSI-16 and pre-computed ANSI-256 table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnsiTokens {
    pub palette16: [Rgba8; 16],
    pub palette256_indices: [u8; 16],
    pub terminal_bg: Rgba8,
    pub terminal_fg: Rgba8,
    pub cursor_bg: Rgba8,
    pub cursor_fg: Rgba8,
    pub selection_bg: Rgba8,
    pub role_pass: i8,
    pub role_warn: i8,
    pub role_fail: i8,
    pub role_info: i8,
    pub role_accent: i8,
    pub role_muted: i8,
    pub role_tainted: i8,
    pub role_diff_add: i8,
    pub role_diff_del: i8,
    pub role_diff_change: i8,
    pub role_hunk: i8,
    pub role_selection: i8,
}

impl AnsiTokens {
    pub const fn project_role(role_idx: i8, truecolor: Rgba8, idx256: u8, cap: OutputCapability) -> AnsiColor {
        match cap {
            OutputCapability::NoColor => AnsiColor::Reset,
            OutputCapability::Ansi16 => {
                if role_idx < 0 {
                    AnsiColor::Reset
                } else {
                    AnsiColor::Index16(role_idx as u8)
                }
            }
            OutputCapability::Ansi256 => AnsiColor::Index256(idx256),
            OutputCapability::TrueColor => AnsiColor::TrueColor(truecolor),
        }
    }
}

/// 20 canonical Tree-sitter syntax capture roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyntaxTokens {
    pub keyword: Rgba8,
    pub keyword_control: Rgba8,
    pub function: Rgba8,
    pub function_builtin: Rgba8,
    pub type_name: Rgba8,
    pub type_builtin: Rgba8,
    pub string: Rgba8,
    pub string_escape: Rgba8,
    pub number: Rgba8,
    pub constant: Rgba8,
    pub comment: Rgba8,
    pub comment_doc: Rgba8,
    pub operator: Rgba8,
    pub punctuation: Rgba8,
    pub variable: Rgba8,
    pub variable_parameter: Rgba8,
    pub property: Rgba8,
    pub attribute: Rgba8,
    pub macro_call: Rgba8,
    pub tag: Rgba8,
}

impl SyntaxTokens {
    pub fn resolve_capture(&self, capture: &str) -> Rgba8 {
        match capture {
            "keyword" => self.keyword,
            "keyword.control" => self.keyword_control,
            "function" => self.function,
            "function.builtin" => self.function_builtin,
            "type" => self.type_name,
            "type.builtin" => self.type_builtin,
            "string" => self.string,
            "string.escape" => self.string_escape,
            "number" => self.number,
            "constant" => self.constant,
            "comment" => self.comment,
            "comment.doc" => self.comment_doc,
            "operator" => self.operator,
            "punctuation" => self.punctuation,
            "variable" => self.variable,
            "variable.parameter" => self.variable_parameter,
            "property" => self.property,
            "attribute" => self.attribute,
            "macro" => self.macro_call,
            "tag" => self.tag,
            other => {
                if let Some((prefix, _)) = other.split_once('.') {
                    self.resolve_capture(prefix)
                } else {
                    self.variable
                }
            }
        }
    }
}

/// Compact zero-relocation theme specification (`12 B` with index fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemeSpec {
    pub id: ThemeId,
    pub polarity: ThemePolarity,
    pub cvd_safe: bool,
    pub is_high_contrast: bool,
    pub chrome_idx: u8,
    pub safety_idx: SafetyCapsuleVariant,
    pub diff_idx: u8,
    pub ansi_idx: u8,
    pub syntax_idx: u8,
    _pad: [u8; 3],
}

impl ThemeSpec {
    pub const fn is_dark(&self) -> bool {
        matches!(self.polarity, ThemePolarity::Dark)
    }

    pub const fn chrome(&self) -> &'static ChromeTokens {
        &CHROME[self.chrome_idx as usize]
    }

    pub const fn safety(&self) -> &'static SafetyCapsuleSet {
        &SAFETY_CAPSULES[self.safety_idx.index()]
    }

    pub const fn diff(&self) -> &'static DiffTokens {
        &DIFF[self.diff_idx as usize]
    }

    pub const fn ansi(&self) -> &'static AnsiTokens {
        &ANSI[self.ansi_idx as usize]
    }

    pub const fn syntax(&self) -> &'static SyntaxTokens {
        &SYNTAX[self.syntax_idx as usize]
    }
}

/// Returns the static `ThemeSpec` for `(id, cvd_safe)` with zero pointer relocations.
pub const fn spec_for(id: ThemeId, cvd_safe: bool) -> &'static ThemeSpec {
    &SPECS[THEMES[id.index()][cvd_safe as usize] as usize]
}

/// Motion timing constants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionSpec {
    pub reduced_motion_ms: u16,
    pub transition_fast_ms: u16,
    pub transition_normal_ms: u16,
    pub max_flash_hz: u8,
}

/// Static theme resolution request (3-axis precedence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResolveInput<'a> {
    pub org_mdm_locked: Option<&'a str>,
    pub org_mdm_locked_cvd_safe: Option<bool>,
    pub org_mdm_locked_auto_hc: Option<bool>,
    pub os_high_contrast: bool,
    pub auto_hc: bool,
    pub cli_theme: Option<&'a str>,
    pub env_srx_theme: Option<&'a str>,
    pub user_global: Option<&'a str>,
    pub org_mdm_default: Option<&'a str>,
    pub os_prefers_dark: Option<bool>,
    pub explicit_cvd_safe: Option<bool>,
}

/// Resolved theme output including source, family, polarity, and alias metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedTheme {
    pub spec: &'static ThemeSpec,
    pub selection: ThemeSelection,
    pub source: ThemeSource,
    pub family: Option<ThemeFamily>,
    pub polarity: ThemePolarity,
    pub auto_polarity: bool,
    pub capsule_variant: SafetyCapsuleVariant,
    pub alias_resolved_from: Option<&'static str>,
    pub deprecated_alias: bool,
    pub fallback_reason: Option<&'static str>,
}

impl ResolvedTheme {
    pub const fn spec(&self) -> &'static ThemeSpec {
        self.spec
    }
}

/// Combined static `.rodata` footprint in bytes (zero PIE relocations).
pub const STATIC_TABLE_BYTES: usize = core::mem::size_of::<[ChromeTokens; THEME_COUNT * 2]>()
    + core::mem::size_of::<[SafetyCapsuleSet; SAFETY_CAPSULE_COUNT]>()
    + core::mem::size_of::<[DiffTokens; THEME_COUNT * 2]>()
    + core::mem::size_of::<[AnsiTokens; THEME_COUNT]>()
    + core::mem::size_of::<[SyntaxTokens; THEME_COUNT]>()
    + core::mem::size_of::<[ThemeSpec; THEME_COUNT * 2]>()
    + core::mem::size_of::<[[u8; 2]; THEME_COUNT]>();

/// Headless, zero-I/O 3-axis theme resolver.
pub struct ThemeResolver;
"#,
        );

        // Emit metadata-driven ThemeResolver implementation
        out.push_str("impl ThemeResolver {\n");
        out.push_str("    fn map_alias(raw: &str) -> (Option<&'static str>, bool) {\n");
        out.push_str("        match raw {\n");
        for (k, v) in &self.aliases {
            let _ = writeln!(out, "            \"{k}\" => (Some(\"{v}\"), false),");
        }
        for (k, v) in &self.deprecated_aliases {
            let _ = writeln!(out, "            \"{k}\" => (Some(\"{v}\"), true),");
        }
        out.push_str("            _ => (None, false),\n");
        out.push_str("        }\n");
        out.push_str("    }\n\n");

        out.push_str(
            r#"    /// Parses a canonical slug, bare family slug, alias, or deprecated alias.
    /// Returns `(theme_id, is_deprecated, is_cvd_preset, is_auto_polarity, alias_target)`.
    pub fn parse_slug(raw: &str) -> (Option<ThemeId>, bool, bool) {
        let (id, dep, cvd, _auto, _alias) = Self::parse_slug_detailed(raw, true);
        (id, dep, cvd)
    }

    pub fn parse_slug_detailed(
        raw: &str,
        os_prefers_dark: bool,
    ) -> (Option<ThemeId>, bool, bool, bool, Option<&'static str>) {
        if raw == "cvd-safe" {
            return (None, false, true, true, Some("cvd-safe"));
        }
        if raw == "system" {
            let id = if os_prefers_dark {
                ThemeId::SharbhDark
            } else {
                ThemeId::SharbhLight
            };
            return (Some(id), false, false, true, None);
        }
        if let Some(id) = ThemeId::from_slug(raw) {
            return (Some(id), false, false, false, None);
        }
        if let Some(fam) = ThemeFamily::from_slug(raw) {
            let id = if os_prefers_dark {
                fam.dark_theme()
            } else {
                fam.light_theme()
            };
            return (Some(id), false, false, true, None);
        }
        if let (Some(target), is_dep) = Self::map_alias(raw) {
            if let Some(id) = ThemeId::from_slug(target) {
                return (Some(id), is_dep, false, false, Some(target));
            }
            if let Some(fam) = ThemeFamily::from_slug(target) {
                let id = if os_prefers_dark {
                    fam.dark_theme()
                } else {
                    fam.light_theme()
                };
                return (Some(id), is_dep, false, true, Some(target));
            }
        }
        (None, false, false, false, None)
    }

    pub fn resolve(input: ResolveInput<'_>) -> ResolvedTheme {
        let prefers_dark = input.os_prefers_dark.unwrap_or(true);
        let os_default = if prefers_dark {
            ThemeId::SharbhDark
        } else {
            ThemeId::SharbhLight
        };

        let mut deprecated_alias = false;
        let mut fallback_reason: Option<&'static str> = None;
        let mut cvd_from_preset = false;
        let mut auto_polarity = false;
        let mut alias_resolved_from: Option<&'static str> = None;

        let effective_auto_hc = input.org_mdm_locked_auto_hc.unwrap_or(input.auto_hc);

        // Determine requested theme from non-HC layers first so explicit hc-dark/hc-light
        // preserves user polarity when OS high-contrast is also active.
        let requested_non_hc = input
            .cli_theme
            .or(input.env_srx_theme)
            .or(input.user_global)
            .or(input.org_mdm_default);

        let (chosen_id, source) = if let Some(raw) = input.org_mdm_locked {
            let id = Self::select_from_str(
                raw,
                prefers_dark,
                os_default,
                &mut deprecated_alias,
                &mut cvd_from_preset,
                &mut auto_polarity,
                &mut alias_resolved_from,
                &mut fallback_reason,
            );
            (id, ThemeSource::OrgMdm)
        } else if input.os_high_contrast && effective_auto_hc {
            let explicit_hc = requested_non_hc.and_then(|raw| {
                let (id, dep, _cvd, _auto, alias) = Self::parse_slug_detailed(raw, prefers_dark);
                match id {
                    Some(ThemeId::HcDark) => Some((ThemeId::HcDark, dep, alias)),
                    Some(ThemeId::HcLight) => Some((ThemeId::HcLight, dep, alias)),
                    _ => None,
                }
            });
            if let Some((hc_id, dep, alias)) = explicit_hc {
                deprecated_alias = dep;
                alias_resolved_from = alias;
                (hc_id, ThemeSource::OsHighContrast)
            } else {
                auto_polarity = true;
                let hc_id = if prefers_dark {
                    ThemeId::HcDark
                } else {
                    ThemeId::HcLight
                };
                (hc_id, ThemeSource::OsHighContrast)
            }
        } else if let Some(raw) = input.cli_theme {
            let id = Self::select_from_str(
                raw,
                prefers_dark,
                os_default,
                &mut deprecated_alias,
                &mut cvd_from_preset,
                &mut auto_polarity,
                &mut alias_resolved_from,
                &mut fallback_reason,
            );
            (id, ThemeSource::CliFlag)
        } else if let Some(raw) = input.env_srx_theme {
            let id = Self::select_from_str(
                raw,
                prefers_dark,
                os_default,
                &mut deprecated_alias,
                &mut cvd_from_preset,
                &mut auto_polarity,
                &mut alias_resolved_from,
                &mut fallback_reason,
            );
            (id, ThemeSource::EnvVar)
        } else if let Some(raw) = input.user_global {
            let id = Self::select_from_str(
                raw,
                prefers_dark,
                os_default,
                &mut deprecated_alias,
                &mut cvd_from_preset,
                &mut auto_polarity,
                &mut alias_resolved_from,
                &mut fallback_reason,
            );
            (id, ThemeSource::UserGlobal)
        } else if let Some(raw) = input.org_mdm_default {
            let id = Self::select_from_str(
                raw,
                prefers_dark,
                os_default,
                &mut deprecated_alias,
                &mut cvd_from_preset,
                &mut auto_polarity,
                &mut alias_resolved_from,
                &mut fallback_reason,
            );
            (id, ThemeSource::OrgMdm)
        } else {
            auto_polarity = true;
            (os_default, ThemeSource::SystemDefault)
        };

        // OrgMdm lock overrides explicit CLI/user cvd_safe; otherwise explicit beats preset alias.
        let cvd_safe = input
            .org_mdm_locked_cvd_safe
            .or(input.explicit_cvd_safe)
            .unwrap_or(cvd_from_preset);
        let capsule_variant = chosen_id.capsule_variant();
        let spec = spec_for(chosen_id, cvd_safe);

        ResolvedTheme {
            spec,
            selection: ThemeSelection { id: chosen_id, cvd_safe },
            source,
            family: chosen_id.family(),
            polarity: chosen_id.polarity(),
            auto_polarity,
            capsule_variant,
            alias_resolved_from,
            deprecated_alias,
            fallback_reason,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn select_from_str(
        raw: &str,
        os_prefers_dark: bool,
        os_default: ThemeId,
        deprecated: &mut bool,
        cvd_from_preset: &mut bool,
        auto_polarity: &mut bool,
        alias_resolved_from: &mut Option<&'static str>,
        fallback_reason: &mut Option<&'static str>,
    ) -> ThemeId {
        let (id, is_dep, is_cvd, is_auto, alias) = Self::parse_slug_detailed(raw, os_prefers_dark);
        if is_dep {
            *deprecated = true;
        }
        if is_auto {
            *auto_polarity = true;
        }
        if alias.is_some() {
            *alias_resolved_from = alias;
        }
        if is_cvd {
            *cvd_from_preset = true;
            return os_default;
        }
        match id {
            Some(found) => found,
            None => {
                *fallback_reason = Some("unknown_theme_slug");
                *auto_polarity = true;
                os_default
            }
        }
    }
}

"#,
        );

        let _ = writeln!(
            out,
            "pub const MOTION: MotionSpec = MotionSpec {{ reduced_motion_ms: {}, transition_fast_ms: {}, transition_normal_ms: {}, max_flash_hz: {} }};\n",
            self.reduced_motion_ms,
            self.transition_fast_ms,
            self.transition_normal_ms,
            self.max_flash_hz
        );

        let fmt_rgb = |c: Rgb8| format!("Rgba8::rgb({}, {}, {})", c.r, c.g, c.b);
        let fmt_rgba = |c: Rgb8, alpha: f64| {
            let a = ((alpha.clamp(0.0, 1.0) * 255.0) + 0.5).floor() as u8;
            format!("Rgba8::rgba({}, {}, {}, {a})", c.r, c.g, c.b)
        };

        // 1. SAFETY_CAPSULES: [SafetyCapsuleSet; 4]
        out.push_str(
            "/// Four hoisted sealed Safety Capsule sets (dark, light, hc-dark, hc-light).\n",
        );
        out.push_str("pub static SAFETY_CAPSULES: [SafetyCapsuleSet; SAFETY_CAPSULE_COUNT] = [\n");
        for variant in SAFETY_CAPSULE_VARIANTS {
            let Some(cap) = self.safety_capsules.get(*variant) else {
                continue;
            };
            let s_get = |k: &str| {
                cap.colors
                    .get(k)
                    .map(|c| c.rgb)
                    .unwrap_or(Rgb8 { r: 0, g: 0, b: 0 })
            };
            let halo = s_get("outer_halo");
            let halo_px = cap.outer_halo_px;
            let scrim = cap.modal_scrim_min_alpha;
            let _ = writeln!(out, "    SafetyCapsuleSet {{");
            for (field, p) in [
                ("cedar", "cedar"),
                ("tainted", "tainted"),
                ("tier1", "tier1"),
                ("tier2", "tier2"),
                ("tier3", "tier3"),
                ("egress", "egress"),
                ("breaker", "breaker"),
                ("punycode", "punycode"),
                ("toolgate", "toolgate"),
                ("tv_readonly", "tv_readonly"),
            ] {
                let _ = writeln!(
                    out,
                    "        {field}: SafetyCapsuleStyle::sealed({}, {}, {}, {}, {halo_px}, {scrim}),",
                    fmt_rgb(s_get(&format!("{p}_bg"))),
                    fmt_rgb(s_get(&format!("{p}_fg"))),
                    fmt_rgb(s_get(&format!("{p}_border"))),
                    fmt_rgb(halo),
                );
                if field == "cedar" {
                    let _ = writeln!(
                        out,
                        "        cedar_non_reversible: {},",
                        fmt_rgb(s_get("cedar_non_reversible"))
                    );
                    let _ = writeln!(out, "        cedar_deny: {},", fmt_rgb(s_get("cedar_deny")));
                    let _ = writeln!(
                        out,
                        "        cedar_allow: {},",
                        fmt_rgb(s_get("cedar_allow"))
                    );
                }
            }
            let _ = writeln!(
                out,
                "        focus_ring_fg: {},",
                fmt_rgb(s_get("focus_ring_fg"))
            );
            let _ = writeln!(
                out,
                "        focus_ring_border: {},",
                fmt_rgb(s_get("focus_ring_border"))
            );
            out.push_str("    },\n");
        }
        out.push_str("];\n\n");

        // 2. CHROME: [ChromeTokens; THEME_COUNT * 2] (base at 2*i, cvd at 2*i+1)
        let _ = writeln!(
            out,
            "/// Materialized ChromeTokens for all {THEME_COUNT} themes (base + CVD)."
        );
        out.push_str("pub static CHROME: [ChromeTokens; THEME_COUNT * 2] = [\n");
        for slug in POLARITY_THEMES {
            let Some(t) = self.themes.get(*slug) else {
                continue;
            };
            let c_get = |k: &str| {
                t.chrome
                    .get(k)
                    .map(|c| c.rgb)
                    .unwrap_or(Rgb8 { r: 0, g: 0, b: 0 })
            };
            let ca_get = |k: &str| t.chrome_alpha.get(k).copied().unwrap_or(1.0);
            for ov in [&BTreeMap::new(), &t.cvd_overrides] {
                let ov_get = |k: &str| ov.get(k).map(|c| c.rgb).unwrap_or_else(|| c_get(k));
                out.push_str("    ChromeTokens {\n");
                for k in ["bg_canvas", "bg_recessed", "bg_elevated", "bg_overlay"] {
                    let _ = writeln!(out, "        {k}: {},", fmt_rgb(ov_get(k)));
                }
                let _ = writeln!(
                    out,
                    "        bg_hover: {},",
                    fmt_rgba(c_get("bg_hover"), ca_get("bg_hover_alpha"))
                );
                let _ = writeln!(
                    out,
                    "        bg_selection: {},",
                    fmt_rgba(c_get("bg_selection"), ca_get("bg_selection_alpha"))
                );
                for k in [
                    "fg_primary",
                    "fg_secondary",
                    "fg_muted",
                    "fg_inverse",
                    "fg_disabled",
                    "border_subtle",
                    "border_default",
                    "focus_ring",
                    "focus_ring_outer",
                    "accent_primary",
                    "accent_on_primary",
                    "status_pass",
                    "status_warn",
                    "status_fail",
                    "status_info",
                    "mermaid_bg",
                    "mermaid_fg",
                    "mermaid_edge",
                    "mermaid_accent",
                ] {
                    let _ = writeln!(out, "        {k}: {},", fmt_rgb(ov_get(k)));
                }
                out.push_str("    },\n");
            }
        }
        out.push_str("];\n\n");

        // 3. DIFF: [DiffTokens; THEME_COUNT * 2] (base at 2*i, cvd at 2*i+1)
        let _ = writeln!(
            out,
            "/// Materialized DiffTokens for all {THEME_COUNT} themes (base + CVD)."
        );
        out.push_str("pub static DIFF: [DiffTokens; THEME_COUNT * 2] = [\n");
        for slug in POLARITY_THEMES {
            let Some(t) = self.themes.get(*slug) else {
                continue;
            };
            let d_get = |k: &str| {
                t.diff
                    .get(k)
                    .map(|c| c.rgb)
                    .unwrap_or(Rgb8 { r: 0, g: 0, b: 0 })
            };
            let da_get = |k: &str| t.diff_alpha.get(k).copied().unwrap_or(1.0);
            for ov in [&BTreeMap::new(), &t.cvd_overrides] {
                let add_bg = ov
                    .get("diff_add_bg")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("add_bg"));
                let add_fg = ov
                    .get("diff_add_fg")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("add_fg"));
                let add_gutter = ov
                    .get("diff_add_gutter")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("add_gutter"));
                let del_fg = ov
                    .get("diff_del_fg")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("del_fg"));
                let del_gutter = ov
                    .get("diff_del_gutter")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("del_gutter"));
                let chg_fg = ov
                    .get("diff_change_fg")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("change_fg"));
                let chg_gutter = ov
                    .get("diff_change_gutter")
                    .map(|c| c.rgb)
                    .unwrap_or_else(|| d_get("change_gutter"));
                out.push_str("    DiffTokens {\n");
                let _ = writeln!(
                    out,
                    "        add_bg: {},",
                    fmt_rgba(add_bg, da_get("add_bg_alpha"))
                );
                let _ = writeln!(out, "        add_fg: {},", fmt_rgb(add_fg));
                let _ = writeln!(
                    out,
                    "        add_word_bg: {},",
                    fmt_rgba(d_get("add_word_bg"), da_get("add_word_bg_alpha"))
                );
                let _ = writeln!(out, "        add_gutter: {},", fmt_rgb(add_gutter));
                let _ = writeln!(
                    out,
                    "        del_bg: {},",
                    fmt_rgba(d_get("del_bg"), da_get("del_bg_alpha"))
                );
                let _ = writeln!(out, "        del_fg: {},", fmt_rgb(del_fg));
                let _ = writeln!(
                    out,
                    "        del_word_bg: {},",
                    fmt_rgba(d_get("del_word_bg"), da_get("del_word_bg_alpha"))
                );
                let _ = writeln!(out, "        del_gutter: {},", fmt_rgb(del_gutter));
                let _ = writeln!(
                    out,
                    "        change_bg: {},",
                    fmt_rgba(d_get("change_bg"), da_get("change_bg_alpha"))
                );
                let _ = writeln!(out, "        change_fg: {},", fmt_rgb(chg_fg));
                let _ = writeln!(
                    out,
                    "        change_word_bg: {},",
                    fmt_rgba(d_get("change_word_bg"), da_get("change_word_bg_alpha"))
                );
                let _ = writeln!(out, "        change_gutter: {},", fmt_rgb(chg_gutter));
                let _ = writeln!(
                    out,
                    "        conflict_bg: {},",
                    fmt_rgba(d_get("conflict_bg"), da_get("conflict_bg_alpha"))
                );
                let _ = writeln!(
                    out,
                    "        conflict_fg: {},",
                    fmt_rgb(d_get("conflict_fg"))
                );
                let _ = writeln!(
                    out,
                    "        conflict_word_bg: {},",
                    fmt_rgba(d_get("conflict_word_bg"), da_get("conflict_word_bg_alpha"))
                );
                let _ = writeln!(
                    out,
                    "        conflict_gutter: {},",
                    fmt_rgb(d_get("conflict_gutter"))
                );
                let _ = writeln!(
                    out,
                    "        hunk_bg: {},",
                    fmt_rgba(d_get("hunk_bg"), da_get("hunk_bg_alpha"))
                );
                let _ = writeln!(out, "        hunk_fg: {},", fmt_rgb(d_get("hunk_fg")));
                out.push_str("    },\n");
            }
        }
        out.push_str("];\n\n");

        // 4. ANSI: [AnsiTokens; THEME_COUNT]
        let _ = writeln!(
            out,
            "/// Materialized AnsiTokens for all {THEME_COUNT} themes."
        );
        out.push_str("pub static ANSI: [AnsiTokens; THEME_COUNT] = [\n");
        for slug in POLARITY_THEMES {
            let Some(t) = self.themes.get(*slug) else {
                continue;
            };
            let a_get = |k: &str| {
                t.ansi
                    .get(k)
                    .map(|c| c.rgb)
                    .unwrap_or(Rgb8 { r: 0, g: 0, b: 0 })
            };
            let ar_get = |k: &str| t.ansi_roles.get(k).copied().unwrap_or(-1) as i8;
            out.push_str("    AnsiTokens {\n");
            out.push_str("        palette16: [\n");
            let mut q_indices = [0u8; 16];
            for (i, slot) in q_indices.iter_mut().enumerate() {
                let col = a_get(&format!("color_{i}"));
                *slot = quantize_ansi256(col);
                let _ = writeln!(out, "            {},", fmt_rgb(col));
            }
            out.push_str("        ],\n");
            let _ = writeln!(out, "        palette256_indices: {q_indices:?},");
            let _ = writeln!(
                out,
                "        terminal_bg: {},",
                fmt_rgb(a_get("terminal_bg"))
            );
            let _ = writeln!(
                out,
                "        terminal_fg: {},",
                fmt_rgb(a_get("terminal_fg"))
            );
            let _ = writeln!(out, "        cursor_bg: {},", fmt_rgb(a_get("cursor_bg")));
            let _ = writeln!(out, "        cursor_fg: {},", fmt_rgb(a_get("cursor_fg")));
            let _ = writeln!(
                out,
                "        selection_bg: {},",
                fmt_rgb(a_get("selection_bg"))
            );
            for k in ANSI_ROLE_KEYS {
                let _ = writeln!(out, "        {k}: {},", ar_get(k));
            }
            out.push_str("    },\n");
        }
        out.push_str("];\n\n");

        // 5. SYNTAX: [SyntaxTokens; THEME_COUNT]
        let _ = writeln!(
            out,
            "/// Materialized 20-role SyntaxTokens for all {THEME_COUNT} themes."
        );
        out.push_str("pub static SYNTAX: [SyntaxTokens; THEME_COUNT] = [\n");
        for slug in POLARITY_THEMES {
            let Some(t) = self.themes.get(*slug) else {
                continue;
            };
            let sy_get = |k: &str| {
                t.syntax
                    .get(k)
                    .map(|c| c.rgb)
                    .unwrap_or(Rgb8 { r: 0, g: 0, b: 0 })
            };
            out.push_str("    SyntaxTokens {\n");
            for k in SYNTAX_KEYS {
                let field = match *k {
                    "type" => "type_name",
                    "macro" => "macro_call",
                    other => other,
                };
                let _ = writeln!(out, "        {field}: {},", fmt_rgb(sy_get(k)));
            }
            out.push_str("    },\n");
        }
        out.push_str("];\n\n");

        // 6. SPECS: [ThemeSpec; THEME_COUNT * 2]
        out.push_str("/// Materialized compact ThemeSpec entries (base at 2*i, CVD at 2*i+1).\n");
        out.push_str("pub static SPECS: [ThemeSpec; THEME_COUNT * 2] = [\n");
        for (i, slug) in POLARITY_THEMES.iter().enumerate() {
            let Some(t) = self.themes.get(*slug) else {
                continue;
            };
            let variant = slug_to_theme_variant(slug);
            let pol = if t.polarity == "dark" {
                "ThemePolarity::Dark"
            } else {
                "ThemePolarity::Light"
            };
            let is_hc = HC_BASELINES.contains(slug);
            let cap = slug_to_capsule_variant(&t.capsule_variant);
            let base_idx = i * 2;
            let cvd_idx = i * 2 + 1;
            let _ = writeln!(
                out,
                "    ThemeSpec {{ id: {variant}, polarity: {pol}, cvd_safe: false, is_high_contrast: {is_hc}, chrome_idx: {base_idx}, safety_idx: {cap}, diff_idx: {base_idx}, ansi_idx: {i}, syntax_idx: {i}, _pad: [0; 3] }},"
            );
            let _ = writeln!(
                out,
                "    ThemeSpec {{ id: {variant}, polarity: {pol}, cvd_safe: true, is_high_contrast: {is_hc}, chrome_idx: {cvd_idx}, safety_idx: {cap}, diff_idx: {cvd_idx}, ansi_idx: {i}, syntax_idx: {i}, _pad: [0; 3] }},"
            );
        }
        out.push_str("];\n\n");

        // 7. THEMES: [[u8; 2]; THEME_COUNT]
        out.push_str("/// Zero-relocation `[theme_id][cvd_safe]` index table into `SPECS`.\n");
        out.push_str("pub static THEMES: [[u8; 2]; THEME_COUNT] = [\n");
        for i in 0..POLARITY_THEMES.len() {
            let _ = writeln!(out, "    [{}, {}],", i * 2, i * 2 + 1);
        }
        out.push_str("];\n");

        // Keep helper referenced so rustc doesn't warn on family_to_variant.
        let _ = family_to_variant("sharbh");
        out
    }
}

#[cfg(test)]
mod hex_utf8_tests {
    use super::{Rgb8, parse_hex_rgb};

    #[test]
    fn parse_hex_rgb_rejects_non_ascii_without_utf8_panic() {
        assert_eq!(parse_hex_rgb("#\u{1f600}aa"), None);
        assert_eq!(parse_hex_rgb("#\u{00e9}\u{00e9}\u{00e9}"), None);
        assert_eq!(
            parse_hex_rgb("#1a2b3c"),
            Some(Rgb8 {
                r: 0x1a,
                g: 0x2b,
                b: 0x3c
            })
        );
    }
}
