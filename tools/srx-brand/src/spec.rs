//! Strict schema v2 `brand/spec.yaml` parser, theme reader, and Zone-1 denylist parser.

pub use crate::yaml_util::{
    DENYLIST_SCHEMA_VERSION, MAX_SPEC_BYTES, ThemePalette, Zone1Denylist,
    load_theme_palette_from_toml, parse_hex_rgb, parse_zone1_denylist_yaml,
};
pub(crate) use crate::yaml_util::{
    normalize_hex, parse_f32_array, parse_flow_array, parse_flow_map, parse_opt_string,
    parse_u8_triple, strip_yaml_comment, unquote_scalar,
};
use crate::fs_safe::validate_rel_path;
use std::collections::HashSet;
use std::path::Path;

pub const SPEC_SCHEMA_VERSION: u32 = 2;
pub const SPEC_REL_PATH: &str = "brand/spec.yaml";
pub const MIN_MASTER_WIDTH: u32 = 2560;
pub const MAX_IMAGE_DIM: u32 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PillarKind {
    Sharbh,
    Prangri,
    Shulni,
    Mandrh,
    Tantrh,
    Shankh,
    Granth,
    Sutrh,
    Netrh,
    Bhedh,
    Kramh,
    Shakh,
    Shodh,
    Suchi,
    Chitr,
    Vyuhh,
    Sarni,
    Swarh,
    Sabha,
}

impl PillarKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sharbh" => Ok(Self::Sharbh),
            "prangri" => Ok(Self::Prangri),
            "shulni" => Ok(Self::Shulni),
            "mandrh" => Ok(Self::Mandrh),
            "tantrh" => Ok(Self::Tantrh),
            "shankh" => Ok(Self::Shankh),
            "granth" => Ok(Self::Granth),
            "sutrh" => Ok(Self::Sutrh),
            "netrh" => Ok(Self::Netrh),
            "bhedh" => Ok(Self::Bhedh),
            "kramh" => Ok(Self::Kramh),
            "shakh" => Ok(Self::Shakh),
            "shodh" => Ok(Self::Shodh),
            "suchi" => Ok(Self::Suchi),
            "chitr" => Ok(Self::Chitr),
            "vyuhh" => Ok(Self::Vyuhh),
            "sarni" => Ok(Self::Sarni),
            "swarh" => Ok(Self::Swarh),
            "sabha" => Ok(Self::Sabha),
            other => Err(format!(
                "[BRAND_SPEC_INVALID] Unknown pillar '{other}'. Use one of the 5 core pillars or 14 Sharbh app slugs."
            )),
        }
    }

    pub fn spec(self) -> PillarSpec {
        match self {
            Self::Sharbh => PillarSpec {
                slug: "sharbh",
                canvas: (16, 4, 8),
                rim: (56, 189, 248),
                has_trinity_header: true,
            },
            Self::Prangri => PillarSpec {
                slug: "prangri",
                canvas: (3, 15, 23),
                rim: (56, 189, 248),
                has_trinity_header: false,
            },
            Self::Shulni => PillarSpec {
                slug: "shulni",
                canvas: (4, 24, 17),
                rim: (52, 211, 153),
                has_trinity_header: false,
            },
            Self::Mandrh => PillarSpec {
                slug: "mandrh",
                canvas: (11, 13, 20),
                rim: (244, 114, 182),
                has_trinity_header: false,
            },
            Self::Tantrh => PillarSpec {
                slug: "tantrh",
                canvas: (11, 12, 16),
                rim: (212, 175, 55),
                has_trinity_header: false,
            },
            Self::Shankh => PillarSpec {
                slug: "shankh",
                canvas: (0x04, 0x16, 0x1A),
                rim: (0x22, 0xD3, 0xEE),
                has_trinity_header: false,
            },
            Self::Granth => PillarSpec {
                slug: "granth",
                canvas: (0x17, 0x11, 0x05),
                rim: (0xFB, 0xBF, 0x24),
                has_trinity_header: false,
            },
            Self::Sutrh => PillarSpec {
                slug: "sutrh",
                canvas: (0x13, 0x09, 0x1D),
                rim: (0xC0, 0x84, 0xFC),
                has_trinity_header: false,
            },
            Self::Netrh => PillarSpec {
                slug: "netrh",
                canvas: (0x06, 0x12, 0x24),
                rim: (0x60, 0xA5, 0xFA),
                has_trinity_header: false,
            },
            Self::Bhedh => PillarSpec {
                slug: "bhedh",
                canvas: (0x12, 0x0B, 0x14),
                rim: (0xF4, 0x3F, 0x5E),
                has_trinity_header: false,
            },
            Self::Kramh => PillarSpec {
                slug: "kramh",
                canvas: (0x05, 0x17, 0x16),
                rim: (0x2D, 0xD4, 0xBF),
                has_trinity_header: false,
            },
            Self::Shakh => PillarSpec {
                slug: "shakh",
                canvas: (0x05, 0x18, 0x0D),
                rim: (0x4A, 0xDE, 0x80),
                has_trinity_header: false,
            },
            Self::Shodh => PillarSpec {
                slug: "shodh",
                canvas: (0x1A, 0x0D, 0x05),
                rim: (0xFB, 0x92, 0x3C),
                has_trinity_header: false,
            },
            Self::Suchi => PillarSpec {
                slug: "suchi",
                canvas: (0x0B, 0x0D, 0x22),
                rim: (0x81, 0x8C, 0xF8),
                has_trinity_header: false,
            },
            Self::Chitr => PillarSpec {
                slug: "chitr",
                canvas: (0x1A, 0x07, 0x1D),
                rim: (0xE8, 0x79, 0xF9),
                has_trinity_header: false,
            },
            Self::Vyuhh => PillarSpec {
                slug: "vyuhh",
                canvas: (0x17, 0x13, 0x05),
                rim: (0xFA, 0xCC, 0x15),
                has_trinity_header: false,
            },
            Self::Sarni => PillarSpec {
                slug: "sarni",
                canvas: (0x04, 0x13, 0x20),
                rim: (0x38, 0xBD, 0xF8),
                has_trinity_header: false,
            },
            Self::Swarh => PillarSpec {
                slug: "swarh",
                canvas: (0x1C, 0x08, 0x13),
                rim: (0xF4, 0x72, 0xB6),
                has_trinity_header: false,
            },
            Self::Sabha => PillarSpec {
                slug: "sabha",
                canvas: (0x04, 0x17, 0x12),
                rim: (0x34, 0xD3, 0x99),
                has_trinity_header: false,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PillarSpec {
    pub slug: &'static str,
    pub canvas: (u8, u8, u8),
    pub rim: (u8, u8, u8),
    pub has_trinity_header: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    Zone1,
    Zone2,
}

impl Zone {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zone1 => "zone1",
            Self::Zone2 => "zone2",
        }
    }

    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "zone1" => Ok(Self::Zone1),
            "zone2" => Ok(Self::Zone2),
            other => Err(format!(
                "[BRAND_SPEC_INVALID] Unknown zone '{other}'. Use zone1 or zone2."
            )),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MasterSpec {
    pub path: String,
    pub min_width: u32,
    pub focal_rect: [f32; 4],
    pub target_fill_ratio: [f32; 2],
    pub icon_fill_ratio: [f32; 2],
    pub max_centroid_offset: f32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatesSpec {
    pub emblem_full: String,
    pub emblem_mono: String,
    pub lockup_dark: String,
    pub lockup_light: String,
    pub trinity_lockup_dark: Option<String>,
    pub trinity_lockup_light: Option<String>,
    pub lockup_overlay_png: String,
    pub trinity_overlay_png: Option<String>,
}

impl PlatesSpec {
    pub fn plate_path(&self, key: &str) -> Option<&str> {
        match key {
            "emblem_full" => Some(&self.emblem_full),
            "emblem_mono" => Some(&self.emblem_mono),
            "lockup_dark" => Some(&self.lockup_dark),
            "lockup_light" => Some(&self.lockup_light),
            "trinity_lockup_dark" => self.trinity_lockup_dark.as_deref(),
            "trinity_lockup_light" => self.trinity_lockup_light.as_deref(),
            _ => None,
        }
    }

    pub fn all_paths(&self) -> Vec<&str> {
        let mut out = vec![
            self.emblem_full.as_str(),
            self.emblem_mono.as_str(),
            self.lockup_dark.as_str(),
            self.lockup_light.as_str(),
            self.lockup_overlay_png.as_str(),
        ];
        if let Some(p) = &self.trinity_lockup_dark {
            out.push(p.as_str());
        }
        if let Some(p) = &self.trinity_lockup_light {
            out.push(p.as_str());
        }
        if let Some(p) = &self.trinity_overlay_png {
            out.push(p.as_str());
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SvgVariant {
    Dark,
    Light,
    Small,
    Mono,
    PrintDark,
    PrintLight,
    PrintSticker,
}

impl SvgVariant {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "dark" => Ok(Self::Dark),
            "light" => Ok(Self::Light),
            "small" => Ok(Self::Small),
            "mono" => Ok(Self::Mono),
            "print_dark" => Ok(Self::PrintDark),
            "print_light" => Ok(Self::PrintLight),
            "print_sticker" => Ok(Self::PrintSticker),
            other => Err(format!(
                "[BRAND_SPEC_INVALID] Unknown svg_outputs variant '{other}'."
            )),
        }
    }

    pub fn is_print(self) -> bool {
        matches!(self, Self::PrintDark | Self::PrintLight | Self::PrintSticker)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SvgOutputSpec {
    pub plate: String,
    pub out: String,
    pub variant: SvgVariant,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CuratedSpec {
    pub path: String,
    pub source_master: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelegatedRule {
    Path { path: String, owner: String },
    Prefix { prefix: String, owner: String },
    Glob { glob: String, owner: String },
}

impl DelegatedRule {
    pub fn owner(&self) -> &str {
        match self {
            Self::Path { owner, .. }
            | Self::Prefix { owner, .. }
            | Self::Glob { owner, .. } => owner,
        }
    }

    pub fn matches(&self, rel: &str) -> bool {
        match self {
            Self::Path { path, .. } => rel == path,
            Self::Prefix { prefix, .. } => rel.starts_with(prefix),
            Self::Glob { glob, .. } => matches_simple_glob(glob, rel),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorSpec {
    pub source: String,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct BrandSpec {
    pub schema_version: u32,
    pub pillar: PillarKind,
    pub zone: Zone,
    pub zone1_denylist: Option<String>,
    pub theme_file: String,
    pub theme_section: String,
    pub rim_rgb: [u8; 3],
    pub artwork_stops: Vec<String>,
    pub cut_contour: String,
    pub master: MasterSpec,
    pub plates: PlatesSpec,
    pub svg_outputs: Vec<SvgOutputSpec>,
    pub curated: Vec<CuratedSpec>,
    pub delegated: Vec<DelegatedRule>,
    pub mirrors: Vec<MirrorSpec>,
}

fn matches_simple_glob(pattern: &str, rel: &str) -> bool {
    if let Some((prefix, suffix)) = pattern.split_once("**/") {
        rel.starts_with(prefix) && matches_star_suffix(suffix, &rel[prefix.len()..])
    } else if let Some((prefix, suffix)) = pattern.split_once('*') {
        rel.starts_with(prefix) && rel.ends_with(suffix) && rel.len() >= prefix.len() + suffix.len()
    } else {
        rel == pattern
    }
}

fn matches_star_suffix(suffix: &str, tail: &str) -> bool {
    if let Some(ext) = suffix.strip_prefix('*') {
        tail.ends_with(ext)
    } else {
        tail == suffix || tail.ends_with(&format!("/{suffix}"))
    }
}

pub fn matches_delegated<'a>(rel: &str, rules: &'a [DelegatedRule]) -> Option<&'a str> {
    rules.iter().find(|r| r.matches(rel)).map(DelegatedRule::owner)
}

#[derive(Default)]
struct PartialSpec {
    schema_version: Option<u32>,
    pillar: Option<PillarKind>,
    zone: Option<Zone>,
    zone1_denylist: Option<Option<String>>,
    theme_file: Option<String>,
    theme_section: Option<String>,
    rim_rgb: Option<[u8; 3]>,
    artwork_stops: Option<Vec<String>>,
    cut_contour: Option<String>,
    master_path: Option<String>,
    master_min_width: Option<u32>,
    master_focal_rect: Option<[f32; 4]>,
    master_target_fill: Option<[f32; 2]>,
    master_icon_fill: Option<[f32; 2]>,
    master_max_centroid: Option<f32>,
    plate_emblem_full: Option<String>,
    plate_emblem_mono: Option<String>,
    plate_lockup_dark: Option<String>,
    plate_lockup_light: Option<String>,
    plate_trinity_dark: Option<Option<String>>,
    plate_trinity_light: Option<Option<String>>,
    plate_lockup_overlay: Option<String>,
    plate_trinity_overlay: Option<Option<String>>,
    svg_outputs: Vec<SvgOutputSpec>,
    curated: Vec<CuratedSpec>,
    delegated: Vec<DelegatedRule>,
    mirrors: Vec<MirrorSpec>,
}

fn set_once<T>(slot: &mut Option<T>, val: T, key: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("[BRAND_SPEC_INVALID] Duplicate key '{key}'."));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_master_field(p: &mut PartialSpec, k: &str, v: &str) -> Result<(), String> {
    match k {
        "path" => {
            let s = unquote_scalar(v)?;
            validate_rel_path(&s)?;
            set_once(&mut p.master_path, s, "master.path")
        }
        "min_width" => {
            let n = v
                .parse::<u32>()
                .map_err(|e| format!("[BRAND_SPEC_INVALID] Invalid master.min_width '{v}': {e}."))?;
            set_once(&mut p.master_min_width, n, "master.min_width")
        }
        "focal_rect" => set_once(&mut p.master_focal_rect, parse_f32_array(v, "focal_rect")?, "master.focal_rect"),
        "target_fill_ratio" => {
            set_once(&mut p.master_target_fill, parse_f32_array(v, "target_fill_ratio")?, "master.target_fill_ratio")
        }
        "icon_fill_ratio" => {
            set_once(&mut p.master_icon_fill, parse_f32_array(v, "icon_fill_ratio")?, "master.icon_fill_ratio")
        }
        "max_centroid_offset" => {
            let n = v.parse::<f32>().map_err(|e| {
                format!("[BRAND_SPEC_INVALID] Invalid max_centroid_offset '{v}': {e}.")
            })?;
            set_once(&mut p.master_max_centroid, n, "master.max_centroid_offset")
        }
        other => Err(format!("[BRAND_SPEC_INVALID] Unknown master key '{other}'.")),
    }
}

fn parse_plates_field(p: &mut PartialSpec, k: &str, v: &str) -> Result<(), String> {
    match k {
        "emblem_full" => {
            let s = unquote_scalar(v)?;
            validate_rel_path(&s)?;
            set_once(&mut p.plate_emblem_full, s, "plates.emblem_full")
        }
        "emblem_mono" => {
            let s = unquote_scalar(v)?;
            validate_rel_path(&s)?;
            set_once(&mut p.plate_emblem_mono, s, "plates.emblem_mono")
        }
        "lockup_dark" => {
            let s = unquote_scalar(v)?;
            validate_rel_path(&s)?;
            set_once(&mut p.plate_lockup_dark, s, "plates.lockup_dark")
        }
        "lockup_light" => {
            let s = unquote_scalar(v)?;
            validate_rel_path(&s)?;
            set_once(&mut p.plate_lockup_light, s, "plates.lockup_light")
        }
        "trinity_lockup_dark" => {
            let opt = parse_opt_string(v)?;
            if let Some(s) = &opt {
                validate_rel_path(s)?;
            }
            set_once(&mut p.plate_trinity_dark, opt, "plates.trinity_lockup_dark")
        }
        "trinity_lockup_light" => {
            let opt = parse_opt_string(v)?;
            if let Some(s) = &opt {
                validate_rel_path(s)?;
            }
            set_once(&mut p.plate_trinity_light, opt, "plates.trinity_lockup_light")
        }
        "lockup_overlay_png" => {
            let s = unquote_scalar(v)?;
            validate_rel_path(&s)?;
            set_once(&mut p.plate_lockup_overlay, s, "plates.lockup_overlay_png")
        }
        "trinity_overlay_png" => {
            let opt = parse_opt_string(v)?;
            if let Some(s) = &opt {
                validate_rel_path(s)?;
            }
            set_once(&mut p.plate_trinity_overlay, opt, "plates.trinity_overlay_png")
        }
        other => Err(format!("[BRAND_SPEC_INVALID] Unknown plates key '{other}'.")),
    }
}

fn parse_svg_output_item(raw: &str) -> Result<SvgOutputSpec, String> {
    let entries = parse_flow_map(raw)?;
    let (mut plate, mut out, mut variant) = (None, None, None);
    for (k, v) in entries {
        match k.as_str() {
            "plate" => plate = Some(unquote_scalar(&v)?),
            "out" => out = Some(unquote_scalar(&v)?),
            "variant" => variant = Some(SvgVariant::parse(&unquote_scalar(&v)?)?),
            other => return Err(format!("[BRAND_SPEC_INVALID] Unknown svg_outputs key '{other}'.")),
        }
    }
    let out_path = out.ok_or_else(|| "[BRAND_SPEC_INVALID] svg_outputs missing 'out'.".to_owned())?;
    validate_rel_path(&out_path)?;
    Ok(SvgOutputSpec {
        plate: plate.ok_or_else(|| "[BRAND_SPEC_INVALID] svg_outputs missing 'plate'.".to_owned())?,
        out: out_path,
        variant: variant.ok_or_else(|| "[BRAND_SPEC_INVALID] svg_outputs missing 'variant'.".to_owned())?,
    })
}

fn parse_curated_item(raw: &str) -> Result<CuratedSpec, String> {
    let entries = parse_flow_map(raw)?;
    let (mut path, mut source_master) = (None, None);
    for (k, v) in entries {
        match k.as_str() {
            "path" => path = Some(unquote_scalar(&v)?),
            "source_master" => source_master = Some(parse_opt_string(&v)?),
            other => return Err(format!("[BRAND_SPEC_INVALID] Unknown curated key '{other}'.")),
        }
    }
    let p = path.ok_or_else(|| "[BRAND_SPEC_INVALID] curated missing 'path'.".to_owned())?;
    validate_rel_path(&p)?;
    if let Some(Some(sm)) = &source_master {
        validate_rel_path(sm)?;
    }
    Ok(CuratedSpec {
        path: p,
        source_master: source_master.flatten(),
    })
}

fn parse_delegated_item(raw: &str) -> Result<DelegatedRule, String> {
    let entries = parse_flow_map(raw)?;
    let (mut path, mut prefix, mut glob, mut owner) = (None, None, None, None);
    for (k, v) in entries {
        match k.as_str() {
            "path" => path = Some(unquote_scalar(&v)?),
            "prefix" => prefix = Some(unquote_scalar(&v)?),
            "glob" => glob = Some(unquote_scalar(&v)?),
            "owner" => owner = Some(unquote_scalar(&v)?),
            other => return Err(format!("[BRAND_SPEC_INVALID] Unknown delegated key '{other}'.")),
        }
    }
    let owner = owner.ok_or_else(|| "[BRAND_SPEC_INVALID] delegated missing 'owner'.".to_owned())?;
    if owner.is_empty() {
        return Err("[BRAND_SPEC_INVALID] delegated owner cannot be empty.".to_owned());
    }
    match (path, prefix, glob) {
        (Some(p), None, None) => {
            validate_rel_path(&p)?;
            Ok(DelegatedRule::Path { path: p, owner })
        }
        (None, Some(pr), None) => {
            if pr.is_empty() || pr == "brand" || pr == "brand/" || pr == "/" {
                return Err(format!(
                    "[BRAND_SPEC_INVALID] delegated prefix '{pr}' cannot be empty or catch-all 'brand/'."
                ));
            }
            if !pr.ends_with('/') {
                return Err(format!(
                    "[BRAND_SPEC_INVALID] delegated prefix '{pr}' must end with '/'."
                ));
            }
            validate_rel_path(&pr[..pr.len() - 1])?;
            Ok(DelegatedRule::Prefix { prefix: pr, owner })
        }
        (None, None, Some(g)) => {
            if g.is_empty() || g.contains("..") || g.contains('\\') || g.starts_with('/') {
                return Err(format!("[BRAND_SPEC_INVALID] Invalid delegated glob '{g}'."));
            }
            if g == "brand/**" || g == "brand/**/*" {
                return Err(format!(
                    "[BRAND_SPEC_INVALID] delegated glob '{g}' cannot catch all brand/ files."
                ));
            }
            Ok(DelegatedRule::Glob { glob: g, owner })
        }
        _ => Err("[BRAND_SPEC_INVALID] delegated item must set exactly one of path, prefix, or glob.".to_owned()),
    }
}

fn parse_mirror_item(raw: &str) -> Result<MirrorSpec, String> {
    let entries = parse_flow_map(raw)?;
    let (mut source, mut target) = (None, None);
    for (k, v) in entries {
        match k.as_str() {
            "source" => source = Some(unquote_scalar(&v)?),
            "target" => target = Some(unquote_scalar(&v)?),
            other => return Err(format!("[BRAND_SPEC_INVALID] Unknown mirrors key '{other}'.")),
        }
    }
    let s = source.ok_or_else(|| "[BRAND_SPEC_INVALID] mirrors missing 'source'.".to_owned())?;
    let t = target.ok_or_else(|| "[BRAND_SPEC_INVALID] mirrors missing 'target'.".to_owned())?;
    validate_rel_path(&s)?;
    validate_rel_path(&t)?;
    Ok(MirrorSpec { source: s, target: t })
}

fn validate_spec(p: PartialSpec) -> Result<BrandSpec, String> {
    let schema_version = p
        .schema_version
        .ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'schema_version'.".to_owned())?;
    if schema_version != SPEC_SCHEMA_VERSION {
        return Err(format!(
            "[BRAND_SPEC_INVALID] Unsupported spec schema_version {schema_version}. Expected {SPEC_SCHEMA_VERSION}."
        ));
    }
    let pillar = p.pillar.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'pillar'.".to_owned())?;
    let zone = p.zone.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'zone'.".to_owned())?;
    let zone1_denylist = p.zone1_denylist.flatten();
    if zone == Zone::Zone1 && zone1_denylist.is_none() {
        return Err("[BRAND_SPEC_INVALID] zone1 requires 'zone1_denylist' path.".to_owned());
    }
    let min_width = p
        .master_min_width
        .ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'master.min_width'.".to_owned())?;
    if !(MIN_MASTER_WIDTH..=MAX_IMAGE_DIM).contains(&min_width) {
        return Err(format!(
            "[BRAND_SPEC_INVALID] master.min_width {min_width} outside [{MIN_MASTER_WIDTH}, {MAX_IMAGE_DIM}]."
        ));
    }
    let fr = p
        .master_focal_rect
        .ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'master.focal_rect'.".to_owned())?;
    if fr[0] < 0.0 || fr[1] < 0.0 || fr[2] <= 0.0 || fr[3] <= 0.0 || fr[0] + fr[2] > 1.0001 || fr[1] + fr[3] > 1.0001 {
        return Err(format!("[BRAND_SPEC_INVALID] Invalid master.focal_rect {fr:?}."));
    }
    let tfr = p
        .master_target_fill
        .ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'master.target_fill_ratio'.".to_owned())?;
    let ifr = p
        .master_icon_fill
        .ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'master.icon_fill_ratio'.".to_owned())?;
    if !(0.0 < tfr[0] && tfr[0] < tfr[1] && tfr[1] <= 1.0) {
        return Err(format!("[BRAND_SPEC_INVALID] Invalid target_fill_ratio {tfr:?}."));
    }
    if !(0.0 < ifr[0] && ifr[0] < ifr[1] && ifr[1] <= 1.0) {
        return Err(format!("[BRAND_SPEC_INVALID] Invalid icon_fill_ratio {ifr:?}."));
    }
    let mco = p
        .master_max_centroid
        .ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'master.max_centroid_offset'.".to_owned())?;
    if !(0.0 < mco && mco <= 0.5) {
        return Err(format!("[BRAND_SPEC_INVALID] Invalid max_centroid_offset {mco}."));
    }
    let master = MasterSpec {
        path: p.master_path.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'master.path'.".to_owned())?,
        min_width,
        focal_rect: fr,
        target_fill_ratio: tfr,
        icon_fill_ratio: ifr,
        max_centroid_offset: mco,
    };
    let plates = PlatesSpec {
        emblem_full: p.plate_emblem_full.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'plates.emblem_full'.".to_owned())?,
        emblem_mono: p.plate_emblem_mono.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'plates.emblem_mono'.".to_owned())?,
        lockup_dark: p.plate_lockup_dark.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'plates.lockup_dark'.".to_owned())?,
        lockup_light: p.plate_lockup_light.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'plates.lockup_light'.".to_owned())?,
        trinity_lockup_dark: p.plate_trinity_dark.flatten(),
        trinity_lockup_light: p.plate_trinity_light.flatten(),
        lockup_overlay_png: p.plate_lockup_overlay.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'plates.lockup_overlay_png'.".to_owned())?,
        trinity_overlay_png: p.plate_trinity_overlay.flatten(),
    };
    let mut seen_svg = HashSet::new();
    for out in &p.svg_outputs {
        if plates.plate_path(&out.plate).is_none() {
            return Err(format!(
                "[BRAND_SPEC_INVALID] svg_outputs references missing or null plate '{}'.",
                out.plate
            ));
        }
        if !seen_svg.insert(out.out.clone()) {
            return Err(format!("[BRAND_SPEC_INVALID] Duplicate svg_outputs path '{}'.", out.out));
        }
        if matches_delegated(&out.out, &p.delegated).is_some() {
            return Err(format!(
                "[BRAND_SPEC_INVALID] svg_outputs path '{}' overlaps delegated rule.",
                out.out
            ));
        }
    }
    let mut seen_curated = HashSet::new();
    for c in &p.curated {
        if !seen_curated.insert(c.path.clone()) {
            return Err(format!("[BRAND_SPEC_INVALID] Duplicate curated path '{}'.", c.path));
        }
        if seen_svg.contains(&c.path) || c.path == master.path {
            return Err(format!(
                "[BRAND_SPEC_INVALID] Curated path '{}' overlaps master or svg_outputs.",
                c.path
            ));
        }
        if matches_delegated(&c.path, &p.delegated).is_some() {
            return Err(format!(
                "[BRAND_SPEC_INVALID] Curated path '{}' overlaps delegated rule.",
                c.path
            ));
        }
    }
    let mut seen_mirror = HashSet::new();
    for m in &p.mirrors {
        if !seen_mirror.insert(m.target.clone()) {
            return Err(format!("[BRAND_SPEC_INVALID] Duplicate mirror target '{}'.", m.target));
        }
        if m.source == m.target {
            return Err(format!("[BRAND_SPEC_INVALID] Mirror source equals target '{}'.", m.source));
        }
    }
    Ok(BrandSpec {
        schema_version,
        pillar,
        zone,
        zone1_denylist,
        theme_file: p.theme_file.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'theme_file'.".to_owned())?,
        theme_section: p.theme_section.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'theme_section'.".to_owned())?,
        rim_rgb: p.rim_rgb.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'rim_rgb'.".to_owned())?,
        artwork_stops: p.artwork_stops.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'artwork_stops'.".to_owned())?,
        cut_contour: p.cut_contour.ok_or_else(|| "[BRAND_SPEC_INVALID] Missing 'cut_contour'.".to_owned())?,
        master,
        plates,
        svg_outputs: p.svg_outputs,
        curated: p.curated,
        delegated: p.delegated,
        mirrors: p.mirrors,
    })
}

/// Parses a strict schema v2 `brand/spec.yaml` document.
pub fn parse_spec_yaml(text: &str) -> Result<BrandSpec, String> {
    if text.len() as u64 > MAX_SPEC_BYTES {
        return Err(format!("[BRAND_CAP_EXCEEDED] brand/spec.yaml exceeds {MAX_SPEC_BYTES} B."));
    }
    let mut p = PartialSpec::default();
    let mut section = String::new();
    let mut seen_top = HashSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.contains('\t') {
            return Err(format!("[BRAND_SPEC_INVALID] Tab indentation forbidden at line {line_no}."));
        }
        let clean = strip_yaml_comment(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() {
            continue;
        }
        if raw_line.starts_with("  ") {
            match section.as_str() {
                "master" => {
                    let (k, v) = trimmed.split_once(':').ok_or_else(|| {
                        format!("[BRAND_SPEC_INVALID] Invalid master line {line_no}: '{trimmed}'.")
                    })?;
                    parse_master_field(&mut p, k.trim(), v.trim())?;
                }
                "plates" => {
                    let (k, v) = trimmed.split_once(':').ok_or_else(|| {
                        format!("[BRAND_SPEC_INVALID] Invalid plates line {line_no}: '{trimmed}'.")
                    })?;
                    parse_plates_field(&mut p, k.trim(), v.trim())?;
                }
                "svg_outputs" => {
                    let item = trimmed.strip_prefix("- ").ok_or_else(|| {
                        format!("[BRAND_SPEC_INVALID] Expected '- {{...}}' in svg_outputs line {line_no}.")
                    })?;
                    p.svg_outputs.push(parse_svg_output_item(item)?);
                }
                "curated" => {
                    let item = trimmed.strip_prefix("- ").ok_or_else(|| {
                        format!("[BRAND_SPEC_INVALID] Expected '- {{...}}' in curated line {line_no}.")
                    })?;
                    p.curated.push(parse_curated_item(item)?);
                }
                "delegated" => {
                    let item = trimmed.strip_prefix("- ").ok_or_else(|| {
                        format!("[BRAND_SPEC_INVALID] Expected '- {{...}}' in delegated line {line_no}.")
                    })?;
                    p.delegated.push(parse_delegated_item(item)?);
                }
                "mirrors" => {
                    let item = trimmed.strip_prefix("- ").ok_or_else(|| {
                        format!("[BRAND_SPEC_INVALID] Expected '- {{...}}' in mirrors line {line_no}.")
                    })?;
                    p.mirrors.push(parse_mirror_item(item)?);
                }
                _ => {
                    return Err(format!(
                        "[BRAND_SPEC_INVALID] Unexpected indented line {line_no}: '{trimmed}'."
                    ));
                }
            }
            continue;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            return Err(format!("[BRAND_SPEC_INVALID] Invalid line {line_no}: '{trimmed}'."));
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        if !seen_top.insert(key.to_owned()) {
            return Err(format!("[BRAND_SPEC_INVALID] Duplicate top-level key '{key}'."));
        }
        section.clear();
        match key {
            "master" | "plates" | "svg_outputs" | "curated" | "delegated" | "mirrors" => {
                if val.is_empty() {
                    section = key.to_owned();
                } else if val == "[]" && matches!(key, "svg_outputs" | "curated" | "delegated" | "mirrors") {
                    continue;
                } else {
                    return Err(format!("[BRAND_SPEC_INVALID] Section '{key}' must be nested."));
                }
            }
            "schema_version" => {
                let n = val.parse::<u32>().map_err(|e| {
                    format!("[BRAND_SPEC_INVALID] Invalid schema_version '{val}': {e}.")
                })?;
                p.schema_version = Some(n);
            }
            "pillar" => p.pillar = Some(PillarKind::parse(&unquote_scalar(val)?)?),
            "zone" => p.zone = Some(Zone::parse(&unquote_scalar(val)?)?),
            "zone1_denylist" => {
                let opt = parse_opt_string(val)?;
                if let Some(s) = &opt {
                    validate_rel_path(s)?;
                }
                p.zone1_denylist = Some(opt);
            }
            "theme_file" => {
                let s = unquote_scalar(val)?;
                validate_rel_path(&s)?;
                p.theme_file = Some(s);
            }
            "theme_section" => p.theme_section = Some(unquote_scalar(val)?),
            "rim_rgb" => p.rim_rgb = Some(parse_u8_triple(val)?),
            "artwork_stops" => {
                let raw_stops = parse_flow_array(val)?;
                let mut stops = Vec::with_capacity(raw_stops.len());
                for s in raw_stops {
                    stops.push(normalize_hex(&s)?);
                }
                p.artwork_stops = Some(stops);
            }
            "cut_contour" => p.cut_contour = Some(normalize_hex(&unquote_scalar(val)?)?),
            other => return Err(format!("[BRAND_SPEC_INVALID] Unknown top-level key '{other}'.")),
        }
    }
    validate_spec(p)
}

/// Loads `bg_recessed`, `accent_primary`, and optional chrome colors from `spec.theme_file`.
pub fn load_theme_palette(repo_root: &Path, spec: &BrandSpec) -> Result<ThemePalette, String> {
    load_theme_palette_from_toml(repo_root, &spec.theme_file, &spec.theme_section)
}
