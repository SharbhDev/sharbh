//! Zero-dependency pure-Rust clean-room Apache-2.0 Nerd Font compiler, patcher, and SFNT verifier.

#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

pub mod devanagari;
#[path = "../../srx-icons/src/file_icons.rs"]
pub mod file_icons;
pub mod icon_preview;
#[path = "../../srx-icons/src/ir.rs"]
pub mod ir;
pub mod latin;
pub mod ligatures;
pub mod masters;
pub mod math;
pub mod nerd;
#[path = "../../srx-icons/src/nerd_vectors.rs"]
pub mod nerd_vectors;
pub mod outline;
pub mod patch;
pub mod scripts;
pub mod sfnt;
pub mod sha256;
pub mod specimen;
pub mod svg;
#[path = "../../srx-icons/src/trinity_vectors.rs"]
pub mod trinity_vectors;
#[path = "../../srx-icons/src/ui_icons.rs"]
pub mod ui_icons;
pub mod variants;

pub use devanagari::{
    DEVA_ABOVE_MARKS, DEVA_BELOW_MARKS, DEVA_RAKAR_ANCHOR, DEVA_REPHA_ANCHOR, DevanagariLigature,
    build_devanagari, build_devanagari_conjuncts, build_devanagari_half_forms,
    build_devanagari_matra_i_wide, build_devanagari_rakar_forms, build_devanagari_rakar_mark,
    build_devanagari_repha_mark,
};
pub use file_icons::{FILE_ICON_SPECS, FileIcon, FileIconSpec, total_file_vector_bytes};
pub use icon_preview::render_icon_preview_html;
pub use ir::{
    IconStyle, OpticalSize, render_android_vector_drawable, render_svg, validate_bytecode,
};
pub use latin::{FontStyle, FontWeight, GeneratedGlyph, GlyphMetricMode, TypefaceMaster};
pub use masters::{MasterContour, MasterGlyph, MonoMetrics, SansMetrics, interpolate_master};
pub use nerd::{NERD_V3_COMPAT_SPECS, SHARBH_PUA_END, SHARBH_PUA_SPECS, SHARBH_PUA_START};
pub use nerd_vectors::{NERD_V3_COMPAT_VECTORS, total_nerd_vector_bytes, unique_nerd_vector_bytes};
pub use outline::{
    ASCENDER, CAP_HEIGHT, DESCENDER, ITALIC_SLANT_TAN, MONO_ADVANCE, NORMAL_ICON_ADVANCE,
    OVERSHOOT, PathCmd, UPEM, X_HEIGHT,
};
pub use patch::{
    GO_SIDECAR_FILES, PatchedFontArtifact, PatchedGoSuite, PatchedPair, patch_go_suite,
    patch_ttf_pair, render_patched_manifest_toml,
};
pub use scripts::build_extended_scripts;
pub use sfnt::{
    BaseAnchorSpec, FontAuditReport, FontMetadata, GsubChainRule, GsubTables, KernPair,
    MarkAnchorSpec, MarkMarkAnchorSpec, build_ttf, build_ttf_full, build_ttf_with_gsub, verify_ttf,
};
pub use specimen::render_specimen_html;
pub use svg::{IconWidthMode, compile_ir_icon};
pub use trinity_vectors::{TRINITY_VECTORS, total_trinity_vector_bytes};
pub use ui_icons::{UI_ICON_SPECS, UiIcon, UiIconSpec, total_ui_vector_bytes};
pub use variants::{
    BuiltVariant, BuiltWebSubset, FONT_VARIANTS, FontVariantSpec, WEB_SUBSET_SPECS, WebSubsetSlice,
    WebSubsetSpec, build_all_variants, build_all_web_subsets, build_variant, build_web_subset,
    parse_manifest_hashes, render_manifest_toml, render_web_manifest_toml,
};
