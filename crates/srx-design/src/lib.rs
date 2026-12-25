#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Design Mode overlays (`A`, `G`, `D`), workspace-confined Source Map v3 lookup,
//! and fail-closed DOM secret scrubbing over `srx-webview` (`FF-098`).

pub mod error;
pub mod overlay;
pub mod scrub;
pub mod session;
pub mod sourcemap;

pub(crate) const fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const fn is_invisible_format(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{206A}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub use error::DesignError;
pub use overlay::{
    AlignmentGuide, BoxRect, BoxSpacing, DesignOverlayState, DimensionReadout, GuideAxis,
    MAX_ALIGNMENT_GUIDES, MAX_ALIGNMENT_SIBLINGS, MAX_GRID_COLUMNS, OverlayGridConfig, OverlayMode,
};
pub use scrub::{
    CssTokenDiff, GeneratedSourceHint, MAX_CSS_DIFF_PROPS, MAX_CSS_PROP_NAME_BYTES,
    MAX_CSS_PROP_VALUE_BYTES, MAX_SELECTOR_BYTES, MAX_TAG_NAME_BYTES, MAX_TEXT_EXCERPT_BYTES,
    RawDomInspection, SanitizedDesignPayload, SanitizedSourceLocation, scrub_dom_inspection,
};
#[cfg(unix)]
pub use session::UnixSocketWebviewTransport;
pub use session::{
    DesignInspectionOutcome, DesignModeSession, DesignWebviewTransport, EditorNavigationResult,
    InProcessWebviewTransport, MAX_EDITOR_OPEN_BYTES, MAX_LINE_PREVIEW_BYTES,
    MAX_SNAPSHOT_ELEMENTS, open_source_in_editor,
};
pub use sourcemap::{
    MAX_SOURCE_MAP_BYTES, MAX_SOURCE_MAP_LINES, MAX_SOURCE_MAP_MAPPINGS_BYTES,
    MAX_SOURCE_MAP_SEGMENTS, MAX_SOURCE_MAP_SOURCES, MAX_SOURCE_PATH_BYTES, RawSourceMapping,
    ResolvedWorkspacePath, SourceMapV3, SourceNavigationTarget, WorkspaceSourceResolver,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invisible_format_blocks_line_separators_and_deprecated_format_chars() {
        for ch in [
            '\u{2028}',
            '\u{2029}',
            '\u{2065}',
            '\u{206A}',
            '\u{206F}',
            '\u{3164}',
            '\u{E0001}',
        ] {
            assert!(
                is_invisible_format(ch),
                "expected blocked: U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_invisible_format('a'));
    }
}
