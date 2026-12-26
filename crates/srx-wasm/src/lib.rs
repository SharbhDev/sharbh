#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Standalone `WASI 0.3` plugin host with fuel/memory ceilings and pure-Rust `srx-ptc` VM
//! (`specs/sandbox.md` §2.5, `FF-039`, `FF-116`).

#[cfg(feature = "aot-wasmtime")]
pub mod aot;
pub mod archive;
pub mod codemode;
pub mod error;
pub mod module;
pub mod ptc;
pub mod runtime;

pub(crate) const fn is_bidi_override(ch: char) -> bool {
    matches!(
        ch,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    is_bidi_override(ch)
        || matches!(
            ch,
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

#[cfg(feature = "aot-wasmtime")]
pub use aot::{
    CwasmCacheKey, MAX_CWASM_CACHE_TOTAL_BYTES, MAX_CWASM_ENTRY_BYTES, WASMTIME_LTS_BASELINE,
    WasmtimeAotHost, reject_precompiled_lockfile_artifact, write_ephemeral_cwasm_cache,
};
pub use archive::{
    ExtractedExtensionArchive, MAX_TAR_ENTRIES, MAX_TAR_ENTRY_BYTES, MAX_TAR_PATH_BYTES,
    MAX_TAR_PATH_DEPTH, MAX_TAR_TOTAL_BYTES, build_test_tar, extract_extension_tar_confined,
    stage_extension_archive_to_dir,
};
pub use codemode::{
    CodemodePolicyChecker, CodemodeToolHandler, DefaultCodemodePolicyGate, PtcRuntime,
};
pub use error::WasmError;
pub use module::{
    FuncType, MAX_WASM_BLOCK_DEPTH, MAX_WASM_CALL_DEPTH, MAX_WASM_VALUE_STACK, NullHostDispatcher,
    OutlinerPatchProposal, ParsedWasmModule, WASM_MAGIC, WASM_PAGE_BYTES, WasmExecResult,
    WasmHostDispatcher, WasmImport, asm_fixture, map_import_to_capability,
    mediate_outliner_plugin_patch,
};
pub use ptc::PtcVmRunner;
pub use ptc::ir::{PtcEffectHost, PtcHostError};
pub use runtime::{ExtensionCall, ExtensionRuntime, SandboxedWasmHost};

#[cfg(test)]
mod invisible_format_tests {
    use super::is_invisible_format;

    #[test]
    fn blocks_hangul_filler_and_invisible_format_chars() {
        assert!(is_invisible_format('\u{3164}'));
        assert!(is_invisible_format('\u{115F}'));
        assert!(is_invisible_format('\u{1160}'));
        assert!(is_invisible_format('\u{FFA0}'));
        assert!(is_invisible_format('\u{200B}'));
        assert!(is_invisible_format('\u{202E}'));
        assert!(!is_invisible_format('a'));
        assert!(!is_invisible_format(' '));
    }
}
