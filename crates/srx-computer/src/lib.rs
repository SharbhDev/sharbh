#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Default-off three-OS accessibility automation guard, `INV-GUI-10` self-click defense,
//! destructive-chord filter, and Ed25519-verified emulator interop (`FF-108`, `FF-109`).

pub(crate) const fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

mod backend;
mod controller;
mod emulator;
mod guard;
mod types;

pub use backend::{AccessibilityBackend, DryRunAccessibilityBackend, NativeOsAccessibilityBackend};
pub use controller::GuardedComputerController;
pub use emulator::{
    DEFAULT_ALLOWLISTED_ORIGINS, DryRunEmulatorRunner, EmulatorRunner, MAX_HELPER_ORIGIN_BYTES,
    VerifiedLocalEmulatorRunner, canonical_helper_manifest_bytes, sign_helper_manifest,
    verify_helper_binary_under, verify_helper_manifest,
};
pub use guard::{
    ChordGuard, ComputerSessionGate, MAX_ALLOWLIST_ENTRIES, MAX_GRANT_ID_BYTES,
    authorize_computer_policy, is_blocked_window,
};
pub use types::{
    ComputerControl, ComputerError, EmulatorKind, InputEvent, KEY_A, KEY_DELETE, KEY_ESC, KEY_F4,
    KEY_L, KEY_Q, KEY_R, KEY_SPACE, KEY_TAB, MAX_CAPTURE_FRAME_BYTES, MAX_HELPER_BINARY_BYTES,
    MOD_ALT, MOD_CTRL, MOD_META, MOD_SHIFT, OsPlatform, SignedHelperManifest, WindowInfo,
};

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
