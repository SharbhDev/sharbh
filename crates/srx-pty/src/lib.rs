#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Persistent workspace-group terminal multiplexer, bounded OSC parser, and VT actor.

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

mod actor;
mod explorer;
mod images;
mod osc;
mod server;
mod shell_init;
mod types;
mod vt;

pub use actor::{
    ActorCommand, COMPOSER_QUIESCENCE_NS, ComposerGuard, DualChannelStatus,
    HOOK_SILENCE_FALLBACK_NS, HibernationState, ReplayBuffer, VtActorHandle,
    build_stdin_wait_prompt, evaluate_fenced_write,
};
pub use explorer::{
    MAX_OUTPUT_CHANNEL_LINES, MAX_OUTPUT_CHANNELS, MAX_OUTPUT_LINE_BYTES, MAX_PROCESS_ENTRIES,
    OutputChannelKind, OutputChannelRegistry, OutputChannelRing, OutputLogLevel, OutputLogLine,
    ProcessEntry, ProcessExplorerModel, ProcessRole, ProcessSortKey,
};
pub use images::{InlineImageStore, MAX_SINGLE_IMAGE_BYTES, MAX_STORED_IMAGES, StoredImage};
pub use osc::{BoundedOscParser, EscapeGuard, Osc8Verdict, validate_osc8_link};
#[cfg(unix)]
pub use server::UnixPtyServer;
pub use server::{
    AttachSessionRequest, DEFAULT_REPLAY_CAP_BYTES, KillGroupResponse, MAX_GROUP_SESSIONS,
    MAX_IDEMPOTENCY_KEYS, PtyGroupState, ResizeSessionRequest, encode_manifests,
    negotiate_protocol_version, verify_reconnect_handshake,
};
pub use shell_init::{ShellKind, generate_shell_init};
pub use types::*;
pub use vt::{AlacrittyBackendFactory, AlacrittyVtBackend, VtBackend, VtBackendFactory};
#[cfg(feature = "ghostty-vt")]
pub use vt::{GhosttyBackendFactory, GhosttyVtBackend};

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
