#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Self-hosted pure-Rust bot runtime (`srx-bots`, `FF-034`, `FF-099..FF-104`).
//!
//! Provides declarative bot templates, Ed25519-signed `@mention` group rooms with
//! monotonic taint propagation, read-only `Look Around` and zero-tool `Memory Upkeep`,
//! secret-scrubbing importers for OpenClaw/Hermes/OpenBot, constant-time HMAC webhook
//! verification, `srx-proxy --broker` connector isolation, opt-in iMessage `Interop`
//! guards, and an offline `bot-eval` harness.

pub mod connector;
pub mod eval;
pub mod importer;
pub mod memory;
pub mod room;
pub mod templates;
pub mod webhook;

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use thiserror::Error;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
pub(crate) const UNIX_O_NONBLOCK: i32 = 0;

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
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_windows_reserved_name(segment: &str) -> bool {
    let base = segment.split('.').next().unwrap_or(segment).trim();
    WINDOWS_RESERVED_NAMES.contains(&base.to_ascii_lowercase().as_str())
}
pub(crate) fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

pub(crate) fn validate_no_symlink_ancestors(path: &Path) -> Result<(), BotError> {
    if path.as_os_str().is_empty() {
        return Err(BotError::InvalidInput("path must not be empty".to_owned()));
    }
    if path
        .to_string_lossy()
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err(BotError::InvalidInput(
            "path contains control or BiDi characters".to_owned(),
        ));
    }
    for comp in path.components() {
        match comp {
            Component::ParentDir => {
                return Err(BotError::InvalidInput(format!(
                    "unsafe parent traversal in path '{}'",
                    path.display()
                )));
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if is_windows_reserved_name(&seg_str)
                    || seg_str.ends_with('.')
                    || seg_str.ends_with(' ')
                {
                    return Err(BotError::InvalidInput(format!(
                        "unsafe path component '{}' in '{}'",
                        seg_str,
                        path.display()
                    )));
                }
            }
            _ => {}
        }
    }
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(BotError::InvalidInput(format!(
                    "refusing symlink in path '{}'",
                    ancestor.display()
                )));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(BotError::Io(format!(
                    "failed to inspect ancestor '{}': {e}",
                    ancestor.display()
                )));
            }
        }
    }
    Ok(())
}

pub use connector::{
    AutomationDecision, AutomationTriggerGate, BrokerTokenRef, IMessageInteropConfig,
    IMessageTransport, LocalConnectorKind, MAX_AUTOMATION_BUCKETS, RelayBridgeCodec,
    RelayBridgeKind, VerifiedBridgeEvent, validate_imessage_access,
};
pub use eval::{
    BotEvalCase, BotEvalCaseKind, BotEvalCaseResult, BotEvalReport, BotEvalSuite, MAX_EVAL_CASES,
    MAX_EVAL_SUITE_BYTES, default_offline_eval_suite, load_eval_suite, run_offline_eval_suite,
};
pub use importer::{
    ImportFormat, ImportReport, MAX_IMPORT_DEPTH, MAX_IMPORT_FILE_BYTES, MAX_IMPORT_FILES,
    RefusedImportFile, import_bot_dir, scrub_bot_secrets, validate_import_file,
};
pub use memory::{
    BotFileOrigin, DEFAULT_UPKEEP_MAX_TOKENS, HARD_UPKEEP_MAX_TOKENS, LoadedBotDoc,
    LookAroundReport, LookAroundRequest, MAX_LOOK_AROUND_FILES, MAX_LOOK_AROUND_TOOLS,
    MAX_MEMORY_BYTES, MAX_SOUL_BYTES, MAX_UPKEEP_ENTRY_BYTES, MAX_UPKEEP_INPUT_ENTRIES,
    MemoryEntry, MemoryUpkeepConfig, MemoryUpkeepResult, load_bot_markdown, run_look_around,
    run_memory_upkeep, trust_rank_for_origin,
};
pub use room::{
    BotIdentity, GroupRoom, MAX_ROOM_MEMBERS, MAX_ROOM_MENTIONS, MAX_ROOM_MESSAGES,
    MAX_ROOM_SEEN_IDS, SignedRoomMessage, extract_mentions, propagate_taint_rank,
    sign_room_message, verify_room_message,
};
pub use templates::{
    BOT_TEMPLATE_COUNT, BotTemplate, BotTemplateView, builtin_templates, find_template,
};
pub use webhook::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_FUTURE_SKEW_SECS, DEFAULT_MAX_SEEN_NONCES,
    DEFAULT_REPLAY_WINDOW_SECS, MAX_FUTURE_SKEW_SECS, MAX_REPLAY_WINDOW_SECS,
    MAX_WEBHOOK_BODY_BYTES, MAX_WEBHOOK_SEEN_NONCES, VerifiedWebhook, WebhookConfig,
    WebhookVerifier,
};

/// Typed errors returned by `srx-bots`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BotError {
    #[error("invalid bot input: {0}")]
    InvalidInput(String),
    #[error("signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("replayed webhook nonce rejected: {0}")]
    WebhookReplayed(String),
    #[error("webhook timestamp outside replay window: {0}")]
    WebhookExpired(String),
    #[error("payload exceeds {max_bytes} bytes: {actual_bytes}")]
    PayloadTooLarge {
        actual_bytes: usize,
        max_bytes: usize,
    },
    #[error("refused forbidden import artifact '{path}': {reason}")]
    ForbiddenImportArtifact { path: String, reason: String },
    #[error("chat.db and Full Disk Access are forbidden: {0}")]
    ForbiddenChatDb(String),
    #[error("Look Around mode is read-only; tool '{0}' rejected")]
    ReadOnlyViolation(String),
    #[error("Memory Upkeep requires zero tools: {0}")]
    ZeroToolUpkeepRequired(String),
    #[error("broker token isolation violation: {0}")]
    BrokerViolation(String),
    #[error("automation trigger rate-limited: {0}")]
    RateLimited(String),
    #[error("airgap policy blocked network trigger or bridge: {0}")]
    AirgapBlocked(String),
    #[error("policy denied bot operation: {0}")]
    PolicyDenied(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("io error: {0}")]
    Io(String),
}

/// Encodes bytes as lowercase hexadecimal.
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a strict hexadecimal string into raw bytes.
pub(crate) fn hex_decode(input: &str) -> Result<Vec<u8>, BotError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return Err(BotError::SignatureInvalid(
            "hex string must be non-empty with even length".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut idx = 0usize;
    while idx < bytes.len() {
        let hi = hex_nibble(bytes[idx])?;
        let lo = hex_nibble(bytes[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, BotError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(BotError::SignatureInvalid("invalid hex digit".to_owned())),
    }
}

/// Reads a regular, non-symlink file with a hard byte ceiling.
pub(crate) fn read_regular_file_bounded(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, BotError> {
    validate_no_symlink_ancestors(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| BotError::Io(format!("stat {}: {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BotError::InvalidInput(format!(
            "path '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| BotError::Io(format!("open {}: {e}", path.display())))?;
    let open_meta = file
        .metadata()
        .map_err(|e| BotError::Io(format!("stat {}: {e}", path.display())))?;
    if !open_meta.file_type().is_file() {
        return Err(BotError::InvalidInput(format!(
            "opened target '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if open_meta.dev() != meta.dev() || open_meta.ino() != meta.ino() {
            return Err(BotError::InvalidInput(format!(
                "file '{}' changed during open (TOCTOU detected)",
                path.display()
            )));
        }
    }
    if open_meta.len() > max_bytes as u64 {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: usize::try_from(open_meta.len()).unwrap_or(usize::MAX),
            max_bytes,
        });
    }
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| BotError::Io(format!("read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: buf.len(),
            max_bytes,
        });
    }
    Ok(buf)
}

/// Validates a short identifier (bot ID, room ID, sender ID, nonce) against control chars and bounds.
pub(crate) fn validate_ident(label: &str, value: &str, max_len: usize) -> Result<(), BotError> {
    if value
        .chars()
        .any(|c| char::is_control(c) || is_invisible_format(c))
        || value.trim().is_empty()
        || value.trim() != value
        || value.len() > max_len
    {
        return Err(BotError::InvalidInput(format!(
            "{label} must be 1..={max_len} trimmed bytes without control or invisible chars"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod lib_hardening_tests {
    use super::*;

    #[test]
    fn rejects_untrimmed_idents_unicode_tags_and_reserved_windows_paths() {
        assert!(validate_ident("nonce", " nonce-1 ", 64).is_err());
        assert!(validate_ident("bot_id", "bot\u{E0001}1", 64).is_err());
        assert!(validate_ident("bot_id", "bot\u{3164}1", 64).is_err());
        assert!(validate_ident("bot_id", "bot-1", 64).is_ok());

        assert!(validate_no_symlink_ancestors(Path::new("dir/CON.md")).is_err());
        assert!(validate_no_symlink_ancestors(Path::new("dir/file.")).is_err());
        assert!(validate_no_symlink_ancestors(Path::new("dir/a\u{E0041}.md")).is_err());
    }
}
