#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Self-hosted blind-TLS SNI relay, proxy dialer, and E2E push-box hub (`srx-relay`).

pub mod bridge;
pub mod config;
pub mod gateway;
pub mod proxy;
pub mod push;
pub mod sni;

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

use thiserror::Error;

pub use bridge::{
    BRIDGE_READ_TIMEOUT, BotBridgeEvent, BotBridgePlatform, BridgeConfig, BridgeRequest,
    BridgeResponse, MAX_BOT_BRIDGE_QUEUE, MAX_BOT_PAYLOAD_BYTES, MAX_BRIDGE_CONNS,
    MAX_BRIDGE_FRAME_BYTES, UpstreamProxy, parse_host_port, serve_bridge,
};
pub use config::{MAX_ALLOWED_CLIENT_HELLO_BYTES, MAX_ALLOWED_HANDSHAKE_TIMEOUT_MS, RelayConfig};
pub use gateway::{GatewayConfig, compute_websocket_accept, serve_gateway};
pub use proxy::{connect_via_http_proxy, connect_via_socks5_domain};
pub use push::{
    BlindMailbox, BlindMailboxEnvelope, BridgeSession, CHALLENGE_TTL_NS, EncryptedPushBox,
    InMemoryRelayHub, MAX_DEVICE_QUEUE_LEN, MAX_HUB_BOXES, MAX_INLINE_REPLIES,
    MAX_MAILBOX_CIPHERTEXT_BYTES, MAX_MAILBOX_ENVELOPES, MAX_MAILBOX_PER_RECIPIENT,
    MAX_MAILBOX_SEEN_IDS, MAX_PAIRING_NONCES, MAX_PAIRING_TTL_NS, MAX_PENDING_CHALLENGES,
    MAX_PUSH_BOX_BYTES, MAX_PUSH_BOX_TTL_NS, MAX_RATE_LIMIT_CLIENTS, MAX_REPLY_NONCES,
    MAX_SSE_SUBSCRIBERS, PairingRateLimiter, PushEventKind, RelayPushTransport, SseFanoutHub,
    clear_event_signing_bytes, clear_event_signing_bytes_v2, pairing_ticket_signing_bytes,
    push_box_aad, push_box_signing_bytes, seal_push_box, seal_push_box_x25519,
    verify_push_box_envelope,
};
pub use sni::{
    BlindTlsRelayServer, MAX_SNI_ROUTES, build_test_client_hello, build_test_pqc_client_hello,
    parse_client_hello_sni, validate_sni_hostname,
};

/// Typed errors emitted by `srx-relay` (`specs/collab.md` Section 6.2).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RelayError {
    #[error("push box exceeds 2,600-byte ceiling: {bytes}")]
    PushBoxTooLarge { bytes: usize },
    #[error("Ed25519 challenge proof rejected")]
    ChallengeFailed,
    #[error("replayed or expired nonce rejected")]
    NonceReplayed,
    #[error("subscriber exceeded byte backpressure ceiling")]
    BackpressureExceeded,
    #[error("inline reply cannot approve non-reversible action")]
    InlineApprovalForbidden,
    #[error("airgap policy blocked relay socket")]
    AirgapBlocked,
    #[error("invalid relay configuration: {detail}")]
    ConfigInvalid { detail: String },
    #[error("relay IO failed: {0}")]
    Io(String),
}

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
