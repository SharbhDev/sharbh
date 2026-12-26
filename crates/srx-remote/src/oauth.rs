//! Loopback-only `host-oauth` PKCE `S256` broker (`FF-118`).
//! Keeps all OAuth state handling outside `srx-store` with zero HTTP deps in storage.

use crate::{
    RemoteError, base64url_encode_no_pad, is_bidi_or_invisible, sha256_bytes, validate_short_id,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Maximum permitted lifetime for pending OAuth PKCE states (`15 min`).
pub const MAX_OAUTH_STATE_TTL_SECS: i64 = 900;
/// Maximum configurable pending OAuth PKCE states inside one broker.
pub const MAX_OAUTH_PENDING_STATES: usize = 4_096;

/// Configuration for the loopback `host-oauth` PKCE `S256` broker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOAuthBrokerConfig {
    pub bind_addr: SocketAddr,
    pub state_ttl_secs: i64,
    pub max_pending_states: usize,
}

impl HostOAuthBrokerConfig {
    /// Rejects non-loopback binds, port `0`, and zero TTL/capacity settings.
    pub fn validate(&self) -> Result<(), RemoteError> {
        if !self.bind_addr.ip().is_loopback() {
            return Err(RemoteError::LoopbackRequired(self.bind_addr.to_string()));
        }
        if self.bind_addr.port() == 0 {
            return Err(RemoteError::LoopbackRequired(
                "loopback bind port must be >= 1".to_owned(),
            ));
        }
        if self.state_ttl_secs <= 0 || self.state_ttl_secs > MAX_OAUTH_STATE_TTL_SECS {
            return Err(RemoteError::InvalidInput(format!(
                "state_ttl_secs must be 1..={MAX_OAUTH_STATE_TTL_SECS}"
            )));
        }
        if self.max_pending_states == 0 || self.max_pending_states > MAX_OAUTH_PENDING_STATES {
            return Err(RemoteError::InvalidInput(format!(
                "max_pending_states must be 1..={MAX_OAUTH_PENDING_STATES}"
            )));
        }
        Ok(())
    }
}

/// Computes the RFC 7636 PKCE `S256` challenge (`BASE64URL-NO-PAD(SHA256(verifier))`).
pub fn compute_pkce_s256_challenge(code_verifier: &str) -> Result<String, RemoteError> {
    let verifier = Zeroizing::new(code_verifier.as_bytes().to_vec());
    if !(43..=128).contains(&verifier.len()) {
        return Err(RemoteError::InvalidInput(
            "PKCE code_verifier length must be 43..=128 bytes".to_owned(),
        ));
    }
    let valid_chars = verifier
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid_chars {
        return Err(RemoteError::InvalidInput(
            "PKCE code_verifier contains non-RFC-7636 characters".to_owned(),
        ));
    }
    let digest = sha256_bytes(&verifier);
    Ok(base64url_encode_no_pad(&digest))
}

/// Pending PKCE session ticket issued by [`HostOAuthBroker::begin_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkceSessionTicket {
    pub state: String,
    pub provider_host: String,
    pub expires_secs: i64,
}

#[derive(Debug, Clone)]
struct PendingPkce {
    code_challenge: String,
    provider_host: String,
    issued_secs: i64,
    expires_secs: i64,
}

fn is_valid_s256_challenge(ch: &str) -> bool {
    ch.len() == 43
        && ch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_provider_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || host
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    labels.iter().all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Stateful loopback PKCE `S256` verifier enforcing single-use state and replay bounds.
#[derive(Debug)]
pub struct HostOAuthBroker {
    cfg: HostOAuthBrokerConfig,
    pending: BTreeMap<String, PendingPkce>,
    consumed: BTreeMap<String, i64>,
}

impl HostOAuthBroker {
    pub fn new(cfg: HostOAuthBrokerConfig) -> Result<Self, RemoteError> {
        cfg.validate()?;
        Ok(Self {
            cfg,
            pending: BTreeMap::new(),
            consumed: BTreeMap::new(),
        })
    }

    /// Registers a new pending PKCE `S256` OAuth session.
    pub fn begin_session(
        &mut self,
        state: &str,
        code_challenge: &str,
        provider_host: &str,
        now_secs: i64,
    ) -> Result<PkceSessionTicket, RemoteError> {
        if now_secs < 0 {
            return Err(RemoteError::InvalidInput(
                "OAuth timestamp now_secs must be non-negative".to_owned(),
            ));
        }
        validate_short_id("state", state, 128)?;
        if !is_valid_s256_challenge(code_challenge) {
            return Err(RemoteError::InvalidInput(
                "code_challenge must be a 43-char base64url S256 digest".to_owned(),
            ));
        }
        if !is_valid_provider_host(provider_host) {
            return Err(RemoteError::InvalidInput(
                "invalid OAuth provider_host".to_owned(),
            ));
        }
        self.pending.retain(|_, p| p.expires_secs >= now_secs);
        self.consumed.retain(|_, exp| *exp >= now_secs);
        if self.consumed.contains_key(state) || self.pending.contains_key(state) {
            return Err(RemoteError::NonceReplayed);
        }
        if self.pending.len() >= self.cfg.max_pending_states {
            return Err(RemoteError::InvalidInput(
                "max pending PKCE sessions reached".to_owned(),
            ));
        }
        let expires_secs = now_secs
            .checked_add(self.cfg.state_ttl_secs)
            .ok_or_else(|| RemoteError::InvalidInput("expiry overflow".to_owned()))?;
        self.pending.insert(
            state.to_owned(),
            PendingPkce {
                code_challenge: code_challenge.to_owned(),
                provider_host: provider_host.to_owned(),
                issued_secs: now_secs,
                expires_secs,
            },
        );
        Ok(PkceSessionTicket {
            state: state.to_owned(),
            provider_host: provider_host.to_owned(),
            expires_secs,
        })
    }

    /// Completes a PKCE exchange, checking expiry, single-use state, and constant-time `S256`.
    pub fn complete_exchange(
        &mut self,
        state: &str,
        code_verifier: &str,
        now_secs: i64,
    ) -> Result<String, RemoteError> {
        if now_secs < 0 {
            return Err(RemoteError::InvalidInput(
                "OAuth timestamp now_secs must be non-negative".to_owned(),
            ));
        }
        validate_short_id("state", state, 128)?;
        if self.consumed.contains_key(state) {
            return Err(RemoteError::NonceReplayed);
        }
        let entry = self
            .pending
            .remove(state)
            .ok_or(RemoteError::InvalidInput("unknown OAuth state".to_owned()))?;
        self.consumed.retain(|_, exp| *exp >= now_secs);
        if self.consumed.len() >= self.cfg.max_pending_states.saturating_mul(4) {
            return Err(RemoteError::InvalidInput(
                "max consumed OAuth states reached".to_owned(),
            ));
        }
        // Record state consumed regardless of outcome to prevent brute-force replay.
        self.consumed
            .insert(state.to_owned(), entry.expires_secs.max(now_secs));

        if now_secs < entry.issued_secs || now_secs > entry.expires_secs {
            return Err(RemoteError::StateExpired);
        }
        let computed = compute_pkce_s256_challenge(code_verifier)?;
        if computed.len() != entry.code_challenge.len()
            || !bool::from(computed.as_bytes().ct_eq(entry.code_challenge.as_bytes()))
        {
            return Err(RemoteError::PkceMismatch);
        }
        Ok(entry.provider_host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_broker() -> Result<HostOAuthBroker, RemoteError> {
        HostOAuthBroker::new(HostOAuthBrokerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8443),
            state_ttl_secs: 300,
            max_pending_states: 16,
        })
    }

    #[test]
    fn rejects_non_ascii_homograph_invalid_dns_hosts_and_negative_timestamps()
    -> Result<(), RemoteError> {
        let mut broker = test_broker()?;
        let verifier = "abcdefghijklmnopqrstuvwxyz0123456789-._~abc";
        let challenge = compute_pkce_s256_challenge(verifier)?;

        let too_long_label = format!("{}.example.com", "a".repeat(64));
        for bad_host in [
            "github.c\u{043E}m",
            "bad-.example.com",
            "-bad.example.com",
            "auth.example-.com",
            too_long_label.as_str(),
        ] {
            assert!(
                broker
                    .begin_session("state-1", &challenge, bad_host, 100)
                    .is_err(),
                "expected rejection for {bad_host}"
            );
        }

        assert!(
            broker
                .begin_session("state-neg", &challenge, "auth.example.com", -1)
                .is_err()
        );
        broker.begin_session("state-ok", &challenge, "auth.example.com", 100)?;
        assert!(broker.complete_exchange("state-ok", verifier, -1).is_err());
        assert_eq!(
            broker.complete_exchange("state-ok", verifier, 150)?,
            "auth.example.com"
        );
        Ok(())
    }
}
