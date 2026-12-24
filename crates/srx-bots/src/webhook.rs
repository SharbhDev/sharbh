//! Constant-time HMAC-SHA256 webhook verification with replay windows (`FF-104`, `V-AGT-24`).

use crate::{BotError, hex_decode, hex_encode, is_invisible_format, validate_ident};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use srx_proto::TrustRank;
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Default past replay window in seconds (`5 min`).
pub const DEFAULT_REPLAY_WINDOW_SECS: i64 = 300;
/// Default future clock skew tolerance in seconds (`1 min`).
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: i64 = 60;
/// Default maximum webhook request body size (`256 KiB`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 256 * 1024;
/// Default maximum nonces held in the replay cache.
pub const DEFAULT_MAX_SEEN_NONCES: usize = 4096;
/// Hard ceiling for webhook request body size (`4 MiB`).
pub const MAX_WEBHOOK_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceiling for nonces held in the replay cache.
pub const MAX_WEBHOOK_SEEN_NONCES: usize = 65_536;
/// Hard ceiling for past replay window in seconds (`24 hours`).
pub const MAX_REPLAY_WINDOW_SECS: i64 = 86_400;
/// Hard ceiling for future clock skew tolerance in seconds (`1 hour`).
pub const MAX_FUTURE_SKEW_SECS: i64 = 3_600;

fn validate_nonce(nonce: &str) -> Result<(), BotError> {
    validate_ident("nonce", nonce, 128)?;
    if nonce.contains('.') || nonce.chars().any(char::is_whitespace) {
        return Err(BotError::InvalidInput(
            "webhook nonce must not contain '.' or whitespace".to_owned(),
        ));
    }
    Ok(())
}

/// Configuration for [`WebhookVerifier`]. Secret bytes are zeroized on drop and redacted in `Debug`.
#[derive(Clone)]
pub struct WebhookConfig {
    secret: Zeroizing<Vec<u8>>,
    pub replay_window_secs: i64,
    pub max_future_skew_secs: i64,
    pub max_body_bytes: usize,
    pub max_seen_nonces: usize,
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookConfig")
            .field("secret", &"[REDACTED]")
            .field("replay_window_secs", &self.replay_window_secs)
            .field("max_future_skew_secs", &self.max_future_skew_secs)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_seen_nonces", &self.max_seen_nonces)
            .finish()
    }
}

impl WebhookConfig {
    /// Creates a webhook config with fail-closed default replay and size caps.
    pub fn new(secret: Vec<u8>) -> Result<Self, BotError> {
        if secret.is_empty() {
            return Err(BotError::InvalidInput(
                "webhook secret must be non-empty".to_owned(),
            ));
        }
        Ok(Self {
            secret: Zeroizing::new(secret),
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            max_future_skew_secs: DEFAULT_MAX_FUTURE_SKEW_SECS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            max_seen_nonces: DEFAULT_MAX_SEEN_NONCES,
        })
    }

    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }
}

/// Verified webhook envelope tagged with [`TrustRank::UntrustedExternal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWebhook {
    pub timestamp_secs: i64,
    pub nonce: String,
    pub body: Vec<u8>,
    pub trust_rank: TrustRank,
}

/// Stateful constant-time HMAC-SHA256 webhook verifier with bounded nonce replay tracking.
#[derive(Debug)]
pub struct WebhookVerifier {
    cfg: WebhookConfig,
    seen: BTreeMap<String, i64>,
}

impl WebhookVerifier {
    pub fn new(cfg: WebhookConfig) -> Self {
        Self {
            cfg,
            seen: BTreeMap::new(),
        }
    }

    fn compute_mac(
        &self,
        timestamp_secs: i64,
        nonce: &str,
        body: &[u8],
    ) -> Result<[u8; 32], BotError> {
        let mut mac = HmacSha256::new_from_slice(self.cfg.secret_bytes())
            .map_err(|_| BotError::InvalidInput("invalid HMAC key".to_owned()))?;
        mac.update(timestamp_secs.to_string().as_bytes());
        mac.update(b".");
        mac.update(nonce.as_bytes());
        mac.update(b".");
        mac.update(body);
        let bytes = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(out)
    }

    /// Computes the lowercase hex HMAC-SHA256 signature for `(timestamp_secs, nonce, body)`.
    pub fn compute_signature_hex(
        &self,
        timestamp_secs: i64,
        nonce: &str,
        body: &[u8],
    ) -> Result<String, BotError> {
        validate_nonce(nonce)?;
        let mac = self.compute_mac(timestamp_secs, nonce, body)?;
        Ok(hex_encode(&mac))
    }

    /// Verifies a raw hex HMAC-SHA256 webhook signature in constant time.
    pub fn verify(
        &mut self,
        timestamp_secs: i64,
        nonce: &str,
        signature_hex: &str,
        body: &[u8],
        now_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        validate_nonce(nonce)?;
        if self.cfg.replay_window_secs < 0 || self.cfg.replay_window_secs > MAX_REPLAY_WINDOW_SECS {
            return Err(BotError::InvalidInput(format!(
                "replay_window_secs must be within 0..={MAX_REPLAY_WINDOW_SECS}"
            )));
        }
        if self.cfg.max_future_skew_secs < 0 || self.cfg.max_future_skew_secs > MAX_FUTURE_SKEW_SECS
        {
            return Err(BotError::InvalidInput(format!(
                "max_future_skew_secs must be within 0..={MAX_FUTURE_SKEW_SECS}"
            )));
        }
        if self.cfg.max_body_bytes == 0 || self.cfg.max_body_bytes > MAX_WEBHOOK_BODY_BYTES {
            return Err(BotError::InvalidInput(format!(
                "max_body_bytes must be within 1..={MAX_WEBHOOK_BODY_BYTES}"
            )));
        }
        if self.cfg.max_seen_nonces == 0 || self.cfg.max_seen_nonces > MAX_WEBHOOK_SEEN_NONCES {
            return Err(BotError::InvalidInput(format!(
                "max_seen_nonces must be within 1..={MAX_WEBHOOK_SEEN_NONCES}"
            )));
        }
        if signature_hex
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
            || signature_hex.trim().len() != 64
        {
            return Err(BotError::SignatureInvalid(
                "HMAC-SHA256 signature must be 64 hex characters".to_owned(),
            ));
        }
        if body.len() > self.cfg.max_body_bytes {
            return Err(BotError::PayloadTooLarge {
                actual_bytes: body.len(),
                max_bytes: self.cfg.max_body_bytes,
            });
        }
        let age = now_secs.saturating_sub(timestamp_secs);
        if age > self.cfg.replay_window_secs {
            return Err(BotError::WebhookExpired(format!(
                "timestamp age {age}s exceeds window {}s",
                self.cfg.replay_window_secs
            )));
        }
        if age < -self.cfg.max_future_skew_secs {
            return Err(BotError::WebhookExpired(format!(
                "timestamp {}s is too far in future",
                -age
            )));
        }
        let provided = hex_decode(signature_hex)?;
        let expected = self.compute_mac(timestamp_secs, nonce, body)?;
        if provided.len() != expected.len() || !bool::from(provided.as_slice().ct_eq(&expected)) {
            return Err(BotError::SignatureInvalid(
                "HMAC-SHA256 signature mismatch".to_owned(),
            ));
        }

        self.seen.retain(|_, exp| *exp >= now_secs);
        if self.seen.contains_key(nonce) {
            return Err(BotError::WebhookReplayed(nonce.to_owned()));
        }
        if self.seen.len() >= self.cfg.max_seen_nonces {
            return Err(BotError::RateLimited(
                "webhook replay cache full of unexpired nonces".to_owned(),
            ));
        }
        let expires_secs = timestamp_secs
            .saturating_add(self.cfg.replay_window_secs)
            .max(now_secs);
        self.seen.insert(nonce.to_owned(), expires_secs);

        Ok(VerifiedWebhook {
            timestamp_secs,
            nonce: nonce.to_owned(),
            body: body.to_vec(),
            trust_rank: TrustRank::UntrustedExternal,
        })
    }

    /// Verifies GitHub/Linear (`sha256=<hex>`) or Slack (`v0=<hex>`) signature headers in constant time.
    pub fn verify_provider_header(
        &mut self,
        provider_sig: &str,
        timestamp_secs: i64,
        nonce: &str,
        body: &[u8],
        now_secs: i64,
    ) -> Result<VerifiedWebhook, BotError> {
        if provider_sig
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            return Err(BotError::SignatureInvalid(
                "signature header contains control or BiDi characters".to_owned(),
            ));
        }
        let trimmed = provider_sig.trim();
        let hex_part = trimmed
            .strip_prefix("sha256=")
            .or_else(|| trimmed.strip_prefix("v0="))
            .ok_or_else(|| {
                BotError::SignatureInvalid("missing sha256= or v0= signature prefix".to_owned())
            })?;
        self.verify(timestamp_secs, nonce, hex_part, body, now_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_checks_hmac_before_replay_cache_and_prunes_expired_nonces() {
        let Ok(cfg) = WebhookConfig::new(b"secret-key".to_vec()) else {
            panic!("failed to create WebhookConfig");
        };
        let mut verifier = WebhookVerifier::new(cfg);

        let Ok(sig1) = verifier.compute_signature_hex(1_000, "n1", b"body1") else {
            panic!("failed to sign webhook");
        };
        assert!(verifier.verify(1_000, "n1", &sig1, b"body1", 1_000).is_ok());

        let forged = "00".repeat(32);
        assert!(matches!(
            verifier.verify(1_000, "n1", &forged, b"body1", 1_010),
            Err(BotError::SignatureInvalid(_))
        ));

        assert!(matches!(
            verifier.verify(1_000, "n1", &sig1, b"body1", 1_010),
            Err(BotError::WebhookReplayed(_))
        ));

        let Ok(sig_reused) = verifier.compute_signature_hex(1_400, "n1", b"body2") else {
            panic!("failed to sign reused nonce");
        };
        assert!(
            verifier
                .verify(1_400, "n1", &sig_reused, b"body2", 1_400)
                .is_ok()
        );
    }
}
