//! Signed plugin CRL gossip envelopes and monotonic anti-rollback cache (`FF-172`, `ADR-0015`).

use crate::{
    CollabError, decode_sshsig_armor, encode_sshsig_armor, hex_encode, is_invisible_format,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

/// Domain-separation prefix for Ed25519 plugin CRL gossip signatures.
pub const CRL_GOSSIP_DOMAIN: &[u8] = b"sharbh-plugin-crl-gossip-v1";
/// Maximum revoked plugin IDs allowed inside a single CRL gossip envelope.
pub const MAX_CRL_GOSSIP_REVOKED_IDS: usize = 1_024;
/// Maximum revoked bundle digests allowed inside a single CRL gossip envelope.
pub const MAX_CRL_GOSSIP_DIGESTS: usize = 1_024;
/// Maximum revoked signer pins allowed inside a single CRL gossip envelope.
pub const MAX_CRL_GOSSIP_SIGNER_PINS: usize = 256;
/// Maximum trusted tap pubkeys registered inside one [`PluginCrlGossipCache`].
pub const MAX_CRL_GOSSIP_TAPS: usize = 128;
/// Maximum permitted future clock skew for CRL gossip timestamps (`5 min`).
pub const MAX_CRL_FUTURE_SKEW_NS: i64 = 5 * 60 * 1_000_000_000;
/// Maximum permitted CRL gossip envelope lifetime (`30 days`).
pub const MAX_CRL_TTL_NS: i64 = 30 * 24 * 60 * 60 * 1_000_000_000;
/// Maximum byte length of any single tap ID or revocation entry string.
const MAX_CRL_ENTRY_BYTES: usize = 256;
/// Maximum permitted SSHSIG armor byte length in a CRL gossip envelope.
const MAX_CRL_SSHSIG_ARMOR_BYTES: usize = 2_048;

fn validate_ed25519_pubkey(bytes: &[u8; 32], op_id_hex: &str) -> Result<VerifyingKey, CollabError> {
    if bytes == &[0u8; 32] {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        });
    }
    let vk = VerifyingKey::from_bytes(bytes).map_err(|_| CollabError::SignatureInvalid {
        op_id_hex: op_id_hex.to_owned(),
    })?;
    if vk.is_weak() {
        return Err(CollabError::SignatureInvalid {
            op_id_hex: op_id_hex.to_owned(),
        });
    }
    Ok(vk)
}

/// Signed gossip envelope distributing monotonic plugin revocations for one tap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginCrlGossipEnvelope {
    pub tap_id: String,
    pub epoch: u64,
    pub issued_ns: i64,
    pub expires_ns: i64,
    pub revoked_plugin_ids: Vec<String>,
    pub revoked_bundle_digests: Vec<String>,
    pub revoked_signer_pins: Vec<String>,
    pub signer_pubkey: [u8; 32],
    pub sshsig_armor: String,
}

fn validate_tap_id(tap_id: &str) -> Result<(), CollabError> {
    if tap_id.is_empty()
        || tap_id.len() > 64
        || tap_id.starts_with('-')
        || tap_id.ends_with('-')
        || tap_id.starts_with('_')
        || tap_id.ends_with('_')
        || !tap_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(CollabError::Transport(format!(
            "invalid CRL gossip tap_id '{tap_id}'"
        )));
    }
    Ok(())
}

fn validate_clean_list(label: &str, items: &[String], max_len: usize) -> Result<(), CollabError> {
    if items.len() > max_len {
        return Err(CollabError::Transport(format!(
            "CRL gossip {label} count {} exceeds limit {max_len}",
            items.len()
        )));
    }
    for item in items {
        if item.is_empty()
            || item.len() > MAX_CRL_ENTRY_BYTES
            || item
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
        {
            return Err(CollabError::Transport(format!(
                "CRL gossip {label} contains empty, oversized, or unsafe entry"
            )));
        }
    }
    Ok(())
}

fn validate_envelope_fields(env: &PluginCrlGossipEnvelope) -> Result<(), CollabError> {
    validate_tap_id(&env.tap_id)?;
    if env.epoch == 0 {
        return Err(CollabError::Transport(
            "CRL gossip epoch must be >= 1".to_owned(),
        ));
    }
    if env.issued_ns <= 0 || env.expires_ns <= env.issued_ns {
        return Err(CollabError::ManifestExpired);
    }
    if env.expires_ns.saturating_sub(env.issued_ns) > MAX_CRL_TTL_NS {
        return Err(CollabError::ManifestExpired);
    }
    validate_clean_list(
        "revoked_plugin_ids",
        &env.revoked_plugin_ids,
        MAX_CRL_GOSSIP_REVOKED_IDS,
    )?;
    validate_clean_list(
        "revoked_bundle_digests",
        &env.revoked_bundle_digests,
        MAX_CRL_GOSSIP_DIGESTS,
    )?;
    validate_clean_list(
        "revoked_signer_pins",
        &env.revoked_signer_pins,
        MAX_CRL_GOSSIP_SIGNER_PINS,
    )?;
    Ok(())
}

fn hash_str(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u64).to_be_bytes());
    hasher.update(s.as_bytes());
}

fn hash_list(hasher: &mut Sha256, items: &[String]) {
    hasher.update((items.len() as u64).to_be_bytes());
    for item in items {
        hash_str(hasher, item);
    }
}

/// Computes the canonical domain-separated SHA-256 signing digest for a CRL gossip envelope.
pub fn plugin_crl_signing_digest(env: &PluginCrlGossipEnvelope) -> Result<[u8; 32], CollabError> {
    validate_envelope_fields(env)?;
    let mut hasher = Sha256::new();
    hasher.update((CRL_GOSSIP_DOMAIN.len() as u64).to_be_bytes());
    hasher.update(CRL_GOSSIP_DOMAIN);
    hash_str(&mut hasher, &env.tap_id);
    hasher.update(env.epoch.to_be_bytes());
    hasher.update(env.issued_ns.to_be_bytes());
    hasher.update(env.expires_ns.to_be_bytes());
    hasher.update(env.signer_pubkey);
    hash_list(&mut hasher, &env.revoked_plugin_ids);
    hash_list(&mut hasher, &env.revoked_bundle_digests);
    hash_list(&mut hasher, &env.revoked_signer_pins);
    Ok(hasher.finalize().into())
}

/// Signs a [`PluginCrlGossipEnvelope`] with an Ed25519 key and populates `sshsig_armor`.
pub fn sign_plugin_crl_gossip(
    env: &mut PluginCrlGossipEnvelope,
    signing_key: &SigningKey,
) -> Result<(), CollabError> {
    env.signer_pubkey = signing_key.verifying_key().to_bytes();
    let digest = plugin_crl_signing_digest(env)?;
    let sig = signing_key.sign(&digest);
    env.sshsig_armor = encode_sshsig_armor(&sig.to_bytes());
    Ok(())
}

/// Verifies identity pin, lifetime bounds, clock skew, and `SSHSIG` signature on a CRL envelope.
pub fn verify_plugin_crl_gossip(
    env: &PluginCrlGossipEnvelope,
    trusted_pubkey: &[u8; 32],
    now_ns: i64,
) -> Result<(), CollabError> {
    validate_envelope_fields(env)?;
    let op_id_hex = format!("crl-{}-{}", env.tap_id, env.epoch);
    if env.signer_pubkey.ct_eq(trusted_pubkey).unwrap_u8() != 1 {
        return Err(CollabError::SignatureInvalid { op_id_hex });
    }
    if now_ns <= 0 || now_ns > env.expires_ns {
        return Err(CollabError::ManifestExpired);
    }
    if env.issued_ns > now_ns.saturating_add(MAX_CRL_FUTURE_SKEW_NS) {
        return Err(CollabError::SignatureInvalid { op_id_hex });
    }
    if env.sshsig_armor.len() > MAX_CRL_SSHSIG_ARMOR_BYTES {
        return Err(CollabError::SignatureInvalid { op_id_hex });
    }
    let raw_sig = decode_sshsig_armor(&env.sshsig_armor, &op_id_hex)?;
    if raw_sig == [0u8; 64] {
        return Err(CollabError::SignatureInvalid { op_id_hex });
    }
    let verifying_key = validate_ed25519_pubkey(trusted_pubkey, &op_id_hex)?;
    let sig = Signature::from_bytes(&raw_sig);
    let digest = plugin_crl_signing_digest(env)?;
    verifying_key
        .verify_strict(&digest, &sig)
        .map_err(|_| CollabError::SignatureInvalid { op_id_hex })
}

/// Bounded in-memory cache enforcing monotonic CRL gossip epochs per trusted tap.
#[derive(Clone, Debug, Default)]
pub struct PluginCrlGossipCache {
    trusted_taps: BTreeMap<String, [u8; 32]>,
    envelopes: BTreeMap<String, PluginCrlGossipEnvelope>,
}

impl PluginCrlGossipCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers or updates the trusted Ed25519 verifying key for a plugin tap.
    pub fn register_trusted_tap(
        &mut self,
        tap_id: impl Into<String>,
        pubkey: [u8; 32],
    ) -> Result<(), CollabError> {
        let tap_id = tap_id.into();
        validate_tap_id(&tap_id)?;
        let _ = validate_ed25519_pubkey(&pubkey, &tap_id)?;
        if !self.trusted_taps.contains_key(&tap_id)
            && self.trusted_taps.len() >= MAX_CRL_GOSSIP_TAPS
        {
            return Err(CollabError::Transport(format!(
                "trusted CRL tap count exceeds limit {MAX_CRL_GOSSIP_TAPS}"
            )));
        }
        self.trusted_taps.insert(tap_id, pubkey);
        Ok(())
    }

    /// Verifies and ingests a signed CRL gossip envelope, rejecting epoch rollbacks.
    pub fn ingest(
        &mut self,
        env: PluginCrlGossipEnvelope,
        now_ns: i64,
    ) -> Result<bool, CollabError> {
        validate_envelope_fields(&env)?;
        let Some(trusted_pubkey) = self.trusted_taps.get(&env.tap_id) else {
            return Err(CollabError::PeerRevoked {
                node_id_hex: hex_encode(&env.signer_pubkey),
            });
        };
        verify_plugin_crl_gossip(&env, trusted_pubkey, now_ns)?;
        if let Some(existing) = self.envelopes.get(&env.tap_id)
            && env.epoch <= existing.epoch
        {
            return Err(CollabError::Transport(
                "crl epoch rollback rejected".to_owned(),
            ));
        }
        self.envelopes.insert(env.tap_id.clone(), env);
        Ok(true)
    }

    /// Returns the latest accepted epoch for `tap_id`, if any.
    pub fn current_epoch(&self, tap_id: &str) -> Option<u64> {
        self.envelopes.get(tap_id).map(|e| e.epoch)
    }

    /// Returns `true` if any active (unexpired) cached envelope revokes the plugin, digest, or pin.
    pub fn is_revoked(
        &self,
        plugin_id: &str,
        bundle_digest: Option<&str>,
        signer_pin: Option<&str>,
        now_ns: i64,
    ) -> bool {
        let has_unsafe = |s: &str| {
            s.chars()
                .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
        };
        if plugin_id.is_empty()
            || has_unsafe(plugin_id)
            || bundle_digest.is_some_and(has_unsafe)
            || signer_pin.is_some_and(has_unsafe)
        {
            return true;
        }
        if now_ns <= 0 {
            return false;
        }
        for env in self.envelopes.values() {
            if now_ns > env.expires_ns
                || env.issued_ns > now_ns.saturating_add(MAX_CRL_FUTURE_SKEW_NS)
            {
                continue;
            }
            if env.revoked_plugin_ids.iter().any(|id| id == plugin_id) {
                return true;
            }
            if let Some(digest) = bundle_digest
                && env
                    .revoked_bundle_digests
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(digest))
            {
                return true;
            }
            if let Some(pin) = signer_pin
                && env.revoked_signer_pins.iter().any(|p| p == pin)
            {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE_NOW_NS: i64 = 1_700_000_000 * 1_000_000_000;
    const ONE_HOUR_NS: i64 = 3_600 * 1_000_000_000;

    fn test_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn signed_env(
        epoch: u64,
        issued_ns: i64,
        expires_ns: i64,
        ids: Vec<&str>,
        digests: Vec<&str>,
        pins: Vec<&str>,
        key: &SigningKey,
    ) -> Result<PluginCrlGossipEnvelope, CollabError> {
        let mut env = PluginCrlGossipEnvelope {
            tap_id: "hub".to_owned(),
            epoch,
            issued_ns,
            expires_ns,
            revoked_plugin_ids: ids.into_iter().map(str::to_owned).collect(),
            revoked_bundle_digests: digests.into_iter().map(str::to_owned).collect(),
            revoked_signer_pins: pins.into_iter().map(str::to_owned).collect(),
            signer_pubkey: [0u8; 32],
            sshsig_armor: String::new(),
        };
        sign_plugin_crl_gossip(&mut env, key)?;
        Ok(env)
    }

    #[test]
    fn roundtrip_sign_verify_and_monotonic_cache() -> Result<(), CollabError> {
        let key = test_key(7);
        let pubkey = key.verifying_key().to_bytes();
        let mut cache = PluginCrlGossipCache::new();
        cache.register_trusted_tap("hub", pubkey)?;

        let e1 = signed_env(
            1,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec!["acme/bad"],
            vec!["blake3:deadbeef"],
            vec!["ed25519:pin1"],
            &key,
        )?;
        assert!(cache.ingest(e1.clone(), BASE_NOW_NS + 1)?);
        assert_eq!(cache.current_epoch("hub"), Some(1));
        assert!(cache.is_revoked("acme/bad", None, None, BASE_NOW_NS + 10));
        assert!(cache.is_revoked("acme/ok", Some("blake3:deadbeef"), None, BASE_NOW_NS + 10));
        assert!(cache.is_revoked("acme/ok", None, Some("ed25519:pin1"), BASE_NOW_NS + 10));
        assert!(!cache.is_revoked("acme/ok", Some("blake3:good"), None, BASE_NOW_NS + 10));

        // Same epoch rejected as rollback.
        assert!(cache.ingest(e1, BASE_NOW_NS + 10).is_err());

        // Strictly higher epoch accepted.
        let e2 = signed_env(
            2,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec!["acme/bad", "acme/worse"],
            vec![],
            vec![],
            &key,
        )?;
        assert!(cache.ingest(e2, BASE_NOW_NS + 20)?);
        assert_eq!(cache.current_epoch("hub"), Some(2));
        assert!(cache.is_revoked("acme/worse", None, None, BASE_NOW_NS + 20));
        // Expired lookup returns false.
        assert!(!cache.is_revoked("acme/worse", None, None, BASE_NOW_NS + ONE_HOUR_NS + 1));
        Ok(())
    }

    #[test]
    fn rejects_tampered_untrusted_expired_and_bidi_envelopes() -> Result<(), CollabError> {
        let good_key = test_key(1);
        let evil_key = test_key(2);
        let good_pub = good_key.verifying_key().to_bytes();

        // Untrusted signer key.
        let untrusted = signed_env(
            1,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec![],
            vec![],
            vec![],
            &evil_key,
        )?;
        assert!(matches!(
            verify_plugin_crl_gossip(&untrusted, &good_pub, BASE_NOW_NS),
            Err(CollabError::SignatureInvalid { .. })
        ));

        // Tampered payload.
        let mut tampered = signed_env(
            1,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec!["acme/a"],
            vec![],
            vec![],
            &good_key,
        )?;
        tampered.revoked_plugin_ids.push("acme/b".to_owned());
        assert!(matches!(
            verify_plugin_crl_gossip(&tampered, &good_pub, BASE_NOW_NS),
            Err(CollabError::SignatureInvalid { .. })
        ));

        // Expired envelope.
        let expired = signed_env(
            1,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec![],
            vec![],
            vec![],
            &good_key,
        )?;
        assert!(matches!(
            verify_plugin_crl_gossip(&expired, &good_pub, BASE_NOW_NS + ONE_HOUR_NS + 1),
            Err(CollabError::ManifestExpired)
        ));

        // Excessive future skew.
        let future = signed_env(
            1,
            BASE_NOW_NS + MAX_CRL_FUTURE_SKEW_NS + 1,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec![],
            vec![],
            vec![],
            &good_key,
        )?;
        assert!(matches!(
            verify_plugin_crl_gossip(&future, &good_pub, BASE_NOW_NS),
            Err(CollabError::SignatureInvalid { .. })
        ));

        // BiDi override inside revoked_plugin_ids.
        let mut bidi = PluginCrlGossipEnvelope {
            tap_id: "hub".to_owned(),
            epoch: 1,
            issued_ns: BASE_NOW_NS,
            expires_ns: BASE_NOW_NS + ONE_HOUR_NS,
            revoked_plugin_ids: vec!["acme/\u{202E}bad".to_owned()],
            revoked_bundle_digests: vec![],
            revoked_signer_pins: vec![],
            signer_pubkey: [0u8; 32],
            sshsig_armor: String::new(),
        };
        assert!(sign_plugin_crl_gossip(&mut bidi, &good_key).is_err());

        // Unknown tap rejected by cache.
        let mut cache = PluginCrlGossipCache::new();
        assert!(matches!(
            cache.ingest(expired, BASE_NOW_NS),
            Err(CollabError::PeerRevoked { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_weak_zero_keys_oversized_armor_and_whitespace_entries() -> Result<(), CollabError> {
        let mut cache = PluginCrlGossipCache::new();
        assert!(cache.register_trusted_tap("hub", [0u8; 32]).is_err());
        // Order-8 small-subgroup Ed25519 point (y = 1, x = 0).
        let mut weak = [0u8; 32];
        weak[0] = 1;
        assert!(cache.register_trusted_tap("hub", weak).is_err());

        let key = test_key(9);
        let pubkey = key.verifying_key().to_bytes();
        let mut env = signed_env(
            1,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec!["acme/ok"],
            vec![],
            vec![],
            &key,
        )?;
        assert!(verify_plugin_crl_gossip(&env, &[0u8; 32], BASE_NOW_NS).is_err());
        assert!(verify_plugin_crl_gossip(&env, &weak, BASE_NOW_NS).is_err());

        env.sshsig_armor = "A".repeat(MAX_CRL_SSHSIG_ARMOR_BYTES + 1);
        assert!(matches!(
            verify_plugin_crl_gossip(&env, &pubkey, BASE_NOW_NS),
            Err(CollabError::SignatureInvalid { .. })
        ));

        let mut ws = PluginCrlGossipEnvelope {
            tap_id: "hub".to_owned(),
            epoch: 1,
            issued_ns: BASE_NOW_NS,
            expires_ns: BASE_NOW_NS + ONE_HOUR_NS,
            revoked_plugin_ids: vec!["acme/bad ".to_owned()],
            revoked_bundle_digests: vec![],
            revoked_signer_pins: vec![],
            signer_pubkey: [0u8; 32],
            sshsig_armor: String::new(),
        };
        assert!(sign_plugin_crl_gossip(&mut ws, &key).is_err());
        Ok(())
    }

    #[test]
    fn revocation_matches_digest_case_insensitively_and_fails_closed_on_obfuscated_queries()
    -> Result<(), CollabError> {
        let key = test_key(11);
        let pubkey = key.verifying_key().to_bytes();
        let mut cache = PluginCrlGossipCache::new();
        assert!(cache.register_trusted_tap("-bad", pubkey).is_err());
        assert!(cache.register_trusted_tap("bad_", pubkey).is_err());
        cache.register_trusted_tap("hub", pubkey)?;

        let env = signed_env(
            1,
            BASE_NOW_NS,
            BASE_NOW_NS + ONE_HOUR_NS,
            vec!["acme/bad"],
            vec!["blake3:deadbeef"],
            vec!["ed25519:pin1"],
            &key,
        )?;
        cache.ingest(env, BASE_NOW_NS + 1)?;

        assert!(cache.is_revoked("acme/ok", Some("BLAKE3:DEADBEEF"), None, BASE_NOW_NS + 10));
        assert!(cache.is_revoked("acme/\u{200B}bad", None, None, BASE_NOW_NS + 10));
        assert!(cache.is_revoked(" acme/bad ", None, None, BASE_NOW_NS + 10));
        Ok(())
    }
}
