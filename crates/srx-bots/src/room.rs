//! Ed25519-signed `@mention` group rooms and monotonic taint propagation (`FF-099`).

use crate::{BotError, hex_decode, hex_encode, validate_ident};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use srx_proto::TrustRank;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use uuid::Uuid;

/// Maximum distinct bot members allowed in one group room.
pub const MAX_ROOM_MEMBERS: usize = 64;
/// Maximum retained message IDs in the room replay window.
pub const MAX_ROOM_SEEN_IDS: usize = 1024;
/// Maximum retained messages in one group room log.
pub const MAX_ROOM_MESSAGES: usize = 512;
/// Maximum UTF-8 bytes allowed in one room message body.
pub const MAX_ROOM_BODY_BYTES: usize = 8 * 1024;
/// Maximum extracted `@mention` entries retained per room message.
pub const MAX_ROOM_MENTIONS: usize = 64;
const ROOM_SIGN_DOMAIN: &[u8] = b"SRX-BOT-ROOM-V1\0";

/// Authenticated identity for a bot participating in cross-host rooms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BotIdentity {
    pub bot_id: String,
    pub host_id: String,
    pub verifying_key: [u8; 32],
}

impl BotIdentity {
    pub fn validate(&self) -> Result<(), BotError> {
        validate_ident("bot_id", &self.bot_id, 128)?;
        validate_ident("host_id", &self.host_id, 128)?;
        if self.verifying_key == [0u8; 32] {
            return Err(BotError::SignatureInvalid(
                "verifying key must not be all-zero".to_owned(),
            ));
        }
        let vk = VerifyingKey::from_bytes(&self.verifying_key)
            .map_err(|_| BotError::SignatureInvalid("invalid Ed25519 verifying key".to_owned()))?;
        if vk.is_weak() {
            return Err(BotError::SignatureInvalid(
                "weak Ed25519 verifying key rejected".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Signed message exchanged in a cross-host `@mention` bot room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRoomMessage {
    pub message_id: Uuid,
    pub room_id: String,
    pub sender_bot_id: String,
    pub sender_host_id: String,
    pub body: String,
    pub mentions: Vec<String>,
    pub source_rank: TrustRank,
    pub timestamp_ns: i64,
    pub signature_hex: String,
}

/// Extracts deduplicated `@<slug>` mentions in deterministic order.
pub fn extract_mentions(body: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let bytes = body.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b'@' {
            let start = idx + 1;
            let mut end = start;
            while end < bytes.len()
                && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_'))
            {
                end += 1;
            }
            if end > start {
                let prev_ok = idx == 0
                    || !(bytes[idx - 1].is_ascii_alphanumeric()
                        || matches!(bytes[idx - 1], b'.' | b'_' | b'-'));
                if prev_ok && let Ok(token) = std::str::from_utf8(&bytes[start..end]) {
                    seen.insert(token.to_ascii_lowercase());
                }
            }
            idx = end;
        } else {
            idx += 1;
        }
    }
    seen.into_iter().take(MAX_ROOM_MENTIONS).collect()
}

/// Computes the monotonic minimum `TrustRank`. Metadata may lower trust, never raise it.
pub fn propagate_taint_rank(base: TrustRank, inputs: &[TrustRank]) -> TrustRank {
    inputs.iter().copied().fold(base, |acc, r| acc.min(r))
}

fn canonical_room_bytes(msg: &SignedRoomMessage) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + msg.body.len());
    buf.extend_from_slice(ROOM_SIGN_DOMAIN);
    buf.extend_from_slice(msg.message_id.as_bytes());
    for part in [
        msg.room_id.as_str(),
        msg.sender_bot_id.as_str(),
        msg.sender_host_id.as_str(),
        msg.body.as_str(),
    ] {
        buf.extend_from_slice(&(part.len() as u64).to_le_bytes());
        buf.extend_from_slice(part.as_bytes());
    }
    buf.extend_from_slice(&(msg.mentions.len() as u64).to_le_bytes());
    for m in &msg.mentions {
        buf.extend_from_slice(&(m.len() as u64).to_le_bytes());
        buf.extend_from_slice(m.as_bytes());
    }
    buf.push(msg.source_rank as u8);
    buf.extend_from_slice(&msg.timestamp_ns.to_le_bytes());
    buf
}

/// Signs a [`SignedRoomMessage`] using the sender bot's Ed25519 signing key.
#[allow(clippy::too_many_arguments)]
pub fn sign_room_message(
    signing_key: &SigningKey,
    message_id: Uuid,
    room_id: &str,
    sender_bot_id: &str,
    sender_host_id: &str,
    body: &str,
    source_rank: TrustRank,
    timestamp_ns: i64,
) -> Result<SignedRoomMessage, BotError> {
    if message_id.is_nil() {
        return Err(BotError::InvalidInput(
            "message_id must not be nil".to_owned(),
        ));
    }
    validate_ident("room_id", room_id, 128)?;
    validate_ident("sender_bot_id", sender_bot_id, 128)?;
    validate_ident("sender_host_id", sender_host_id, 128)?;
    if body.len() > MAX_ROOM_BODY_BYTES {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: body.len(),
            max_bytes: MAX_ROOM_BODY_BYTES,
        });
    }
    let mut msg = SignedRoomMessage {
        message_id,
        room_id: room_id.to_owned(),
        sender_bot_id: sender_bot_id.to_owned(),
        sender_host_id: sender_host_id.to_owned(),
        body: body.to_owned(),
        mentions: extract_mentions(body),
        source_rank,
        timestamp_ns,
        signature_hex: String::new(),
    };
    let sig = signing_key.sign(&canonical_room_bytes(&msg));
    msg.signature_hex = hex_encode(&sig.to_bytes());
    Ok(msg)
}

/// Verifies sender identity, clock skew, and Ed25519 signature for one room message.
pub fn verify_room_message(
    identity: &BotIdentity,
    msg: &SignedRoomMessage,
    now_ns: i64,
    max_skew_ns: i64,
) -> Result<(), BotError> {
    identity.validate()?;
    if msg.message_id.is_nil() {
        return Err(BotError::InvalidInput(
            "message_id must not be nil".to_owned(),
        ));
    }
    validate_ident("room_id", &msg.room_id, 128)?;
    if msg.sender_bot_id != identity.bot_id || msg.sender_host_id != identity.host_id {
        return Err(BotError::SignatureInvalid(
            "sender bot/host identity mismatch".to_owned(),
        ));
    }
    if msg.body.len() > MAX_ROOM_BODY_BYTES {
        return Err(BotError::PayloadTooLarge {
            actual_bytes: msg.body.len(),
            max_bytes: MAX_ROOM_BODY_BYTES,
        });
    }
    if msg.mentions != extract_mentions(&msg.body) {
        return Err(BotError::SignatureInvalid(
            "message mentions do not match body".to_owned(),
        ));
    }
    if max_skew_ns < 0 {
        return Err(BotError::InvalidInput(
            "max_skew_ns must be >= 0".to_owned(),
        ));
    }
    let delta = now_ns.saturating_sub(msg.timestamp_ns).saturating_abs();
    if delta > max_skew_ns {
        return Err(BotError::WebhookExpired(format!(
            "room message skew {delta} ns exceeds {max_skew_ns} ns"
        )));
    }
    let vk = VerifyingKey::from_bytes(&identity.verifying_key)
        .map_err(|_| BotError::SignatureInvalid("invalid Ed25519 verifying key".to_owned()))?;
    if msg.signature_hex.len() != 128 || !msg.signature_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BotError::SignatureInvalid(
            "signature_hex must be exactly 128 ASCII hex characters".to_owned(),
        ));
    }
    let sig_bytes = hex_decode(&msg.signature_hex)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| BotError::SignatureInvalid("signature must be 64 bytes".to_owned()))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(&canonical_room_bytes(msg), &sig)
        .map_err(|_| BotError::SignatureInvalid("Ed25519 signature mismatch".to_owned()))
}

/// Bounded cross-host `@mention` group room enforcing signed senders and taint monotonicity.
#[derive(Debug, Clone)]
pub struct GroupRoom {
    room_id: String,
    members: BTreeMap<(String, String), BotIdentity>,
    seen_order: VecDeque<Uuid>,
    seen_set: HashSet<Uuid>,
    messages: VecDeque<SignedRoomMessage>,
    room_rank: TrustRank,
}

impl GroupRoom {
    /// Creates a new empty room with the given identifier and baseline rank.
    pub fn new(room_id: impl Into<String>, base_rank: TrustRank) -> Result<Self, BotError> {
        let room_id = room_id.into();
        validate_ident("room_id", &room_id, 128)?;
        Ok(Self {
            room_id,
            members: BTreeMap::new(),
            seen_order: VecDeque::new(),
            seen_set: HashSet::new(),
            messages: VecDeque::new(),
            room_rank: base_rank,
        })
    }

    pub fn room_id(&self) -> &str {
        &self.room_id
    }

    pub fn effective_rank(&self) -> TrustRank {
        self.room_rank
    }

    pub fn messages(&self) -> &VecDeque<SignedRoomMessage> {
        &self.messages
    }

    /// Registers a verified bot identity in the room member set.
    pub fn add_member(&mut self, identity: BotIdentity) -> Result<(), BotError> {
        identity.validate()?;
        let key = (identity.bot_id.clone(), identity.host_id.clone());
        if let Some(existing) = self.members.get(&key) {
            if existing.verifying_key != identity.verifying_key {
                return Err(BotError::SignatureInvalid(
                    "cannot overwrite existing room member verifying key".to_owned(),
                ));
            }
            return Ok(());
        }
        if self.members.len() >= MAX_ROOM_MEMBERS {
            return Err(BotError::InvalidInput(format!(
                "room member cap {MAX_ROOM_MEMBERS} reached"
            )));
        }
        self.members.insert(key, identity);
        Ok(())
    }

    /// Verifies and appends a signed message, returning the updated room taint rank.
    pub fn post_signed_message(
        &mut self,
        msg: SignedRoomMessage,
        now_ns: i64,
        max_skew_ns: i64,
    ) -> Result<TrustRank, BotError> {
        if msg.room_id != self.room_id {
            return Err(BotError::InvalidInput("room_id mismatch".to_owned()));
        }
        let key = (msg.sender_bot_id.clone(), msg.sender_host_id.clone());
        let identity = self
            .members
            .get(&key)
            .ok_or_else(|| BotError::SignatureInvalid("unknown room sender".to_owned()))?;
        verify_room_message(identity, &msg, now_ns, max_skew_ns)?;
        if self.seen_set.contains(&msg.message_id) {
            return Err(BotError::WebhookReplayed(format!(
                "duplicate room message_id {}",
                msg.message_id
            )));
        }

        if self.seen_order.len() >= MAX_ROOM_SEEN_IDS
            && let Some(evicted) = self.seen_order.pop_front()
        {
            self.seen_set.remove(&evicted);
        }
        self.seen_set.insert(msg.message_id);
        self.seen_order.push_back(msg.message_id);

        let next_rank = propagate_taint_rank(self.room_rank, &[msg.source_rank]);
        self.room_rank = next_rank;
        if self.messages.len() >= MAX_ROOM_MESSAGES {
            self.messages.pop_front();
        }
        self.messages.push_back(msg);
        Ok(next_rank)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use uuid::Uuid;

    #[test]
    fn post_signed_message_verifies_signature_before_replay_cache() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let identity = BotIdentity {
            bot_id: "bot-a".to_owned(),
            host_id: "host-1".to_owned(),
            verifying_key: sk.verifying_key().to_bytes(),
        };
        let Ok(mut room) = GroupRoom::new("ops-room", TrustRank::ToolOutput) else {
            panic!("failed to create GroupRoom");
        };
        assert!(room.add_member(identity).is_ok());

        let msg_id = Uuid::now_v7();
        let Ok(msg) = sign_room_message(
            &sk,
            msg_id,
            "ops-room",
            "bot-a",
            "host-1",
            "hello",
            TrustRank::ToolOutput,
            1_000_000,
        ) else {
            panic!("failed to sign room message");
        };
        assert!(
            room.post_signed_message(msg.clone(), 1_000_000, 60_000_000_000)
                .is_ok()
        );

        let mut forged = msg.clone();
        forged.body = "tampered".to_owned();
        assert!(matches!(
            room.post_signed_message(forged, 1_000_000, 60_000_000_000),
            Err(BotError::SignatureInvalid(_))
        ));

        assert!(matches!(
            room.post_signed_message(msg, 1_000_000, 60_000_000_000),
            Err(BotError::WebhookReplayed(_))
        ));
    }
}
