//! E2E push-box hub, single-encode SSE backpressure, and lazy bridge mode (`RLY-01..04`).

use crate::RelayError;
use async_trait::async_trait;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use srx_proto::{
    ActionRisk, EgressTier, PUSH_V2_AEAD_INFO, PUSH_V2_SALT_DOMAIN, PairingTicket, PeerRole,
    SurfaceKind,
};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

fn parse_strong_verifying_key(bytes: &[u8; 32]) -> Result<VerifyingKey, RelayError> {
    let vk = VerifyingKey::from_bytes(bytes).map_err(|_| RelayError::ChallengeFailed)?;
    if vk.is_weak() {
        return Err(RelayError::ChallengeFailed);
    }
    Ok(vk)
}

pub use srx_proto::{
    EncryptedPushBox, MAX_PAIRING_TTL_NS, MAX_PUSH_BOX_BYTES, MAX_PUSH_BOX_TTL_NS, PushEventKind,
    clear_event_signing_bytes, clear_event_signing_bytes_v2, pairing_ticket_signing_bytes,
    push_box_aad, push_box_signing_bytes,
};

/// Maximum total unexpired push boxes stored in [`InMemoryRelayHub`].
pub const MAX_HUB_BOXES: usize = 4_096;
/// Maximum queued push boxes per target device.
pub const MAX_DEVICE_QUEUE_LEN: usize = 256;
/// Maximum tracked inline reply nonces inside [`InMemoryRelayHub`].
pub const MAX_REPLY_NONCES: usize = 16_384;
/// Maximum buffered inline replies inside [`InMemoryRelayHub`].
pub const MAX_INLINE_REPLIES: usize = 4_096;
/// Maximum concurrent SSE subscribers inside [`SseFanoutHub`].
pub const MAX_SSE_SUBSCRIBERS: usize = 1_024;
/// Maximum opaque ciphertext bytes per [`BlindMailboxEnvelope`] (`64 KiB`).
pub const MAX_MAILBOX_CIPHERTEXT_BYTES: usize = 64 * 1024;
/// Maximum queued envelopes per recipient inside [`BlindMailbox`].
pub const MAX_MAILBOX_PER_RECIPIENT: usize = 128;
/// Maximum total pending envelopes across all recipients inside [`BlindMailbox`].
pub const MAX_MAILBOX_ENVELOPES: usize = 8_192;
/// Maximum tracked envelope IDs inside [`BlindMailbox`].
pub const MAX_MAILBOX_SEEN_IDS: usize = 16_384;
/// Maximum distinct client keys tracked inside [`PairingRateLimiter`].
pub const MAX_RATE_LIMIT_CLIENTS: usize = 4_096;
/// Maximum byte length of a pairing ticket hint.
const MAX_PAIRING_HINT_BYTES: usize = 512;
/// Maximum lifetime of an issued Ed25519 challenge (`60 s`).
pub const CHALLENGE_TTL_NS: i64 = 60 * 1_000_000_000;
/// Maximum pending single-use Ed25519 challenges inside [`InMemoryRelayHub`].
pub const MAX_PENDING_CHALLENGES: usize = 1_024;
/// Maximum unexpired pairing nonces retained inside [`BridgeSession`].
pub const MAX_PAIRING_NONCES: usize = 4_096;

struct KeyLen(usize);

impl KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Normative transport trait for authenticated E2E push boxes (`specs/collab.md` Section 6.2).
#[async_trait]
pub trait RelayPushTransport: Send + Sync {
    /// Verifies an Ed25519 challenge signature. Use `issue_challenge` and `verify_and_consume_challenge` for stateful single-use proofs.
    async fn verify_ed25519_challenge(
        &self,
        challenge: &[u8; 32],
        peer_pubkey: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<(), RelayError>;

    async fn enqueue_push_box(
        &self,
        device_id: [u8; 16],
        push_box: &EncryptedPushBox,
    ) -> Result<(), RelayError>;

    async fn submit_inline_reply(
        &self,
        box_id: [u8; 16],
        nonce: [u8; 16],
        ciphertext: &[u8],
    ) -> Result<(), RelayError>;

    async fn broadcast_clear(
        &self,
        box_id: [u8; 16],
        sender_sig: &[u8; 64],
    ) -> Result<(), RelayError>;
}

/// Encrypts and Ed25519-signs a legacy `v1` [`EncryptedPushBox`] (`ChaCha20-Poly1305`).
#[allow(clippy::too_many_arguments)]
pub fn seal_push_box(
    box_id: [u8; 16],
    device_id: [u8; 16],
    sender_key: &SigningKey,
    aead_key: &[u8; 32],
    nonce: [u8; 12],
    expires_ns: i64,
    kind: PushEventKind,
    payload: &[u8],
) -> Result<EncryptedPushBox, RelayError> {
    if box_id == [0u8; 16] || device_id == [0u8; 16] || *aead_key == [0u8; 32] {
        return Err(RelayError::ConfigInvalid {
            detail: "push box IDs and AEAD key must be non-zero".to_owned(),
        });
    }
    let mut push_box = EncryptedPushBox {
        version: 1,
        box_id,
        device_id,
        sender_node_id: sender_key.verifying_key().to_bytes(),
        sender_ephemeral_x25519: [0u8; 32],
        nonce,
        expires_ns,
        ciphertext: Vec::new(),
        ed25519_sig: [0u8; 64],
    };
    let mut in_out = Zeroizing::new(Vec::with_capacity(1 + payload.len()));
    in_out.push(kind as u8);
    in_out.extend_from_slice(payload);

    let unbound =
        UnboundKey::new(&CHACHA20_POLY1305, aead_key).map_err(|_| RelayError::ConfigInvalid {
            detail: "invalid AEAD key".to_owned(),
        })?;
    let key = LessSafeKey::new(unbound);
    let aad_bytes = push_box_aad(&push_box);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&aad_bytes),
        &mut *in_out,
    )
    .map_err(|_| RelayError::ConfigInvalid {
        detail: "AEAD seal failed".to_owned(),
    })?;

    push_box.ciphertext = std::mem::take(&mut *in_out);
    let sig_input = push_box_signing_bytes(&push_box);
    push_box.ed25519_sig = sender_key.sign(&sig_input).to_bytes();

    let encoded = postcard::to_allocvec(&push_box).map_err(|e| RelayError::Io(e.to_string()))?;
    if encoded.len() > MAX_PUSH_BOX_BYTES {
        return Err(RelayError::PushBoxTooLarge {
            bytes: encoded.len(),
        });
    }
    Ok(push_box)
}

/// Encrypts and Ed25519-signs a `v2` [`EncryptedPushBox`] with ephemeral X25519 and HKDF-SHA256.
#[allow(clippy::too_many_arguments)]
pub fn seal_push_box_x25519(
    box_id: [u8; 16],
    device_id: [u8; 16],
    sender_key: &SigningKey,
    recipient_x25519_pubkey: &[u8; 32],
    expires_ns: i64,
    kind: PushEventKind,
    payload: &[u8],
) -> Result<EncryptedPushBox, RelayError> {
    if box_id == [0u8; 16] || device_id == [0u8; 16] || *recipient_x25519_pubkey == [0u8; 32] {
        return Err(RelayError::ConfigInvalid {
            detail: "push box IDs and recipient public key must be non-zero".to_owned(),
        });
    }
    let rng = SystemRandom::new();
    let mut nonce = [0u8; 12];
    rng.fill(&mut nonce)
        .map_err(|_| RelayError::ConfigInvalid {
            detail: "CSPRNG nonce failed".to_owned(),
        })?;
    let ephem =
        EphemeralPrivateKey::generate(&X25519, &rng).map_err(|_| RelayError::ConfigInvalid {
            detail: "ephemeral X25519 keygen failed".to_owned(),
        })?;
    let ephem_pub_bytes = ephem
        .compute_public_key()
        .map_err(|_| RelayError::ConfigInvalid {
            detail: "ephemeral X25519 public key failed".to_owned(),
        })?;
    let ephem_pub: [u8; 32] =
        ephem_pub_bytes
            .as_ref()
            .try_into()
            .map_err(|_| RelayError::ConfigInvalid {
                detail: "invalid ephemeral X25519 public key length".to_owned(),
            })?;
    let sender_node_id = sender_key.verifying_key().to_bytes();

    let peer_key = UnparsedPublicKey::new(&X25519, recipient_x25519_pubkey);
    let aead_key = agree_ephemeral(ephem, &peer_key, |shared_secret| {
        let mut salt_input = Vec::with_capacity(PUSH_V2_SALT_DOMAIN.len() + 32 + 16 + 32 + 16 + 12);
        salt_input.extend_from_slice(PUSH_V2_SALT_DOMAIN);
        salt_input.extend_from_slice(&sender_node_id);
        salt_input.extend_from_slice(&device_id);
        salt_input.extend_from_slice(&ephem_pub);
        salt_input.extend_from_slice(&box_id);
        salt_input.extend_from_slice(&nonce);

        let salt = Salt::new(HKDF_SHA256, &salt_input);
        let prk = salt.extract(shared_secret);
        let mut derived = Zeroizing::new([0u8; 32]);
        let okm = prk.expand(&[PUSH_V2_AEAD_INFO], KeyLen(32)).map_err(|_| {
            RelayError::ConfigInvalid {
                detail: "HKDF expand failed".to_owned(),
            }
        })?;
        okm.fill(derived.as_mut())
            .map_err(|_| RelayError::ConfigInvalid {
                detail: "HKDF fill failed".to_owned(),
            })?;
        Ok(derived)
    })
    .map_err(|_| RelayError::ConfigInvalid {
        detail: "X25519 key agreement failed".to_owned(),
    })??;

    let mut push_box = EncryptedPushBox {
        version: 2,
        box_id,
        device_id,
        sender_node_id,
        sender_ephemeral_x25519: ephem_pub,
        nonce,
        expires_ns,
        ciphertext: Vec::new(),
        ed25519_sig: [0u8; 64],
    };
    let mut in_out = Zeroizing::new(Vec::with_capacity(1 + payload.len()));
    in_out.push(kind as u8);
    in_out.extend_from_slice(payload);

    let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key.as_ref()).map_err(|_| {
        RelayError::ConfigInvalid {
            detail: "invalid AEAD key".to_owned(),
        }
    })?;
    let key = LessSafeKey::new(unbound);
    let aad_bytes = push_box_aad(&push_box);
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(&aad_bytes),
        &mut *in_out,
    )
    .map_err(|_| RelayError::ConfigInvalid {
        detail: "AEAD seal failed".to_owned(),
    })?;

    push_box.ciphertext = std::mem::take(&mut *in_out);
    let sig_input = push_box_signing_bytes(&push_box);
    push_box.ed25519_sig = sender_key.sign(&sig_input).to_bytes();

    let encoded = postcard::to_allocvec(&push_box).map_err(|e| RelayError::Io(e.to_string()))?;
    if encoded.len() > MAX_PUSH_BOX_BYTES {
        return Err(RelayError::PushBoxTooLarge {
            bytes: encoded.len(),
        });
    }
    Ok(push_box)
}

/// Verifies an [`EncryptedPushBox`] signature and byte limit without decryption.
pub fn verify_push_box_envelope(
    push_box: &EncryptedPushBox,
    now_ns: i64,
) -> Result<(), RelayError> {
    let encoded = postcard::to_allocvec(push_box).map_err(|e| RelayError::Io(e.to_string()))?;
    if encoded.len() > MAX_PUSH_BOX_BYTES {
        return Err(RelayError::PushBoxTooLarge {
            bytes: encoded.len(),
        });
    }
    let valid_version = match push_box.version {
        1 => push_box.sender_ephemeral_x25519 == [0u8; 32],
        2 => push_box.sender_ephemeral_x25519 != [0u8; 32],
        _ => false,
    };
    if !valid_version
        || push_box.ciphertext.len() < 17
        || push_box.box_id == [0u8; 16]
        || push_box.device_id == [0u8; 16]
    {
        return Err(RelayError::ChallengeFailed);
    }
    if push_box.expires_ns <= now_ns
        || push_box.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
    {
        return Err(RelayError::NonceReplayed);
    }
    let pk = parse_strong_verifying_key(&push_box.sender_node_id)?;
    let sig = Signature::from_bytes(&push_box.ed25519_sig);
    let msg = push_box_signing_bytes(push_box);
    pk.verify_strict(&msg, &sig)
        .map_err(|_| RelayError::ChallengeFailed)
}

/// Single-encode SSE subscriber queue bounded by exact byte ceiling (`RLY-02`).
#[derive(Debug)]
struct SseSubscriber {
    queued_bytes: usize,
    queue: VecDeque<Arc<Vec<u8>>>,
    disconnected: bool,
}

/// SSE fanout hub that encodes once and disconnects slow consumers at byte limits (`RLY-02`).
#[derive(Debug)]
pub struct SseFanoutHub {
    max_subscriber_bytes: usize,
    subscribers: BTreeMap<u64, SseSubscriber>,
    next_id: u64,
    encode_count: u64,
}

impl SseFanoutHub {
    /// Creates a hub with per-subscriber byte cap `max_subscriber_bytes`.
    pub fn new(max_subscriber_bytes: usize) -> Self {
        Self {
            max_subscriber_bytes,
            subscribers: BTreeMap::new(),
            next_id: 1,
            encode_count: 0,
        }
    }

    /// Registers one SSE subscriber and returns its opaque ID.
    pub fn subscribe(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.subscribers.insert(
            id,
            SseSubscriber {
                queued_bytes: 0,
                queue: VecDeque::new(),
                disconnected: false,
            },
        );
        id
    }

    /// Prunes disconnected entries, checks [`MAX_SSE_SUBSCRIBERS`], and registers one SSE subscriber.
    pub fn try_subscribe(&mut self) -> Result<u64, RelayError> {
        if self.next_id == u64::MAX {
            return Err(RelayError::BackpressureExceeded);
        }
        if self.subscribers.len() >= MAX_SSE_SUBSCRIBERS {
            self.subscribers.retain(|_, sub| !sub.disconnected);
        }
        if self.subscribers.len() >= MAX_SSE_SUBSCRIBERS {
            return Err(RelayError::BackpressureExceeded);
        }
        Ok(self.subscribe())
    }

    /// Removes subscriber `id` from the fanout hub.
    pub fn unsubscribe(&mut self, id: u64) -> bool {
        self.subscribers.remove(&id).is_some()
    }

    /// Returns the count of live SSE subscribers.
    pub fn live_subscriber_count(&self) -> usize {
        self.subscribers
            .values()
            .filter(|sub| !sub.disconnected)
            .count()
    }

    /// Encodes `payload` once into `Arc<Vec<u8>>` and pushes to all live subscribers.
    pub fn broadcast(&mut self, seq: u64, payload: &[u8]) -> Vec<u64> {
        let mut frame = Vec::with_capacity(payload.len() + 32);
        frame.extend_from_slice(format!("id: {seq}\n").as_bytes());
        let mut start = 0usize;
        let mut i = 0usize;
        while i < payload.len() {
            if payload[i] == b'\r' || payload[i] == b'\n' {
                frame.extend_from_slice(b"data: ");
                frame.extend_from_slice(&payload[start..i]);
                frame.push(b'\n');
                if payload[i] == b'\r' && payload.get(i + 1) == Some(&b'\n') {
                    i += 2;
                } else {
                    i += 1;
                }
                start = i;
            } else {
                i += 1;
            }
        }
        frame.extend_from_slice(b"data: ");
        frame.extend_from_slice(&payload[start..]);
        frame.push(b'\n');
        frame.push(b'\n');
        let shared = Arc::new(frame);
        let frame_len = shared.len();
        self.encode_count = self.encode_count.saturating_add(1);

        let mut evicted = Vec::new();
        for (id, sub) in &mut self.subscribers {
            if sub.disconnected {
                continue;
            }
            if sub.queued_bytes.saturating_add(frame_len) > self.max_subscriber_bytes {
                sub.queue.clear();
                sub.queued_bytes = 0;
                sub.disconnected = true;
                evicted.push(*id);
            } else {
                sub.queued_bytes += frame_len;
                sub.queue.push_back(Arc::clone(&shared));
            }
        }
        evicted
    }

    /// Drains the next encoded frame for subscriber `id`.
    pub fn poll(&mut self, id: u64) -> Result<Option<Arc<Vec<u8>>>, RelayError> {
        let Some(sub) = self.subscribers.get_mut(&id) else {
            return Err(RelayError::BackpressureExceeded);
        };
        if sub.disconnected {
            return Err(RelayError::BackpressureExceeded);
        }
        let item = sub.queue.pop_front();
        if let Some(frame) = &item {
            sub.queued_bytes = sub.queued_bytes.saturating_sub(frame.len());
        }
        Ok(item)
    }

    /// Returns the total encode count for this hub.
    pub fn encode_count(&self) -> u64 {
        self.encode_count
    }
}

struct RelayHubState {
    boxes: BTreeMap<[u8; 16], EncryptedPushBox>,
    box_risks: BTreeMap<[u8; 16], (ActionRisk, bool)>,
    device_queues: BTreeMap<[u8; 16], Vec<EncryptedPushBox>>,
    seen_reply_nonces: BTreeMap<[u8; 16], i64>,
    cleared_boxes: BTreeMap<[u8; 16], i64>,
    pending_challenges: BTreeMap<[u8; 32], ([u8; 32], i64)>,
    inline_replies: Vec<([u8; 16], Vec<u8>)>,
    fanout: SseFanoutHub,
    clear_seq: u64,
}

/// In-memory relay hub that verifies Ed25519 signatures, nonces, clear fanout, and backpressure.
pub struct InMemoryRelayHub {
    state: Mutex<RelayHubState>,
    now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl InMemoryRelayHub {
    /// Creates a relay hub using the system clock and `max_subscriber_bytes` SSE cap.
    pub fn new(max_subscriber_bytes: usize) -> Self {
        Self::with_clock(max_subscriber_bytes, Arc::new(system_now_ns))
    }

    /// Creates a relay hub with an injectable clock for deterministic tests.
    pub fn with_clock(
        max_subscriber_bytes: usize,
        now_ns_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            state: Mutex::new(RelayHubState {
                boxes: BTreeMap::new(),
                box_risks: BTreeMap::new(),
                device_queues: BTreeMap::new(),
                seen_reply_nonces: BTreeMap::new(),
                cleared_boxes: BTreeMap::new(),
                pending_challenges: BTreeMap::new(),
                inline_replies: Vec::new(),
                fanout: SseFanoutHub::new(max_subscriber_bytes),
                clear_seq: 1,
            }),
            now_ns_fn,
        }
    }

    /// Issues a single-use CSPRNG Ed25519 challenge bound to `peer_pubkey`.
    pub async fn issue_challenge(&self, peer_pubkey: [u8; 32]) -> Result<[u8; 32], RelayError> {
        let _vk = parse_strong_verifying_key(&peer_pubkey)?;
        let now_ns = (self.now_ns_fn)();
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        if guard.pending_challenges.len() >= MAX_PENDING_CHALLENGES {
            return Err(RelayError::BackpressureExceeded);
        }
        let rng = SystemRandom::new();
        let mut challenge = [0u8; 32];
        rng.fill(&mut challenge)
            .map_err(|_| RelayError::ConfigInvalid {
                detail: "CSPRNG challenge failed".to_owned(),
            })?;
        guard.pending_challenges.insert(
            challenge,
            (peer_pubkey, now_ns.saturating_add(CHALLENGE_TTL_NS)),
        );
        Ok(challenge)
    }

    /// Verifies and consumes one previously issued Ed25519 challenge.
    pub async fn verify_and_consume_challenge(
        &self,
        challenge: &[u8; 32],
        peer_pubkey: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<(), RelayError> {
        let pk = parse_strong_verifying_key(peer_pubkey)?;
        let signature = Signature::from_bytes(sig);
        pk.verify_strict(challenge, &signature)
            .map_err(|_| RelayError::ChallengeFailed)?;

        let now_ns = (self.now_ns_fn)();
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        let Some(&(expected_pk, expires_ns)) = guard.pending_challenges.get(challenge) else {
            return Err(RelayError::NonceReplayed);
        };
        if expires_ns <= now_ns {
            guard.pending_challenges.remove(challenge);
            return Err(RelayError::NonceReplayed);
        }
        if &expected_pk != peer_pubkey {
            return Err(RelayError::ChallengeFailed);
        }
        guard.pending_challenges.remove(challenge);
        Ok(())
    }

    /// Records risk classification metadata for inline reply enforcement (`RLY-04`).
    pub async fn register_box_policy(
        &self,
        box_id: [u8; 16],
        risk: ActionRisk,
        is_non_reversible_approve: bool,
    ) {
        let now_ns = (self.now_ns_fn)();
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        if !guard.box_risks.contains_key(&box_id) && guard.box_risks.len() >= MAX_HUB_BOXES * 2 {
            let state = &mut *guard;
            let live_boxes = &state.boxes;
            state.box_risks.retain(|id, _| live_boxes.contains_key(id));
        }
        guard
            .box_risks
            .insert(box_id, (risk, is_non_reversible_approve));
    }

    /// Subscribes a paired device to signed `Clear` fanout events (`RLY-03`).
    pub async fn subscribe_clears(&self) -> u64 {
        let mut guard = self.state.lock().await;
        guard.fanout.subscribe()
    }

    /// Subscribes a paired device to signed `Clear` fanout events with capacity enforcement.
    pub async fn try_subscribe_clears(&self) -> Result<u64, RelayError> {
        let mut guard = self.state.lock().await;
        guard.fanout.try_subscribe()
    }

    /// Removes subscriber `id` from `Clear` fanout events.
    pub async fn unsubscribe_clears(&self, id: u64) -> bool {
        let mut guard = self.state.lock().await;
        guard.fanout.unsubscribe(id)
    }

    /// Broadcasts a `v2` signed `Clear` frame bound to sender and expiry.
    pub async fn broadcast_clear_v2(
        &self,
        box_id: [u8; 16],
        expires_ns: i64,
        sender_sig: &[u8; 64],
    ) -> Result<(), RelayError> {
        let now_ns = (self.now_ns_fn)();
        if expires_ns <= now_ns || expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS {
            return Err(RelayError::NonceReplayed);
        }
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        let (sender_pk_bytes, box_expires_ns) = guard
            .boxes
            .get(&box_id)
            .map(|b| (b.sender_node_id, b.expires_ns))
            .ok_or(RelayError::ChallengeFailed)?;
        let pk = parse_strong_verifying_key(&sender_pk_bytes)?;
        let sig = Signature::from_bytes(sender_sig);
        let msg = clear_event_signing_bytes_v2(&box_id, &sender_pk_bytes, expires_ns);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| RelayError::ChallengeFailed)?;

        if !guard.cleared_boxes.contains_key(&box_id)
            && guard.cleared_boxes.len() >= MAX_REPLY_NONCES
        {
            return Err(RelayError::BackpressureExceeded);
        }
        let tombstone_exp = box_expires_ns
            .max(expires_ns)
            .min(now_ns.saturating_add(MAX_PUSH_BOX_TTL_NS));
        guard.boxes.remove(&box_id);
        guard.box_risks.remove(&box_id);
        guard
            .cleared_boxes
            .entry(box_id)
            .and_modify(|e| *e = (*e).max(tombstone_exp))
            .or_insert(tombstone_exp);
        guard.device_queues.retain(|_, queue| {
            queue.retain(|b| b.box_id != box_id);
            !queue.is_empty()
        });
        let seq = guard.clear_seq;
        guard.clear_seq = seq.saturating_add(1);
        let mut payload = Vec::with_capacity(1 + 1 + 16 + 32 + 8 + 64);
        payload.push(PushEventKind::Clear as u8);
        payload.push(2u8);
        payload.extend_from_slice(&box_id);
        payload.extend_from_slice(&sender_pk_bytes);
        payload.extend_from_slice(&expires_ns.to_le_bytes());
        payload.extend_from_slice(sender_sig);
        let mut hex = String::with_capacity(payload.len() * 2);
        for b in payload {
            hex.push_str(&format!("{b:02x}"));
        }
        guard.fanout.broadcast(seq, hex.as_bytes());
        Ok(())
    }

    /// Polls the next encoded `Clear` fanout event for subscriber `id`.
    pub async fn poll_clear(&self, id: u64) -> Result<Option<Arc<Vec<u8>>>, RelayError> {
        let mut guard = self.state.lock().await;
        guard.fanout.poll(id)
    }

    /// Returns queued encrypted push boxes for `device_id`.
    pub async fn queued_for_device(&self, device_id: [u8; 16]) -> Vec<EncryptedPushBox> {
        let guard = self.state.lock().await;
        guard
            .device_queues
            .get(&device_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Purges expired push boxes from the hub and returns the number removed.
    pub async fn purge_expired(&self) -> usize {
        let now_ns = (self.now_ns_fn)();
        let mut guard = self.state.lock().await;
        Self::purge_expired_locked(&mut guard, now_ns)
    }

    fn purge_expired_locked(state: &mut RelayHubState, now_ns: i64) -> usize {
        let expired: Vec<[u8; 16]> = state
            .boxes
            .iter()
            .filter(|(_, b)| b.expires_ns <= now_ns)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            state.boxes.remove(id);
            state.box_risks.remove(id);
        }
        if !expired.is_empty() {
            state.device_queues.retain(|_, queue| {
                queue.retain(|b| b.expires_ns > now_ns);
                !queue.is_empty()
            });
        }
        state.seen_reply_nonces.retain(|_, exp| *exp > now_ns);
        state.cleared_boxes.retain(|_, exp| *exp > now_ns);
        state.pending_challenges.retain(|_, (_, exp)| *exp > now_ns);
        expired.len()
    }

    /// Returns `true` when a signed `Clear` event dismissed `box_id`.
    pub async fn is_cleared(&self, box_id: [u8; 16]) -> bool {
        let now_ns = (self.now_ns_fn)();
        let guard = self.state.lock().await;
        guard
            .cleared_boxes
            .get(&box_id)
            .is_some_and(|&exp| exp > now_ns)
    }
}

#[async_trait]
impl RelayPushTransport for InMemoryRelayHub {
    async fn verify_ed25519_challenge(
        &self,
        challenge: &[u8; 32],
        peer_pubkey: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<(), RelayError> {
        let pk = parse_strong_verifying_key(peer_pubkey)?;
        let signature = Signature::from_bytes(sig);
        pk.verify_strict(challenge, &signature)
            .map_err(|_| RelayError::ChallengeFailed)
    }

    async fn enqueue_push_box(
        &self,
        device_id: [u8; 16],
        push_box: &EncryptedPushBox,
    ) -> Result<(), RelayError> {
        let now_ns = (self.now_ns_fn)();
        verify_push_box_envelope(push_box, now_ns)?;
        if push_box.device_id != device_id {
            return Err(RelayError::ChallengeFailed);
        }
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        if guard.cleared_boxes.contains_key(&push_box.box_id)
            || guard.boxes.contains_key(&push_box.box_id)
        {
            return Err(RelayError::NonceReplayed);
        }
        if guard.boxes.len() >= MAX_HUB_BOXES
            || guard
                .device_queues
                .get(&device_id)
                .is_some_and(|q| q.len() >= MAX_DEVICE_QUEUE_LEN)
        {
            return Err(RelayError::BackpressureExceeded);
        }
        guard.boxes.insert(push_box.box_id, push_box.clone());
        guard
            .device_queues
            .entry(device_id)
            .or_default()
            .push(push_box.clone());
        Ok(())
    }

    async fn submit_inline_reply(
        &self,
        box_id: [u8; 16],
        nonce: [u8; 16],
        ciphertext: &[u8],
    ) -> Result<(), RelayError> {
        if nonce == [0u8; 16] {
            return Err(RelayError::ChallengeFailed);
        }
        if ciphertext.is_empty() {
            return Err(RelayError::ConfigInvalid {
                detail: "inline reply ciphertext must not be empty".to_owned(),
            });
        }
        if ciphertext.len() > MAX_PUSH_BOX_BYTES {
            return Err(RelayError::PushBoxTooLarge {
                bytes: ciphertext.len(),
            });
        }
        let now_ns = (self.now_ns_fn)();
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        if guard.cleared_boxes.contains_key(&box_id) {
            return Err(RelayError::NonceReplayed);
        }
        let Some((risk, is_approve)) = guard.box_risks.get(&box_id).copied() else {
            return Err(RelayError::InlineApprovalForbidden);
        };
        if is_approve && risk >= ActionRisk::LocalStateWrite {
            return Err(RelayError::InlineApprovalForbidden);
        }
        if guard.seen_reply_nonces.contains_key(&nonce) {
            return Err(RelayError::NonceReplayed);
        }
        if guard.inline_replies.len() >= MAX_INLINE_REPLIES
            || guard.seen_reply_nonces.len() >= MAX_REPLY_NONCES
        {
            return Err(RelayError::BackpressureExceeded);
        }
        let nonce_expiry = guard
            .boxes
            .get(&box_id)
            .map(|b| b.expires_ns)
            .unwrap_or_else(|| now_ns.saturating_add(MAX_PUSH_BOX_TTL_NS));
        guard.seen_reply_nonces.insert(nonce, nonce_expiry);
        guard.inline_replies.push((box_id, ciphertext.to_vec()));
        Ok(())
    }

    async fn broadcast_clear(
        &self,
        box_id: [u8; 16],
        sender_sig: &[u8; 64],
    ) -> Result<(), RelayError> {
        let now_ns = (self.now_ns_fn)();
        let mut guard = self.state.lock().await;
        let _ = Self::purge_expired_locked(&mut guard, now_ns);
        let (sender_pk_bytes, expires_ns) = guard
            .boxes
            .get(&box_id)
            .map(|b| (b.sender_node_id, b.expires_ns))
            .ok_or(RelayError::ChallengeFailed)?;
        let pk = parse_strong_verifying_key(&sender_pk_bytes)?;
        let sig = Signature::from_bytes(sender_sig);
        let msg = clear_event_signing_bytes(&box_id);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| RelayError::ChallengeFailed)?;

        if !guard.cleared_boxes.contains_key(&box_id)
            && guard.cleared_boxes.len() >= MAX_REPLY_NONCES
        {
            return Err(RelayError::BackpressureExceeded);
        }
        guard.boxes.remove(&box_id);
        guard.box_risks.remove(&box_id);
        guard
            .cleared_boxes
            .entry(box_id)
            .and_modify(|e| *e = (*e).max(expires_ns))
            .or_insert(expires_ns);
        guard.device_queues.retain(|_, queue| {
            queue.retain(|b| b.box_id != box_id);
            !queue.is_empty()
        });
        let seq = guard.clear_seq;
        guard.clear_seq = seq.saturating_add(1);
        let mut payload = Vec::with_capacity(17);
        payload.push(PushEventKind::Clear as u8);
        payload.extend_from_slice(&box_id);
        let mut hex = String::with_capacity(payload.len() * 2);
        for b in payload {
            hex.push_str(&format!("{b:02x}"));
        }
        guard.fanout.broadcast(seq, hex.as_bytes());
        Ok(())
    }
}

/// Lazy host `srx-relay bridge` session that keeps `rustls` outside `srxd`.
#[derive(Debug)]
pub struct BridgeSession {
    egress: EgressTier,
    host_node_id: Option<[u8; 32]>,
    used_nonces: BTreeMap<[u8; 32], i64>,
}

impl BridgeSession {
    /// Creates a bridge session bound to `egress`.
    pub fn new(egress: EgressTier) -> Self {
        Self {
            egress,
            host_node_id: None,
            used_nonces: BTreeMap::new(),
        }
    }

    /// Creates a bridge session pinned to an expected `host_node_id`.
    pub fn with_host_node_id(egress: EgressTier, host_node_id: [u8; 32]) -> Self {
        Self {
            egress,
            host_node_id: Some(host_node_id),
            used_nonces: BTreeMap::new(),
        }
    }

    /// Validates a single-use `PairingTicket` (`<= 120 s` TTL) and rejects airgap egress.
    pub fn accept_pairing_ticket(
        &mut self,
        ticket: &PairingTicket,
        now_ns: i64,
    ) -> Result<(), RelayError> {
        if self.egress == EgressTier::AirgapLocal {
            return Err(RelayError::AirgapBlocked);
        }
        if let Some(expected) = self.host_node_id
            && ticket.host_node_id != expected
        {
            return Err(RelayError::ChallengeFailed);
        }
        if ticket.nonce == [0u8; 32] {
            return Err(RelayError::ChallengeFailed);
        }
        if ticket.expires_ns <= now_ns
            || ticket.expires_ns.saturating_sub(now_ns) > MAX_PAIRING_TTL_NS
        {
            return Err(RelayError::NonceReplayed);
        }
        let pk = parse_strong_verifying_key(&ticket.host_node_id)?;
        let sig = Signature::from_bytes(&ticket.host_sig);
        let msg = pairing_ticket_signing_bytes(ticket);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| RelayError::ChallengeFailed)?;
        if ticket.intended_surface == SurfaceKind::TvKiosk
            && !matches!(ticket.max_role, PeerRole::KioskViewer | PeerRole::Observer)
        {
            return Err(RelayError::ChallengeFailed);
        }
        if let Some(hint) = ticket.lan_hint.as_deref() {
            validate_pairing_hint(hint, ticket)?;
        }
        if let Some(hint) = ticket.relay_hint.as_deref() {
            validate_pairing_hint(hint, ticket)?;
        }
        self.used_nonces.retain(|_, exp| *exp > now_ns);
        if self.used_nonces.contains_key(&ticket.nonce) {
            return Err(RelayError::NonceReplayed);
        }
        if self.used_nonces.len() >= MAX_PAIRING_NONCES {
            return Err(RelayError::BackpressureExceeded);
        }
        self.used_nonces.insert(ticket.nonce, ticket.expires_ns);
        Ok(())
    }
}

fn validate_pairing_hint(hint: &str, ticket: &PairingTicket) -> Result<(), RelayError> {
    if hint.len() > MAX_PAIRING_HINT_BYTES
        || hint.trim().is_empty()
        || hint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
        || hint.contains('?')
        || hint.contains('#')
        || hint.contains('@')
        || hint.contains('\\')
    {
        return Err(RelayError::ConfigInvalid {
            detail: "pairing hint contains forbidden characters".to_owned(),
        });
    }
    let lower = hint.to_ascii_lowercase();
    for enc in ["%3f", "%23", "%40", "%0d", "%0a", "%5c", "%00"] {
        if lower.contains(enc) {
            return Err(RelayError::ConfigInvalid {
                detail: "pairing hint contains forbidden encoded delimiter".to_owned(),
            });
        }
    }
    for prefix in ["akia", "asia", "github_pat_", "-----begin"] {
        if lower.contains(prefix) {
            return Err(RelayError::ConfigInvalid {
                detail: "pairing hint contains forbidden secret pattern".to_owned(),
            });
        }
    }
    for prefix in [
        "sk-", "ghp_", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "glpat-", "srx-pqc-", "eyj",
        "bearer",
    ] {
        if lower.contains(prefix) {
            return Err(RelayError::ConfigInvalid {
                detail: "pairing hint contains forbidden secret pattern".to_owned(),
            });
        }
    }
    for bytes in [
        ticket.nonce.as_slice(),
        ticket.ticket_id.as_slice(),
        ticket.host_sig.as_slice(),
        &ticket.host_sig[..16],
    ] {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            hex.push_str(&format!("{b:02x}"));
        }
        if lower.contains(&hex) {
            return Err(RelayError::ConfigInvalid {
                detail: "pairing hint leaks ticket material".to_owned(),
            });
        }
    }
    Ok(())
}

/// Fixed-window per-client pairing rate limiter (`specs/surfaces.md` §1326).
#[derive(Debug, Clone)]
pub struct PairingRateLimiter {
    max_attempts: u32,
    window_ns: i64,
    windows: BTreeMap<String, (i64, u32)>,
}

impl PairingRateLimiter {
    /// Creates a rate limiter enforcing `max_attempts` per `window_ns` per client key.
    pub fn new(max_attempts: u32, window_ns: i64) -> Result<Self, RelayError> {
        if max_attempts == 0 || window_ns <= 0 {
            return Err(RelayError::ConfigInvalid {
                detail: "rate limiter requires max_attempts >= 1 and window_ns > 0".to_owned(),
            });
        }
        Ok(Self {
            max_attempts,
            window_ns,
            windows: BTreeMap::new(),
        })
    }

    /// Checks and records one pairing attempt for `client_key` at `now_ns`.
    pub fn check_and_record(&mut self, client_key: &str, now_ns: i64) -> Result<(), RelayError> {
        if client_key.trim().is_empty()
            || client_key.len() > 256
            || client_key
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(RelayError::ConfigInvalid {
                detail:
                    "rate limiter client_key is empty, oversized, or contains control/bidi bytes"
                        .to_owned(),
            });
        }
        if let Some((start_ns, count)) = self.windows.get_mut(client_key) {
            if now_ns.saturating_sub(*start_ns) >= self.window_ns {
                *start_ns = now_ns;
                *count = 1;
                return Ok(());
            }
            if *count >= self.max_attempts {
                return Err(RelayError::BackpressureExceeded);
            }
            *count = count.saturating_add(1);
            return Ok(());
        }
        if self.windows.len() >= MAX_RATE_LIMIT_CLIENTS {
            self.windows
                .retain(|_, (start_ns, _)| now_ns.saturating_sub(*start_ns) < self.window_ns);
        }
        if self.windows.len() >= MAX_RATE_LIMIT_CLIENTS {
            return Err(RelayError::BackpressureExceeded);
        }
        self.windows.insert(client_key.to_owned(), (now_ns, 1));
        Ok(())
    }
}

/// Small padded bucket size for [`BlindMailboxEnvelope`] ciphertexts (`4 KiB`).
pub const MAILBOX_PAD_SMALL_BYTES: usize = 4 * 1024;
/// Large padded bucket size for [`BlindMailboxEnvelope`] ciphertexts (`64 KiB`).
pub const MAILBOX_PAD_LARGE_BYTES: usize = 64 * 1024;

/// Pads an opaque mailbox ciphertext into a fixed `4 KiB` or `64 KiB` bucket (`4 B` LE len prefix).
pub fn pad_mailbox_ciphertext(raw: &[u8]) -> Result<Vec<u8>, RelayError> {
    if raw.is_empty() {
        return Err(RelayError::ConfigInvalid {
            detail: "mailbox ciphertext must not be empty".to_owned(),
        });
    }
    let total = raw
        .len()
        .checked_add(4)
        .ok_or(RelayError::PushBoxTooLarge { bytes: usize::MAX })?;
    let bucket = if total <= MAILBOX_PAD_SMALL_BYTES {
        MAILBOX_PAD_SMALL_BYTES
    } else if total <= MAILBOX_PAD_LARGE_BYTES {
        MAILBOX_PAD_LARGE_BYTES
    } else {
        return Err(RelayError::PushBoxTooLarge { bytes: total });
    };
    let mut padded = vec![0u8; bucket];
    padded[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    padded[4..4 + raw.len()].copy_from_slice(raw);
    Ok(padded)
}

/// Unpads a fixed `4 KiB` or `64 KiB` mailbox ciphertext bucket, rejecting non-zero pad bytes
/// and non-canonical bucket sizes.
pub fn unpad_mailbox_ciphertext(padded: &[u8]) -> Result<Vec<u8>, RelayError> {
    if padded.len() != MAILBOX_PAD_SMALL_BYTES && padded.len() != MAILBOX_PAD_LARGE_BYTES {
        return Err(RelayError::ConfigInvalid {
            detail: format!("invalid padded mailbox bucket size {}", padded.len()),
        });
    }
    let len = u32::from_le_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len == 0 || len.checked_add(4).is_none_or(|total| total > padded.len()) {
        return Err(RelayError::ConfigInvalid {
            detail: "invalid mailbox plaintext length prefix".to_owned(),
        });
    }
    if padded.len() == MAILBOX_PAD_LARGE_BYTES && 4 + len <= MAILBOX_PAD_SMALL_BYTES {
        return Err(RelayError::ConfigInvalid {
            detail: "non-canonical mailbox padding bucket".to_owned(),
        });
    }
    let mut non_zero = 0u8;
    for &b in &padded[4 + len..] {
        non_zero |= b;
    }
    if !bool::from(non_zero.ct_eq(&0u8)) {
        return Err(RelayError::ConfigInvalid {
            detail: "non-zero padding byte in mailbox bucket".to_owned(),
        });
    }
    Ok(padded[4..4 + len].to_vec())
}

/// Encrypts an opaque `IdentitySync` wakeup pointer (`<= 2,600 B`), keeping vault IDs confidential.
pub fn seal_identity_sync_push_box(
    box_id: [u8; 16],
    device_id: [u8; 16],
    sender_key: &SigningKey,
    recipient_x25519_pubkey: &[u8; 32],
    expires_ns: i64,
    opaque_mailbox_ptr: &[u8],
) -> Result<EncryptedPushBox, RelayError> {
    seal_push_box_x25519(
        box_id,
        device_id,
        sender_key,
        recipient_x25519_pubkey,
        expires_ns,
        PushEventKind::IdentitySync,
        opaque_mailbox_ptr,
    )
}

/// Opaque ciphertext envelope stored inside [`BlindMailbox`] (`specs/collab.md` invariant 9).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlindMailboxEnvelope {
    pub envelope_id: [u8; 16],
    pub recipient_node_id: [u8; 32],
    pub sender_node_id: [u8; 32],
    pub expires_ns: i64,
    pub mls_ciphertext: Vec<u8>,
}

impl BlindMailboxEnvelope {
    /// Constructs a [`BlindMailboxEnvelope`] padded to `4 KiB` or `64 KiB` for size blindness.
    pub fn new_padded(
        envelope_id: [u8; 16],
        recipient_node_id: [u8; 32],
        sender_node_id: [u8; 32],
        expires_ns: i64,
        raw_ciphertext: &[u8],
    ) -> Result<Self, RelayError> {
        if envelope_id == [0u8; 16] {
            return Err(RelayError::ConfigInvalid {
                detail: "mailbox envelope_id must not be all-zero".to_owned(),
            });
        }
        if recipient_node_id == [0u8; 32] {
            return Err(RelayError::ConfigInvalid {
                detail: "mailbox recipient_node_id must not be all-zero".to_owned(),
            });
        }
        if sender_node_id == [0u8; 32] {
            return Err(RelayError::ConfigInvalid {
                detail: "mailbox sender_node_id must not be all-zero".to_owned(),
            });
        }
        if expires_ns <= 0 {
            return Err(RelayError::ConfigInvalid {
                detail: "mailbox expires_ns must be positive".to_owned(),
            });
        }
        Ok(Self {
            envelope_id,
            recipient_node_id,
            sender_node_id,
            expires_ns,
            mls_ciphertext: pad_mailbox_ciphertext(raw_ciphertext)?,
        })
    }
}

/// TTL-bounded mailbox that stores opaque `mls_ciphertext` envelopes without plaintext inspection.
#[derive(Debug, Default)]
pub struct BlindMailbox {
    queues: BTreeMap<[u8; 32], Vec<BlindMailboxEnvelope>>,
    seen_ids: BTreeMap<[u8; 16], i64>,
}

impl BlindMailbox {
    /// Creates an empty blind mailbox.
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks size, TTL, uniqueness, and recipient cap, then deposits one opaque envelope.
    pub fn deposit(&mut self, env: BlindMailboxEnvelope, now_ns: i64) -> Result<(), RelayError> {
        let _ = self.purge_expired(now_ns);
        if env.envelope_id == [0u8; 16]
            || env.recipient_node_id == [0u8; 32]
            || env.sender_node_id == [0u8; 32]
        {
            return Err(RelayError::ConfigInvalid {
                detail: "mailbox envelope_id and node IDs must be non-zero".to_owned(),
            });
        }
        if env.mls_ciphertext.is_empty() {
            return Err(RelayError::ConfigInvalid {
                detail: "mailbox ciphertext must not be empty".to_owned(),
            });
        }
        if env.mls_ciphertext.len() > MAX_MAILBOX_CIPHERTEXT_BYTES {
            return Err(RelayError::PushBoxTooLarge {
                bytes: env.mls_ciphertext.len(),
            });
        }
        if env.expires_ns <= now_ns
            || env.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
            || self.seen_ids.contains_key(&env.envelope_id)
        {
            return Err(RelayError::NonceReplayed);
        }
        if self.pending_count() >= MAX_MAILBOX_ENVELOPES
            || self.seen_ids.len() >= MAX_MAILBOX_SEEN_IDS
            || self
                .queues
                .get(&env.recipient_node_id)
                .is_some_and(|q| q.len() >= MAX_MAILBOX_PER_RECIPIENT)
        {
            return Err(RelayError::BackpressureExceeded);
        }
        self.seen_ids.insert(env.envelope_id, env.expires_ns);
        self.queues
            .entry(env.recipient_node_id)
            .or_default()
            .push(env);
        Ok(())
    }

    /// Drains all unexpired envelopes addressed to `recipient_node_id`.
    pub fn fetch_and_drain(
        &mut self,
        recipient_node_id: [u8; 32],
        now_ns: i64,
    ) -> Vec<BlindMailboxEnvelope> {
        let _ = self.purge_expired(now_ns);
        self.queues
            .remove(&recipient_node_id)
            .unwrap_or_default()
            .into_iter()
            .filter(|env| env.expires_ns > now_ns)
            .collect()
    }

    /// Purges expired envelopes across all recipients and returns the number removed.
    pub fn purge_expired(&mut self, now_ns: i64) -> usize {
        let mut removed = 0usize;
        self.queues.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|env| env.expires_ns > now_ns);
            removed = removed.saturating_add(before.saturating_sub(queue.len()));
            !queue.is_empty()
        });
        self.seen_ids.retain(|_, exp| *exp > now_ns);
        removed
    }

    /// Returns total pending opaque envelopes across all recipients.
    pub fn pending_count(&self) -> usize {
        self.queues.values().map(Vec::len).sum()
    }
}

fn system_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod push_hardening_tests {
    use super::*;

    #[tokio::test]
    async fn wrong_peer_signature_does_not_burn_pending_challenge() {
        let hub = InMemoryRelayHub::with_clock(64 * 1024, Arc::new(|| 1_000_000_000));
        let victim = SigningKey::from_bytes(&[7u8; 32]);
        let attacker = SigningKey::from_bytes(&[9u8; 32]);
        let victim_pk = victim.verifying_key().to_bytes();
        let attacker_pk = attacker.verifying_key().to_bytes();

        let Ok(challenge) = hub.issue_challenge(victim_pk).await else {
            panic!("issue_challenge failed");
        };
        let attacker_sig = attacker.sign(&challenge).to_bytes();
        assert!(matches!(
            hub.verify_and_consume_challenge(&challenge, &attacker_pk, &attacker_sig)
                .await,
            Err(RelayError::ChallengeFailed)
        ));

        let victim_sig = victim.sign(&challenge).to_bytes();
        assert!(
            hub.verify_and_consume_challenge(&challenge, &victim_pk, &victim_sig)
                .await
                .is_ok()
        );
    }

    #[test]
    fn unpad_rejects_u32_max_length_and_pairing_hint_rejects_backslash_whitespace() {
        let mut buf = vec![0u8; MAILBOX_PAD_SMALL_BYTES];
        buf[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(unpad_mailbox_ciphertext(&buf).is_err());

        let key = SigningKey::from_bytes(&[5u8; 32]);
        let mut ticket = PairingTicket {
            ticket_id: [1u8; 16],
            host_node_id: key.verifying_key().to_bytes(),
            nonce: [2u8; 32],
            expires_ns: 60_000_000_000,
            intended_surface: SurfaceKind::Mobile,
            max_role: PeerRole::Operator,
            lan_hint: Some("https://relay.example\\evil".to_owned()),
            relay_hint: None,
            host_sig: [0u8; 64],
        };
        ticket.host_sig = key.sign(&pairing_ticket_signing_bytes(&ticket)).to_bytes();
        let mut session = BridgeSession::new(EgressTier::InternetRelay);
        assert!(
            session
                .accept_pairing_ticket(&ticket, 1_000_000_000)
                .is_err()
        );
    }
}
