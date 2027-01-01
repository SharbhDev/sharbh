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
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, watch};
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
/// Maximum replay frames retained inside [`SseFanoutHub`].
pub const MAX_SSE_RING_FRAMES: usize = 256;
/// Maximum aggregate replay bytes retained inside [`SseFanoutHub`] (`1 MiB`).
pub const MAX_SSE_RING_BYTES: usize = 1_048_576;

static RELAY_SLOW_CONSUMER_DROPS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Returns the total number of SSE subscribers evicted for slow consumption.
pub fn relay_slow_consumer_drops_total() -> u64 {
    RELAY_SLOW_CONSUMER_DROPS_TOTAL.load(Ordering::Relaxed)
}

/// Outcome of replaying missed frames from [`SseFanoutHub::replay_since`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseReplayOutcome {
    Frames(Vec<Arc<Vec<u8>>>),
    ResyncRequired { oldest_seq: u64, latest_seq: u64 },
}

/// Formats an SSE `resync_required` control frame with bounded JSON metadata.
pub fn format_resync_required_frame(
    reason: &str,
    oldest_seq: u64,
    latest_seq: u64,
) -> Arc<Vec<u8>> {
    let payload = serde_json::json!({
        "reason": reason,
        "oldest_seq": oldest_seq,
        "latest_seq": latest_seq,
    });
    Arc::new(format!("event: resync_required\ndata: {payload}\n\n").into_bytes())
}

fn encode_sse_frame(seq: Option<u64>, event_name: Option<&str>, payload: &[u8]) -> Arc<Vec<u8>> {
    let mut frame = Vec::with_capacity(payload.len() + 48);
    if let Some(id) = seq {
        frame.extend_from_slice(format!("id: {id}\n").as_bytes());
    }
    if let Some(raw_ev) = event_name {
        let clean_ev: String = raw_ev
            .chars()
            .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
            .collect();
        let trimmed = clean_ev.trim();
        if !trimmed.is_empty() {
            frame.extend_from_slice(format!("event: {trimmed}\n").as_bytes());
        }
    }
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
    Arc::new(frame)
}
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
    latest_seq: u64,
    ring: VecDeque<(u64, Arc<Vec<u8>>)>,
    ring_bytes: usize,
    latest_snapshot: Option<Arc<Vec<u8>>>,
    seq_tx: watch::Sender<u64>,
}

impl SseFanoutHub {
    /// Creates a hub with per-subscriber byte cap `max_subscriber_bytes`.
    pub fn new(max_subscriber_bytes: usize) -> Self {
        let (seq_tx, _) = watch::channel(0u64);
        Self {
            max_subscriber_bytes,
            subscribers: BTreeMap::new(),
            next_id: 1,
            encode_count: 0,
            latest_seq: 0,
            ring: VecDeque::new(),
            ring_bytes: 0,
            latest_snapshot: None,
            seq_tx,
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

    fn push_to_subscribers(&mut self, shared: &Arc<Vec<u8>>) -> Vec<u64> {
        let frame_len = shared.len();
        let mut evicted = Vec::new();
        for (id, sub) in &mut self.subscribers {
            if sub.disconnected {
                continue;
            }
            if sub.queued_bytes.saturating_add(frame_len) > self.max_subscriber_bytes {
                sub.queue.clear();
                sub.queued_bytes = 0;
                sub.disconnected = true;
                RELAY_SLOW_CONSUMER_DROPS_TOTAL.fetch_add(1, Ordering::Relaxed);
                evicted.push(*id);
            } else {
                sub.queued_bytes += frame_len;
                sub.queue.push_back(Arc::clone(shared));
            }
        }
        evicted
    }

    fn push_to_ring(&mut self, seq: u64, shared: Arc<Vec<u8>>) {
        let frame_len = shared.len();
        if frame_len > MAX_SSE_RING_BYTES {
            self.ring.clear();
            self.ring_bytes = 0;
            return;
        }
        while self.ring.len() >= MAX_SSE_RING_FRAMES
            || self.ring_bytes.saturating_add(frame_len) > MAX_SSE_RING_BYTES
        {
            if let Some((_, dropped)) = self.ring.pop_front() {
                self.ring_bytes = self.ring_bytes.saturating_sub(dropped.len());
            } else {
                break;
            }
        }
        self.ring_bytes = self.ring_bytes.saturating_add(frame_len);
        self.ring.push_back((seq, shared));
    }

    /// Encodes `payload` once into `Arc<Vec<u8>>` and pushes to all live subscribers.
    pub fn broadcast(&mut self, seq: u64, payload: &[u8]) -> Vec<u64> {
        let shared = encode_sse_frame(Some(seq), None, payload);
        self.encode_count = self.encode_count.saturating_add(1);
        self.latest_seq = self.latest_seq.max(seq);
        self.push_to_ring(seq, Arc::clone(&shared));
        let evicted = self.push_to_subscribers(&shared);
        let _ = self.seq_tx.send(self.latest_seq);
        evicted
    }

    /// Encodes a named event once into `Arc<Vec<u8>>` with replay and snapshot isolation.
    ///
    /// `heartbeat` frames are excluded from the replay ring and do not advance `latest_seq`.
    /// `snapshot` frames advance `latest_seq` and overwrite `latest_snapshot` without occupying ring space.
    pub fn broadcast_event(&mut self, event_name: &str, payload: &[u8]) -> (u64, Vec<u64>) {
        if event_name == "heartbeat" {
            let shared = encode_sse_frame(None, Some("heartbeat"), payload);
            self.encode_count = self.encode_count.saturating_add(1);
            let evicted = self.push_to_subscribers(&shared);
            return (self.latest_seq, evicted);
        }
        let seq = self.latest_seq.saturating_add(1);
        self.latest_seq = seq;
        let shared = encode_sse_frame(Some(seq), Some(event_name), payload);
        self.encode_count = self.encode_count.saturating_add(1);
        if event_name == "snapshot" {
            self.latest_snapshot = Some(Arc::clone(&shared));
        } else {
            self.push_to_ring(seq, Arc::clone(&shared));
        }
        let evicted = self.push_to_subscribers(&shared);
        let _ = self.seq_tx.send(seq);
        (seq, evicted)
    }

    /// Returns a watch receiver notified whenever `latest_seq` advances.
    pub fn latest_seq_rx(&self) -> watch::Receiver<u64> {
        self.seq_tx.subscribe()
    }

    /// Returns the most recently broadcast sequence number.
    pub fn latest_seq(&self) -> u64 {
        self.latest_seq
    }

    /// Returns the most recently encoded `snapshot` frame, if any.
    pub fn latest_snapshot(&self) -> Option<Arc<Vec<u8>>> {
        self.latest_snapshot.clone()
    }

    /// Returns the current number of frames retained in the replay ring.
    pub fn ring_len(&self) -> usize {
        self.ring.len()
    }

    /// Returns the current aggregate byte size retained in the replay ring.
    pub fn ring_bytes(&self) -> usize {
        self.ring_bytes
    }

    /// Replays retained frames strictly newer than `last_event_id`, or signals resync.
    pub fn replay_since(&self, last_event_id: u64) -> SseReplayOutcome {
        let oldest_seq = self.ring.front().map(|(s, _)| *s).unwrap_or(0);
        if last_event_id > self.latest_seq {
            return SseReplayOutcome::ResyncRequired {
                oldest_seq,
                latest_seq: self.latest_seq,
            };
        }
        if last_event_id == self.latest_seq {
            return SseReplayOutcome::Frames(Vec::new());
        }
        let Some((front_seq, _)) = self.ring.front() else {
            return SseReplayOutcome::ResyncRequired {
                oldest_seq: self.latest_seq,
                latest_seq: self.latest_seq,
            };
        };
        if *front_seq > last_event_id.saturating_add(1) {
            return SseReplayOutcome::ResyncRequired {
                oldest_seq: *front_seq,
                latest_seq: self.latest_seq,
            };
        }
        let frames = self
            .ring
            .iter()
            .filter(|(s, _)| *s > last_event_id)
            .map(|(_, f)| Arc::clone(f))
            .collect();
        SseReplayOutcome::Frames(frames)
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
        "sk-", "ghp_", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "glpat-", "srx-pqc-",
        "srx-rk1-", "eyj", "bearer",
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

fn validate_mailbox_envelope_fields(env: &BlindMailboxEnvelope) -> Result<(), RelayError> {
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
    if env.mls_ciphertext.iter().all(|&b| b == 0) {
        return Err(RelayError::ConfigInvalid {
            detail: "mailbox ciphertext must not be all zeros".to_owned(),
        });
    }
    Ok(())
}

/// TTL-bounded mailbox that stores opaque `mls_ciphertext` envelopes without plaintext inspection.
#[derive(Debug, Default)]
pub struct BlindMailbox {
    queues: BTreeMap<[u8; 32], Vec<(u64, BlindMailboxEnvelope)>>,
    seen_ids: BTreeMap<[u8; 16], i64>,
    ingress_tokens: BTreeMap<[u8; 32], [u8; 32]>,
    next_seq: u64,
}

impl BlindMailbox {
    /// Creates an empty blind mailbox.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a per-recipient ingress capability token digest (`SHA-256`).
    pub fn register_ingress_token(&mut self, recipient_node_id: [u8; 32], token_sha256: [u8; 32]) {
        if recipient_node_id != [0u8; 32] && token_sha256 != [0u8; 32] {
            self.ingress_tokens.insert(recipient_node_id, token_sha256);
        }
    }

    /// Verifies a per-recipient ingress capability token in constant time before quota checks.
    pub fn verify_ingress_token(&self, recipient_node_id: &[u8; 32], raw_token: &[u8]) -> bool {
        let Some(expected) = self.ingress_tokens.get(recipient_node_id) else {
            return false;
        };
        let actual = ring::digest::digest(&ring::digest::SHA256, raw_token);
        bool::from(actual.as_ref().ct_eq(expected))
    }

    /// Checks size, TTL, uniqueness, and recipient cap, then deposits one opaque envelope.
    pub fn deposit(&mut self, env: BlindMailboxEnvelope, now_ns: i64) -> Result<(), RelayError> {
        let _ = self.purge_expired(now_ns);
        validate_mailbox_envelope_fields(&env)?;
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
                .is_some_and(|q| q.len() >= MAX_MAILBOX_PER_RECIPIENT_V3)
        {
            return Err(RelayError::BackpressureExceeded);
        }
        self.next_seq = self
            .next_seq
            .checked_add(1)
            .ok_or(RelayError::BackpressureExceeded)?;
        let seq = self.next_seq;
        self.seen_ids.insert(env.envelope_id, env.expires_ns);
        self.queues
            .entry(env.recipient_node_id)
            .or_default()
            .push((seq, env));
        Ok(())
    }

    /// Non-destructively peeks unexpired envelopes ordered by monotonic sequence (`ADR-0036`).
    pub fn peek(
        &mut self,
        recipient_node_id: [u8; 32],
        after_seq: u64,
        limit: usize,
        now_ns: i64,
    ) -> Vec<PeekedEnvelope> {
        let _ = self.purge_expired(now_ns);
        if limit == 0 {
            return Vec::new();
        }
        let max_items = limit.min(MAX_MAILBOX_PER_RECIPIENT_V3);
        self.queues
            .get(&recipient_node_id)
            .map(|q| {
                q.iter()
                    .filter(|(seq, env)| *seq > after_seq && env.expires_ns > now_ns)
                    .take(max_items)
                    .map(|(seq, env)| PeekedEnvelope {
                        seq: *seq,
                        envelope: env.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Explicitly removes only acknowledged envelope IDs after durable client commit (`ADR-0036`).
    pub fn ack(&mut self, recipient_node_id: [u8; 32], envelope_ids: &[[u8; 16]]) -> usize {
        if recipient_node_id == [0u8; 32] || envelope_ids.is_empty() {
            return 0;
        }
        let mut removed = 0usize;
        if let Some(q) = self.queues.get_mut(&recipient_node_id) {
            let before = q.len();
            q.retain(|(_, env)| {
                env.envelope_id == [0u8; 16] || !envelope_ids.contains(&env.envelope_id)
            });
            removed = before.saturating_sub(q.len());
        }
        if self
            .queues
            .get(&recipient_node_id)
            .is_some_and(Vec::is_empty)
        {
            self.queues.remove(&recipient_node_id);
        }
        removed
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
            .filter_map(|(_, env)| (env.expires_ns > now_ns).then_some(env))
            .collect()
    }

    /// Purges expired envelopes across all recipients and returns the number removed.
    pub fn purge_expired(&mut self, now_ns: i64) -> usize {
        let mut removed = 0usize;
        self.queues.retain(|_, queue| {
            let before = queue.len();
            queue.retain(|(_, env)| env.expires_ns > now_ns);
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

    /// Returns unexpired envelopes queued for `recipient_node_id` at `now_ns`.
    pub(crate) fn pending_for(&self, recipient_node_id: &[u8; 32], now_ns: i64) -> usize {
        self.queues.get(recipient_node_id).map_or(0, |q| {
            q.iter().filter(|(_, env)| env.expires_ns > now_ns).count()
        })
    }
}

/// Exact `v0.3` per-recipient bucket cap (`256 * 64 KiB = 16 MiB`, `ADR-0036`).
pub const MAX_MAILBOX_PER_RECIPIENT_V3: usize = 256;
/// Global relay segment disk ceiling (`512 MiB`, `ADR-0036`).
pub const MAX_MAILBOX_GLOBAL_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum net webhook payload per chunk (`60 KiB`, leaving `4 KiB` bucket headroom).
pub const MAX_WEBHOOK_CHUNK_NET_BYTES: usize = 60 * 1024;
/// Maximum chunks per webhook manifest (`16 * 60 KiB = 960 KiB` net maximum).
pub const MAX_WEBHOOK_CHUNKS: u16 = 16;
/// TTL for incomplete chunk assembly sets (`300 s`, `ADR-0036`).
pub const INCOMPLETE_CHUNK_TTL_NS: i64 = 300 * 1_000_000_000;
/// Maximum concurrent incomplete chunk sets per recipient (`ADR-0036`).
pub const MAX_INFLIGHT_CHUNK_SETS_PER_RECIPIENT: usize = 2;
/// Maximum concurrent incomplete chunk sets across all recipients.
pub const MAX_GLOBAL_INFLIGHT_CHUNK_SETS: usize = 256;
const MAX_SEGMENT_RECORD_BYTES: usize = 512 * 1024;
const MAX_SEGMENT_JSON_DEPTH: usize = 16;

fn precheck_segment_json_depth(bytes: &[u8], max_depth: usize) -> bool {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return false;
                }
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    true
}
/// Bounded per-recipient seen-ID DoS filter cap (`srx-bots.db` is authoritative for `14 d`).
pub const MAX_RECIPIENT_SEEN_IDS: usize = 2_048;
/// Magic header written at the start of legacy JSON `0600` segment files (`v1`).
pub const MAILBOX_SEGMENT_MAGIC: &[u8; 8] = b"SRXMBX1\0";
/// Magic header written at the start of compact `postcard` `0600` segment files (`v2`).
pub const MAILBOX_SEGMENT_MAGIC_V2: &[u8; 8] = b"SRXMBX2\0";
/// Default segment rotation window (`1 day` in nanoseconds).
pub const MAILBOX_SEGMENT_WINDOW_NS: i64 = 86_400 * 1_000_000_000;

/// Metadata attached to one chunk of a multi-part webhook envelope (`ADR-0036`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookChunkMeta {
    pub manifest_sha256: [u8; 32],
    pub chunk_index: u16,
    pub chunk_count: u16,
}

/// Envelope paired with its monotonic relay sequence number for two-phase `peek`/`ack`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeekedEnvelope {
    pub seq: u64,
    pub envelope: BlindMailboxEnvelope,
}

fn sha256_32(bytes: &[u8]) -> [u8; 32] {
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Splits a raw webhook payload into `<= 16` chunks of at most `60 KiB` net and returns `manifest_sha256`.
pub fn split_webhook_chunks(raw_payload: &[u8]) -> Result<(Vec<Vec<u8>>, [u8; 32]), RelayError> {
    if raw_payload.is_empty() {
        return Err(RelayError::ConfigInvalid {
            detail: "webhook payload must not be empty".to_owned(),
        });
    }
    let max_total = MAX_WEBHOOK_CHUNK_NET_BYTES * usize::from(MAX_WEBHOOK_CHUNKS);
    if raw_payload.len() > max_total {
        return Err(RelayError::PushBoxTooLarge {
            bytes: raw_payload.len(),
        });
    }
    let chunks: Vec<Vec<u8>> = raw_payload
        .chunks(MAX_WEBHOOK_CHUNK_NET_BYTES)
        .map(|slice| slice.to_vec())
        .collect();
    let manifest_sha256 = sha256_32(raw_payload);
    Ok((chunks, manifest_sha256))
}

/// Reassembles ordered webhook chunks and verifies `chunk_count`, uniqueness, and `manifest_sha256`.
pub fn reassemble_webhook_chunks(
    chunks: &[(u16, Vec<u8>)],
    expected_count: u16,
    expected_manifest_sha256: &[u8; 32],
) -> Result<Vec<u8>, RelayError> {
    if expected_count == 0
        || expected_count > MAX_WEBHOOK_CHUNKS
        || chunks.len() != usize::from(expected_count)
    {
        return Err(RelayError::ConfigInvalid {
            detail: "invalid webhook chunk count".to_owned(),
        });
    }
    let mut ordered: Vec<Option<&[u8]>> = vec![None; usize::from(expected_count)];
    for (idx, data) in chunks {
        if *idx >= expected_count || data.is_empty() || data.len() > MAX_WEBHOOK_CHUNK_NET_BYTES {
            return Err(RelayError::ConfigInvalid {
                detail: "invalid webhook chunk index or size".to_owned(),
            });
        }
        let slot = &mut ordered[usize::from(*idx)];
        if slot.is_some() {
            return Err(RelayError::NonceReplayed);
        }
        *slot = Some(data.as_slice());
    }
    let mut out = Vec::new();
    for piece in ordered {
        let Some(bytes) = piece else {
            return Err(RelayError::ConfigInvalid {
                detail: "missing webhook chunk".to_owned(),
            });
        };
        out.extend_from_slice(bytes);
    }
    let actual = sha256_32(&out);
    if !bool::from(actual.ct_eq(expected_manifest_sha256)) {
        return Err(RelayError::ConfigInvalid {
            detail: "webhook manifest_sha256 mismatch".to_owned(),
        });
    }
    Ok(out)
}

#[derive(Debug)]
struct IncompleteChunkSet {
    expected_count: u16,
    chunks: BTreeMap<u16, Vec<u8>>,
    expires_ns: i64,
}

/// Bounds in-flight multi-chunk webhook assemblies (`300 s` TTL, `<= 2` sets per recipient).
#[derive(Debug, Default)]
pub struct IncompleteChunkTracker {
    sets: BTreeMap<([u8; 32], [u8; 32]), IncompleteChunkSet>,
}

impl IncompleteChunkTracker {
    /// Records one chunk and returns the reassembled payload once all chunks arrive.
    pub fn push_chunk(
        &mut self,
        recipient_node_id: [u8; 32],
        meta: &WebhookChunkMeta,
        chunk_bytes: Vec<u8>,
        now_ns: i64,
    ) -> Result<Option<Vec<u8>>, RelayError> {
        self.purge_expired(now_ns);
        if recipient_node_id == [0u8; 32]
            || meta.manifest_sha256 == [0u8; 32]
            || meta.chunk_count == 0
            || meta.chunk_count > MAX_WEBHOOK_CHUNKS
            || meta.chunk_index >= meta.chunk_count
            || chunk_bytes.is_empty()
            || chunk_bytes.len() > MAX_WEBHOOK_CHUNK_NET_BYTES
        {
            return Err(RelayError::ConfigInvalid {
                detail: "invalid webhook chunk metadata".to_owned(),
            });
        }
        let key = (recipient_node_id, meta.manifest_sha256);
        if !self.sets.contains_key(&key) {
            if self.sets.len() >= MAX_GLOBAL_INFLIGHT_CHUNK_SETS {
                return Err(RelayError::BackpressureExceeded);
            }
            let active_for_recipient = self
                .sets
                .keys()
                .filter(|(r, _)| r == &recipient_node_id)
                .count();
            if active_for_recipient >= MAX_INFLIGHT_CHUNK_SETS_PER_RECIPIENT {
                return Err(RelayError::BackpressureExceeded);
            }
            self.sets.insert(
                key,
                IncompleteChunkSet {
                    expected_count: meta.chunk_count,
                    chunks: BTreeMap::new(),
                    expires_ns: now_ns.saturating_add(INCOMPLETE_CHUNK_TTL_NS),
                },
            );
        }
        let Some(entry) = self.sets.get_mut(&key) else {
            return Err(RelayError::BackpressureExceeded);
        };
        if entry.expected_count != meta.chunk_count {
            return Err(RelayError::ConfigInvalid {
                detail: "webhook chunk_count mismatch".to_owned(),
            });
        }
        if entry.chunks.contains_key(&meta.chunk_index) {
            return Err(RelayError::NonceReplayed);
        }
        entry.chunks.insert(meta.chunk_index, chunk_bytes);
        if entry.chunks.len() < usize::from(entry.expected_count) {
            return Ok(None);
        }
        let Some(completed) = self.sets.remove(&key) else {
            return Ok(None);
        };
        let ordered: Vec<(u16, Vec<u8>)> = completed.chunks.into_iter().collect();
        reassemble_webhook_chunks(&ordered, completed.expected_count, &meta.manifest_sha256)
            .map(Some)
    }

    /// Discards incomplete chunk sets whose `300 s` assembly TTL expired.
    pub fn purge_expired(&mut self, now_ns: i64) -> usize {
        let before = self.sets.len();
        self.sets.retain(|_, set| set.expires_ns > now_ns);
        before.saturating_sub(self.sets.len())
    }
}

/// Lightweight in-memory offset index entry pointing into a `0600` segment file (`ADR-0036`).
#[derive(Clone, Debug)]
struct IndexedEnvelope {
    seq: u64,
    envelope_id: [u8; 16],
    expires_ns: i64,
    day_bucket: i64,
    record_offset: u64,
    payload_len: u32,
    format_v2: bool,
}

/// Zero-SQLite, time-rotated `0600` offset-indexed segment store backing [`BlindMailbox`] (`ADR-0036`).
#[derive(Debug)]
pub struct SegmentedMailboxStore {
    dir: std::path::PathBuf,
    global_cap_bytes: u64,
    queues: std::collections::BTreeMap<[u8; 32], Vec<IndexedEnvelope>>,
    seen_ids: std::collections::BTreeMap<[u8; 16], i64>,
    acked_ids: std::collections::BTreeSet<([u8; 32], [u8; 16])>,
    next_seq: u64,
    cached_disk_bytes: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
enum SegmentRecord {
    Deposit {
        seq: u64,
        env: BlindMailboxEnvelope,
    },
    Ack {
        recipient_node_id: [u8; 32],
        envelope_id: [u8; 16],
    },
}

fn ensure_dir_0700(dir: &std::path::Path) -> Result<(), RelayError> {
    if let Ok(meta) = std::fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(RelayError::ConfigInvalid {
            detail: "mailbox segment dir must be a real non-symlink directory".to_owned(),
        });
    }
    srx_sys::ensure_private_dir(dir, "mailbox-segment-dir")
        .map_err(|e| RelayError::Io(e.to_string()))?;
    Ok(())
}

fn open_segment_nofollow(path: &std::path::Path, write: bool) -> Result<std::fs::File, RelayError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(RelayError::ConfigInvalid {
            detail: "mailbox segment must be a regular non-symlink file".to_owned(),
        });
    }
    if !write {
        let file =
            srx_sys::open_regular_read_nofollow(path).map_err(|e| RelayError::Io(e.to_string()))?;
        let opened_meta = file.metadata().map_err(|e| RelayError::Io(e.to_string()))?;
        if !opened_meta.file_type().is_file() {
            return Err(RelayError::ConfigInvalid {
                detail: "opened mailbox segment is not a regular file".to_owned(),
            });
        }
        return Ok(file);
    }
    let file = srx_sys::open_private_lock_file(path, "mailbox-segment")
        .map_err(|e| RelayError::Io(e.to_string()))?;
    let opened_meta = file.metadata().map_err(|e| RelayError::Io(e.to_string()))?;
    if !opened_meta.file_type().is_file() {
        return Err(RelayError::ConfigInvalid {
            detail: "opened mailbox segment is not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        let _ = srx_sys::harden_regular_file_mode_0600(path, "mailbox-segment");
    }
    Ok(file)
}

impl SegmentedMailboxStore {
    /// Opens or initializes a zero-SQLite `0600` segment directory and replays unexpired metadata.
    pub fn open(
        dir: impl Into<std::path::PathBuf>,
        global_cap_bytes: u64,
        now_ns: i64,
    ) -> Result<Self, RelayError> {
        let dir = dir.into();
        ensure_dir_0700(&dir)?;
        let mut store = Self {
            dir,
            global_cap_bytes,
            queues: std::collections::BTreeMap::new(),
            seen_ids: std::collections::BTreeMap::new(),
            acked_ids: std::collections::BTreeSet::new(),
            next_seq: 0,
            cached_disk_bytes: 0,
        };
        store.reload(now_ns)?;
        Ok(store)
    }

    fn segment_path(&self, day_bucket: i64) -> std::path::PathBuf {
        self.dir.join(format!("seg-{day_bucket:010}.mbx"))
    }

    fn list_segment_files(&self) -> Result<Vec<(i64, std::path::PathBuf)>, RelayError> {
        let mut out = Vec::new();
        let entries = std::fs::read_dir(&self.dir).map_err(|e| RelayError::Io(e.to_string()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            let Some(num) = name
                .strip_prefix("seg-")
                .and_then(|s| s.strip_suffix(".mbx"))
            else {
                continue;
            };
            if let Ok(bucket) = num.parse::<i64>() {
                out.push((bucket, path));
            }
        }
        out.sort_by_key(|(b, _)| *b);
        Ok(out)
    }

    fn total_disk_bytes(&self) -> Result<u64, RelayError> {
        let mut total = 0u64;
        for (_, path) in self.list_segment_files()? {
            if let Ok(meta) = std::fs::symlink_metadata(&path)
                && meta.file_type().is_file()
            {
                total = total.saturating_add(meta.len());
            }
        }
        Ok(total)
    }

    fn purge_expired_index(&mut self, now_ns: i64) {
        self.seen_ids.retain(|_, exp| *exp > now_ns);
        let empty_recipients: Vec<[u8; 32]> = self
            .queues
            .iter_mut()
            .filter_map(|(recipient, q)| {
                q.retain(|entry| entry.expires_ns > now_ns);
                if q.is_empty() { Some(*recipient) } else { None }
            })
            .collect();
        for recipient in empty_recipients {
            self.queues.remove(&recipient);
        }
    }

    fn encode_segment_record(rec: &SegmentRecord, format_v2: bool) -> Result<Vec<u8>, RelayError> {
        if format_v2 {
            postcard::to_allocvec(rec).map_err(|e| RelayError::Io(e.to_string()))
        } else {
            serde_json::to_vec(rec).map_err(|e| RelayError::Io(e.to_string()))
        }
    }

    fn decode_segment_record(payload: &[u8], format_v2: bool) -> Option<SegmentRecord> {
        if format_v2 {
            postcard::from_bytes::<SegmentRecord>(payload).ok()
        } else {
            if !precheck_segment_json_depth(payload, MAX_SEGMENT_JSON_DEPTH) {
                return None;
            }
            serde_json::from_slice::<SegmentRecord>(payload).ok()
        }
    }

    fn append_record_to_file(
        file: &mut std::fs::File,
        cached_disk_bytes: &mut u64,
        global_cap_bytes: u64,
        rec: &SegmentRecord,
        format_v2: bool,
    ) -> Result<(u64, u32), RelayError> {
        use std::io::{Seek, SeekFrom, Write};
        let payload = Self::encode_segment_record(rec, format_v2)?;
        let record_len = 4u64.saturating_add(payload.len() as u64).saturating_add(32);
        if cached_disk_bytes.saturating_add(record_len) > global_cap_bytes {
            return Err(RelayError::BackpressureExceeded);
        }
        let record_offset = file
            .seek(SeekFrom::End(0))
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let digest = sha256_32(&payload);
        let payload_len =
            u32::try_from(payload.len()).map_err(|_| RelayError::PushBoxTooLarge {
                bytes: payload.len(),
            })?;
        file.write_all(&payload_len.to_le_bytes())
            .map_err(|e| RelayError::Io(e.to_string()))?;
        file.write_all(&payload)
            .map_err(|e| RelayError::Io(e.to_string()))?;
        file.write_all(&digest)
            .map_err(|e| RelayError::Io(e.to_string()))?;
        *cached_disk_bytes = cached_disk_bytes.saturating_add(record_len);
        Ok((record_offset, payload_len))
    }

    fn open_or_init_active_segment(
        &mut self,
        day_bucket: i64,
    ) -> Result<(std::fs::File, bool), RelayError> {
        use std::io::{Read, Seek, SeekFrom, Write};
        let path = self.segment_path(day_bucket);
        let mut file = open_segment_nofollow(&path, true)?;
        let len = file
            .seek(SeekFrom::End(0))
            .map_err(|e| RelayError::Io(e.to_string()))?;
        if len == 0 {
            if self
                .cached_disk_bytes
                .saturating_add(MAILBOX_SEGMENT_MAGIC_V2.len() as u64)
                > self.global_cap_bytes
            {
                return Err(RelayError::BackpressureExceeded);
            }
            file.write_all(MAILBOX_SEGMENT_MAGIC_V2)
                .map_err(|e| RelayError::Io(e.to_string()))?;
            self.cached_disk_bytes = self
                .cached_disk_bytes
                .saturating_add(MAILBOX_SEGMENT_MAGIC_V2.len() as u64);
            return Ok((file, true));
        }
        let mut magic = [0u8; 8];
        file.seek(SeekFrom::Start(0))
            .map_err(|e| RelayError::Io(e.to_string()))?;
        file.read_exact(&mut magic)
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let format_v2 = if &magic == MAILBOX_SEGMENT_MAGIC_V2 {
            true
        } else if &magic == MAILBOX_SEGMENT_MAGIC {
            false
        } else {
            return Err(RelayError::ConfigInvalid {
                detail: "unknown mailbox segment magic header".to_owned(),
            });
        };
        Ok((file, format_v2))
    }

    /// Replays valid metadata records from all segments, truncating any torn tail after a crash.
    pub fn reload(&mut self, now_ns: i64) -> Result<(), RelayError> {
        use std::io::{Read, Seek, SeekFrom};
        self.queues.clear();
        self.seen_ids.clear();
        self.acked_ids.clear();
        self.next_seq = 0;
        let _ = self.prune_expired(now_ns)?;
        let read_cap = self.global_cap_bytes.min(MAX_MAILBOX_GLOBAL_BYTES);
        let mut pending: Vec<([u8; 32], IndexedEnvelope)> = Vec::new();
        let mut scratch: Vec<u8> = Vec::new();
        let mut total_bytes = 0u64;

        for (day_bucket, path) in self.list_segment_files()? {
            let mut file = open_segment_nofollow(&path, false)?;
            let file_len = file
                .metadata()
                .map_err(|e| RelayError::Io(e.to_string()))?
                .len();
            if file_len > read_cap {
                return Err(RelayError::BackpressureExceeded);
            }
            if file_len < MAILBOX_SEGMENT_MAGIC_V2.len() as u64 {
                total_bytes = total_bytes.saturating_add(file_len);
                continue;
            }
            let mut magic = [0u8; 8];
            file.seek(SeekFrom::Start(0))
                .map_err(|e| RelayError::Io(e.to_string()))?;
            if file.read_exact(&mut magic).is_err() {
                total_bytes = total_bytes.saturating_add(file_len);
                continue;
            }
            let format_v2 = if &magic == MAILBOX_SEGMENT_MAGIC_V2 {
                true
            } else if &magic == MAILBOX_SEGMENT_MAGIC {
                false
            } else {
                total_bytes = total_bytes.saturating_add(file_len);
                continue;
            };

            let mut pos = magic.len() as u64;
            let mut valid_end = pos;
            let mut len_buf = [0u8; 4];
            let mut trailer = [0u8; 32];

            while pos.saturating_add(4) <= file_len {
                if file.read_exact(&mut len_buf).is_err() {
                    break;
                }
                let len = u32::from_le_bytes(len_buf);
                let len_usize = len as usize;
                let end = pos
                    .saturating_add(4)
                    .saturating_add(u64::from(len))
                    .saturating_add(32);
                if len_usize == 0 || len_usize > MAX_SEGMENT_RECORD_BYTES || end > file_len {
                    break;
                }
                if scratch.len() < len_usize {
                    scratch.resize(len_usize, 0);
                }
                if file.read_exact(&mut scratch[..len_usize]).is_err() {
                    break;
                }
                if file.read_exact(&mut trailer).is_err() {
                    break;
                }
                let payload = &scratch[..len_usize];
                if !bool::from(sha256_32(payload).ct_eq(&trailer)) {
                    break;
                }
                let Some(rec) = Self::decode_segment_record(payload, format_v2) else {
                    break;
                };
                match rec {
                    SegmentRecord::Deposit { seq, env } => {
                        if seq > 0 && validate_mailbox_envelope_fields(&env).is_ok() {
                            self.next_seq = self.next_seq.max(seq);
                            pending.push((
                                env.recipient_node_id,
                                IndexedEnvelope {
                                    seq,
                                    envelope_id: env.envelope_id,
                                    expires_ns: env.expires_ns,
                                    day_bucket,
                                    record_offset: pos,
                                    payload_len: len,
                                    format_v2,
                                },
                            ));
                        }
                    }
                    SegmentRecord::Ack {
                        recipient_node_id,
                        envelope_id,
                    } => {
                        if recipient_node_id != [0u8; 32] && envelope_id != [0u8; 16] {
                            self.acked_ids.insert((recipient_node_id, envelope_id));
                        }
                    }
                }
                pos = end;
                valid_end = end;
            }
            drop(file);
            if valid_end < file_len {
                let wf = open_segment_nofollow(&path, true)?;
                wf.set_len(valid_end)
                    .map_err(|e| RelayError::Io(e.to_string()))?;
                wf.sync_all().map_err(|e| RelayError::Io(e.to_string()))?;
                total_bytes = total_bytes.saturating_add(valid_end);
            } else {
                total_bytes = total_bytes.saturating_add(file_len);
            }
        }
        self.cached_disk_bytes = total_bytes;

        pending.sort_by_key(|(_, entry)| entry.seq);
        let mut active_count = 0usize;
        for (recipient_node_id, entry) in pending {
            if self
                .acked_ids
                .contains(&(recipient_node_id, entry.envelope_id))
                || entry.expires_ns <= now_ns
                || entry.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
                || self.seen_ids.contains_key(&entry.envelope_id)
                || active_count >= MAX_MAILBOX_ENVELOPES
                || self
                    .queues
                    .get(&recipient_node_id)
                    .is_some_and(|q| q.len() >= MAX_MAILBOX_PER_RECIPIENT_V3)
            {
                continue;
            }
            self.seen_ids.insert(entry.envelope_id, entry.expires_ns);
            self.queues
                .entry(recipient_node_id)
                .or_default()
                .push(entry);
            active_count = active_count.saturating_add(1);
        }
        Ok(())
    }

    fn read_indexed_envelope(
        &self,
        file_cache: &mut std::collections::BTreeMap<i64, std::fs::File>,
        scratch: &mut Vec<u8>,
        entry: &IndexedEnvelope,
    ) -> Result<PeekedEnvelope, RelayError> {
        use std::io::{Read, Seek, SeekFrom};
        if let std::collections::btree_map::Entry::Vacant(e) = file_cache.entry(entry.day_bucket) {
            let path = self.segment_path(entry.day_bucket);
            let file = open_segment_nofollow(&path, false)?;
            e.insert(file);
        }
        let file = file_cache
            .get_mut(&entry.day_bucket)
            .ok_or_else(|| RelayError::Io("missing cached segment handle".to_owned()))?;
        file.seek(SeekFrom::Start(entry.record_offset))
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let mut len_buf = [0u8; 4];
        file.read_exact(&mut len_buf)
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let len = u32::from_le_bytes(len_buf);
        if len != entry.payload_len || len as usize > MAX_SEGMENT_RECORD_BYTES {
            return Err(RelayError::Io("segment record length mismatch".to_owned()));
        }
        let len_usize = len as usize;
        if scratch.len() < len_usize {
            scratch.resize(len_usize, 0);
        }
        file.read_exact(&mut scratch[..len_usize])
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let mut trailer = [0u8; 32];
        file.read_exact(&mut trailer)
            .map_err(|e| RelayError::Io(e.to_string()))?;
        let payload = &scratch[..len_usize];
        if !bool::from(sha256_32(payload).ct_eq(&trailer)) {
            return Err(RelayError::Io(
                "segment record integrity check failed".to_owned(),
            ));
        }
        match Self::decode_segment_record(payload, entry.format_v2) {
            Some(SegmentRecord::Deposit { seq, env })
                if seq == entry.seq
                    && env.envelope_id == entry.envelope_id
                    && validate_mailbox_envelope_fields(&env).is_ok() =>
            {
                Ok(PeekedEnvelope { seq, envelope: env })
            }
            _ => Err(RelayError::Io("segment record decode mismatch".to_owned())),
        }
    }

    /// Deposits an opaque envelope durably into the active daily `0600` segment file.
    pub fn deposit(&mut self, env: BlindMailboxEnvelope, now_ns: i64) -> Result<u64, RelayError> {
        self.purge_expired_index(now_ns);
        validate_mailbox_envelope_fields(&env)?;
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
                .is_some_and(|q| q.len() >= MAX_MAILBOX_PER_RECIPIENT_V3)
        {
            return Err(RelayError::BackpressureExceeded);
        }
        let seq = self
            .next_seq
            .checked_add(1)
            .ok_or(RelayError::BackpressureExceeded)?;
        let recipient = env.recipient_node_id;
        let envelope_id = env.envelope_id;
        let expires_ns = env.expires_ns;
        let day_bucket = now_ns.div_euclid(MAILBOX_SEGMENT_WINDOW_NS);
        let (mut file, format_v2) = self.open_or_init_active_segment(day_bucket)?;
        let (record_offset, payload_len) = Self::append_record_to_file(
            &mut file,
            &mut self.cached_disk_bytes,
            self.global_cap_bytes,
            &SegmentRecord::Deposit { seq, env },
            format_v2,
        )?;
        file.sync_all().map_err(|e| RelayError::Io(e.to_string()))?;
        self.next_seq = seq;
        self.seen_ids.insert(envelope_id, expires_ns);
        self.queues
            .entry(recipient)
            .or_default()
            .push(IndexedEnvelope {
                seq,
                envelope_id,
                expires_ns,
                day_bucket,
                record_offset,
                payload_len,
                format_v2,
            });
        Ok(seq)
    }

    /// Non-destructively peeks unexpired envelopes for `recipient_node_id` on demand from disk.
    pub fn peek(
        &mut self,
        recipient_node_id: [u8; 32],
        after_seq: u64,
        limit: usize,
        now_ns: i64,
    ) -> Vec<PeekedEnvelope> {
        self.purge_expired_index(now_ns);
        if limit == 0 {
            return Vec::new();
        }
        let max_items = limit.min(MAX_MAILBOX_PER_RECIPIENT_V3);
        let matches: Vec<IndexedEnvelope> = self
            .queues
            .get(&recipient_node_id)
            .map(|q| {
                q.iter()
                    .filter(|entry| entry.seq > after_seq && entry.expires_ns > now_ns)
                    .take(max_items)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let mut file_cache = std::collections::BTreeMap::new();
        let mut scratch = Vec::new();
        let mut out = Vec::with_capacity(matches.len());
        for entry in &matches {
            if let Ok(peeked) = self.read_indexed_envelope(&mut file_cache, &mut scratch, entry) {
                out.push(peeked);
            }
        }
        out
    }

    /// Durably records acknowledgments in a single batched `sync_all()` and removes queue entries.
    pub fn ack(
        &mut self,
        recipient_node_id: [u8; 32],
        envelope_ids: &[[u8; 16]],
        now_ns: i64,
    ) -> Result<usize, RelayError> {
        if recipient_node_id == [0u8; 32] || envelope_ids.is_empty() {
            return Ok(0);
        }
        let mut unique = std::collections::BTreeSet::new();
        let mut to_ack = Vec::new();
        for id in envelope_ids {
            if *id == [0u8; 16] || !unique.insert(*id) {
                continue;
            }
            let belongs_to_recipient = self
                .queues
                .get(&recipient_node_id)
                .is_some_and(|q| q.iter().any(|entry| entry.envelope_id == *id));
            if belongs_to_recipient {
                to_ack.push(*id);
            }
        }
        if to_ack.is_empty() {
            return Ok(0);
        }
        let day_bucket = now_ns.div_euclid(MAILBOX_SEGMENT_WINDOW_NS);
        let (mut file, format_v2) = self.open_or_init_active_segment(day_bucket)?;
        for id in &to_ack {
            let _ = Self::append_record_to_file(
                &mut file,
                &mut self.cached_disk_bytes,
                self.global_cap_bytes,
                &SegmentRecord::Ack {
                    recipient_node_id,
                    envelope_id: *id,
                },
                format_v2,
            )?;
        }
        file.sync_all().map_err(|e| RelayError::Io(e.to_string()))?;
        let mut acked = 0usize;
        if let Some(q) = self.queues.get_mut(&recipient_node_id) {
            let before = q.len();
            q.retain(|entry| !unique.contains(&entry.envelope_id));
            acked = before.saturating_sub(q.len());
        }
        if self
            .queues
            .get(&recipient_node_id)
            .is_some_and(Vec::is_empty)
        {
            self.queues.remove(&recipient_node_id);
        }
        for id in to_ack {
            self.acked_ids.insert((recipient_node_id, id));
        }
        Ok(acked)
    }

    /// Deletes segment files older than `14 d` in `O(1)` per file via `remove_file`.
    pub fn prune_expired(&mut self, now_ns: i64) -> Result<usize, RelayError> {
        let min_bucket = now_ns
            .saturating_sub(MAX_PUSH_BOX_TTL_NS)
            .div_euclid(MAILBOX_SEGMENT_WINDOW_NS);
        let mut unlinked = 0usize;
        for (bucket, path) in self.list_segment_files()? {
            if bucket < min_bucket {
                let _ = srx_sys::remove_regular_file_nofollow(&path, "mailbox-segment");
                unlinked = unlinked.saturating_add(1);
            }
        }
        self.cached_disk_bytes = self.total_disk_bytes()?;
        Ok(unlinked)
    }

    /// Returns total pending unacknowledged envelopes.
    pub fn pending_count(&self) -> usize {
        self.queues.values().map(Vec::len).sum()
    }

    /// Returns unexpired unacknowledged envelopes queued for `recipient_node_id` at `now_ns`.
    pub(crate) fn pending_for(&self, recipient_node_id: &[u8; 32], now_ns: i64) -> usize {
        self.queues.get(recipient_node_id).map_or(0, |q| {
            q.iter().filter(|entry| entry.expires_ns > now_ns).count()
        })
    }

    /// Returns cached total bytes occupied on disk by active segment files.
    pub fn disk_bytes(&self) -> u64 {
        self.cached_disk_bytes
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
            ticket_version: 2,
            cert_sha256: [0u8; 32],
            lan_url: String::new(),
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

        ticket.lan_hint = Some("https://SRX-RK1-ABCD.example".to_owned());
        ticket.relay_hint = None;
        ticket.host_sig = key.sign(&pairing_ticket_signing_bytes(&ticket)).to_bytes();
        assert!(
            session
                .accept_pairing_ticket(&ticket, 1_000_000_000)
                .is_err()
        );

        ticket.lan_hint = None;
        ticket.relay_hint = Some("https://relay.example/srx-rk1-leak".to_owned());
        ticket.host_sig = key.sign(&pairing_ticket_signing_bytes(&ticket)).to_bytes();
        assert!(
            session
                .accept_pairing_ticket(&ticket, 1_000_000_000)
                .is_err()
        );
    }

    #[test]
    fn v03_segments_chunks_peek_ack_capability_and_crash_recovery() {
        let now = 2_000_000_000_000_000_000i64;
        let rec = [0x11u8; 32];
        let snd = [0x22u8; 32];
        let dir = std::env::temp_dir().join(format!(
            "srx-mbx-v3-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // Chunks: 60 KiB net * 16 = 960 KiB max; manifest_sha256 verified.
        let payload = vec![0xABu8; MAX_WEBHOOK_CHUNK_NET_BYTES * 2 + 123];
        let (chunks, manifest) =
            split_webhook_chunks(&payload).unwrap_or_else(|e| panic!("split: {e}"));
        assert_eq!(chunks.len(), 3);
        let mut tracker = IncompleteChunkTracker::default();
        for (idx, bytes) in chunks.into_iter().enumerate() {
            let meta = WebhookChunkMeta {
                manifest_sha256: manifest,
                chunk_index: idx as u16,
                chunk_count: 3,
            };
            let res = tracker
                .push_chunk(rec, &meta, bytes, now)
                .unwrap_or_else(|e| panic!("push {idx}: {e}"));
            if idx < 2 {
                assert!(res.is_none());
            } else {
                assert_eq!(res.as_deref(), Some(payload.as_slice()));
            }
        }
        // Oversized > 960 KiB rejected.
        assert!(split_webhook_chunks(&vec![1u8; MAX_WEBHOOK_CHUNK_NET_BYTES * 16 + 1]).is_err());

        // Incomplete chunk set cap (<= 2) and 300 s expiry.
        for tag in [1u8, 2u8] {
            let meta = WebhookChunkMeta {
                manifest_sha256: [tag; 32],
                chunk_index: 0,
                chunk_count: 2,
            };
            assert!(tracker.push_chunk(rec, &meta, vec![tag; 8], now).is_ok());
        }
        let third = WebhookChunkMeta {
            manifest_sha256: [3u8; 32],
            chunk_index: 0,
            chunk_count: 2,
        };
        assert!(matches!(
            tracker.push_chunk(rec, &third, vec![3u8; 8], now),
            Err(RelayError::BackpressureExceeded)
        ));
        assert_eq!(tracker.purge_expired(now + INCOMPLETE_CHUNK_TTL_NS), 2);

        // Ingress capability token constant-time check.
        let mut mb = BlindMailbox::new();
        mb.register_ingress_token(rec, sha256_32(b"cap-secret"));
        assert!(mb.verify_ingress_token(&rec, b"cap-secret"));
        assert!(!mb.verify_ingress_token(&rec, b"wrong-secret"));

        // Segmented 0600 store: deposit, peek, crash tail truncation, reload, ack.
        let mut store = SegmentedMailboxStore::open(&dir, MAX_MAILBOX_GLOBAL_BYTES, now)
            .unwrap_or_else(|e| panic!("open store: {e}"));
        let env = BlindMailboxEnvelope::new_padded(
            [0x33u8; 16],
            rec,
            snd,
            now + 86_400 * 1_000_000_000,
            b"opaque-ciphertext",
        )
        .unwrap_or_else(|e| panic!("env: {e}"));
        let seq = store
            .deposit(env, now)
            .unwrap_or_else(|e| panic!("deposit: {e}"));
        assert_eq!(store.peek(rec, 0, 10, now).len(), 1);
        // Second peek sees the same envelope (non-destructive).
        assert_eq!(store.peek(rec, 0, 10, now).len(), 1);
        assert_eq!(store.peek(rec, seq, 10, now).len(), 0);

        // Append corrupt partial tail bytes and confirm reload truncates safely.
        let segs = store
            .list_segment_files()
            .unwrap_or_else(|e| panic!("list segs: {e}"));
        assert_eq!(segs.len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&segs[0].1)
                .unwrap_or_else(|e| panic!("meta: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        use std::io::Write;
        let mut f =
            open_segment_nofollow(&segs[0].1, true).unwrap_or_else(|e| panic!("reopen seg: {e}"));
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01])
            .unwrap_or_else(|e| panic!("append tail: {e}"));
        drop(f);

        let mut reloaded = SegmentedMailboxStore::open(&dir, MAX_MAILBOX_GLOBAL_BYTES, now)
            .unwrap_or_else(|e| panic!("reload store: {e}"));
        assert_eq!(reloaded.peek(rec, 0, 10, now).len(), 1);
        let acked = reloaded
            .ack(rec, &[[0x33u8; 16]], now)
            .unwrap_or_else(|e| panic!("ack: {e}"));
        assert_eq!(acked, 1);
        assert_eq!(reloaded.pending_count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn segment_ack_isolation_global_chunk_cap_and_symlink_rejection() {
        let now = 2_000_000_000_000_000_000i64;
        let rec_a = [0x11u8; 32];
        let rec_b = [0x22u8; 32];
        let snd = [0x33u8; 32];
        let dir = std::env::temp_dir().join(format!(
            "srx-mbx-harden-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut store = SegmentedMailboxStore::open(&dir, MAX_MAILBOX_GLOBAL_BYTES, now)
            .unwrap_or_else(|e| panic!("open: {e}"));
        let env_a = BlindMailboxEnvelope::new_padded(
            [0x44u8; 16],
            rec_a,
            snd,
            now + 86_400 * 1_000_000_000,
            b"secret-a",
        )
        .unwrap_or_else(|e| panic!("env_a: {e}"));
        let _ = store
            .deposit(env_a, now)
            .unwrap_or_else(|e| panic!("deposit: {e}"));
        let size_before = store
            .total_disk_bytes()
            .unwrap_or_else(|e| panic!("size: {e}"));

        // Recipient B cannot ack Recipient A's envelope, and nonexistent IDs write 0 bytes.
        assert_eq!(
            store
                .ack(rec_b, &[[0x44u8; 16], [0x99u8; 16]], now)
                .unwrap_or_else(|e| panic!("cross ack: {e}")),
            0
        );
        assert_eq!(
            store
                .total_disk_bytes()
                .unwrap_or_else(|e| panic!("size after: {e}")),
            size_before
        );

        // After reload, Recipient A's envelope is still pending.
        let mut reloaded = SegmentedMailboxStore::open(&dir, MAX_MAILBOX_GLOBAL_BYTES, now)
            .unwrap_or_else(|e| panic!("reload: {e}"));
        assert_eq!(reloaded.peek(rec_a, 0, 10, now).len(), 1);

        // IncompleteChunkTracker rejects zero IDs and enforces MAX_GLOBAL_INFLIGHT_CHUNK_SETS.
        let mut tracker = IncompleteChunkTracker::default();
        assert!(
            tracker
                .push_chunk(
                    [0u8; 32],
                    &WebhookChunkMeta {
                        manifest_sha256: [1u8; 32],
                        chunk_index: 0,
                        chunk_count: 2,
                    },
                    vec![1u8; 8],
                    now,
                )
                .is_err()
        );
        assert!(
            tracker
                .push_chunk(
                    rec_a,
                    &WebhookChunkMeta {
                        manifest_sha256: [0u8; 32],
                        chunk_index: 0,
                        chunk_count: 2,
                    },
                    vec![1u8; 8],
                    now,
                )
                .is_err()
        );
        for i in 0..MAX_GLOBAL_INFLIGHT_CHUNK_SETS {
            let mut recipient = [0u8; 32];
            recipient[0] = (i & 0xff) as u8;
            recipient[1] = ((i >> 8) as u8).wrapping_add(1);
            tracker
                .push_chunk(
                    recipient,
                    &WebhookChunkMeta {
                        manifest_sha256: [0x55u8; 32],
                        chunk_index: 0,
                        chunk_count: 2,
                    },
                    vec![1u8; 8],
                    now,
                )
                .unwrap_or_else(|e| panic!("chunk {i}: {e}"));
        }
        assert!(matches!(
            tracker.push_chunk(
                rec_b,
                &WebhookChunkMeta {
                    manifest_sha256: [0x66u8; 32],
                    chunk_index: 0,
                    chunk_count: 2,
                },
                vec![1u8; 8],
                now,
            ),
            Err(RelayError::BackpressureExceeded)
        ));

        #[cfg(unix)]
        {
            let seg_target = dir.join("decoy.mbx");
            let seg_link = dir.join("link.mbx");
            std::fs::write(&seg_target, b"decoy").unwrap_or_else(|e| panic!("write: {e}"));
            std::os::unix::fs::symlink(&seg_target, &seg_link)
                .unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(open_segment_nofollow(&seg_link, false).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mailbox_rejects_all_zero_ciphertext_and_corrupt_segment_replay() {
        let now = 2_000_000_000_000_000_000i64;
        let rec = [0x11u8; 32];
        let snd = [0x22u8; 32];
        let exp = now + 86_400 * 1_000_000_000;
        let zero_env = BlindMailboxEnvelope {
            envelope_id: [0x55u8; 16],
            recipient_node_id: rec,
            sender_node_id: snd,
            expires_ns: exp,
            mls_ciphertext: vec![0u8; 64],
        };
        let mut mb = BlindMailbox::new();
        assert!(mb.deposit(zero_env.clone(), now).is_err());

        let dir = std::env::temp_dir().join(format!(
            "srx-mbx-replay-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = SegmentedMailboxStore::open(&dir, MAX_MAILBOX_GLOBAL_BYTES, now)
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert!(store.deposit(zero_env.clone(), now).is_err());

        // Inject corrupt records alongside one valid record on disk and confirm reload skips bad ones.
        let valid_env =
            BlindMailboxEnvelope::new_padded([0x66u8; 16], rec, snd, exp, b"ok-payload")
                .unwrap_or_else(|e| panic!("valid_env: {e}"));
        let _ = store
            .deposit(valid_env, now)
            .unwrap_or_else(|e| panic!("deposit valid: {e}"));
        let day_bucket = now.div_euclid(MAILBOX_SEGMENT_WINDOW_NS);
        let (mut file, format_v2) = store
            .open_or_init_active_segment(day_bucket)
            .unwrap_or_else(|e| panic!("open seg: {e}"));
        let mut cached = store
            .total_disk_bytes()
            .unwrap_or_else(|e| panic!("size: {e}"));
        let bad_records = [
            SegmentRecord::Deposit {
                seq: 90,
                env: BlindMailboxEnvelope {
                    envelope_id: [0u8; 16],
                    recipient_node_id: rec,
                    sender_node_id: snd,
                    expires_ns: exp,
                    mls_ciphertext: vec![1u8; 16],
                },
            },
            SegmentRecord::Deposit {
                seq: 91,
                env: BlindMailboxEnvelope {
                    envelope_id: [0x77u8; 16],
                    recipient_node_id: rec,
                    sender_node_id: [0u8; 32],
                    expires_ns: exp,
                    mls_ciphertext: vec![1u8; 16],
                },
            },
            SegmentRecord::Deposit {
                seq: 92,
                env: BlindMailboxEnvelope {
                    envelope_id: [0x78u8; 16],
                    recipient_node_id: rec,
                    sender_node_id: snd,
                    expires_ns: exp,
                    mls_ciphertext: Vec::new(),
                },
            },
            SegmentRecord::Deposit {
                seq: 93,
                env: zero_env,
            },
            SegmentRecord::Deposit {
                seq: 0,
                env: BlindMailboxEnvelope {
                    envelope_id: [0x79u8; 16],
                    recipient_node_id: rec,
                    sender_node_id: snd,
                    expires_ns: exp,
                    mls_ciphertext: vec![1u8; 16],
                },
            },
        ];
        for bad in &bad_records {
            let _ = SegmentedMailboxStore::append_record_to_file(
                &mut file,
                &mut cached,
                MAX_MAILBOX_GLOBAL_BYTES,
                bad,
                format_v2,
            )
            .unwrap_or_else(|e| panic!("append bad: {e}"));
        }
        file.sync_all().unwrap_or_else(|e| panic!("sync: {e}"));
        drop(file);

        let mut reloaded = SegmentedMailboxStore::open(&dir, MAX_MAILBOX_GLOBAL_BYTES, now)
            .unwrap_or_else(|e| panic!("reload: {e}"));
        let peeked = reloaded.peek(rec, 0, 10, now);
        assert_eq!(peeked.len(), 1);
        assert_eq!(peeked[0].envelope.envelope_id, [0x66u8; 16]);
        assert_eq!(reloaded.next_seq, 1);
        assert_eq!(
            reloaded
                .ack([0u8; 32], &[[0x66u8; 16]], now)
                .unwrap_or_else(|e| panic!("zero rec ack: {e}")),
            0
        );
        assert_eq!(
            reloaded
                .ack(rec, &[[0u8; 16]], now)
                .unwrap_or_else(|e| panic!("zero id ack: {e}")),
            0
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
