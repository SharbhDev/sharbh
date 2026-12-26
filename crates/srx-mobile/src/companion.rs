//! Companion helpers: push-box decrypt, speculative echo, offline drafts, TV focus, and stylus.

use crate::x25519::DeviceX25519Key;
use crate::{
    DpadDirection, EncryptedPushBox, MAX_PUSH_BOX_BYTES, MobileError, MobilePluginSlotView,
    MobilePluginSnapshot, PluginApprovalPrompt, PluginApprovalSurfacePlan, PluginSummaryDto,
    PushEventKind, StylusStroke, SurfaceKind, TvSafeArea, UiSlotTree,
};
use ed25519_dalek::{Signature, VerifyingKey};
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use srx_kit::{
    AirgapSurfaceView, DEFAULT_REFRESH_MHZ, EffectIntent, FidelityProfile, GpuAdapterKind,
    HostCapabilitySnapshot, MeshBannerState, MorphPolicyEngine, MorphSliderState, PowerSource,
    ProbeHealth, ProbeHealthMap, ProximitySurfaceView, RemoteKind, ThermalLevel, TierRange,
    sanitize_lane_b_display,
};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    EgressTier, IdempotencyKey, MAX_PUSH_BOX_TTL_NS, PUSH_V2_AEAD_INFO, PUSH_V2_SALT_DOMAIN,
    clear_event_signing_bytes_v2, push_box_aad, push_box_signing_bytes,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Hard upper bound for queued offline drafts per session.
pub const MAX_OFFLINE_DRAFTS: usize = 1_024;
/// Maximum byte length of one offline draft body (`64 KiB`).
pub const MAX_DRAFT_BODY_BYTES: usize = 64 * 1024;
/// Maximum total draft bytes stored in [`OfflineDraftQueue`] (`4 MiB`).
pub const MAX_TOTAL_DRAFT_BYTES: usize = 4 * 1024 * 1024;
/// Maximum encrypted `SRXD` draft store blob accepted by [`OfflineDraftQueue::open_encrypted_drafts`].
pub const MAX_ENCRYPTED_DRAFT_STORE_BYTES: usize = MAX_TOTAL_DRAFT_BYTES + 256 * 1024;
/// Maximum tracked idempotency keys inside [`OfflineDraftQueue`].
pub const MAX_DRAFT_KEYS: usize = 4_096;
/// Maximum push-box IDs stored for replay checks in [`PushBoxDecryptor`].
pub const MAX_SEEN_PUSH_BOXES: usize = 4_096;
/// Maximum confirmed echo bytes stored in [`PredictiveTerminalState`].
pub const MAX_PREDICTIVE_CONFIRMED_BYTES: usize = 64 * 1024;
/// Maximum speculative echo bytes stored in [`PredictiveTerminalState`].
pub const MAX_PREDICTIVE_SPECULATIVE_BYTES: usize = 4 * 1024;
/// Maximum queued stylus strokes inside [`StylusQueue`].
pub const MAX_STYLUS_STROKES: usize = 4_096;
/// Maximum sample points accepted in one [`StylusStroke`].
pub const MAX_STYLUS_POINTS_PER_STROKE: usize = 4_096;
/// Maximum byte length accepted for a [`StylusStroke::doc_ref`].
pub const MAX_STYLUS_DOC_REF_BYTES: usize = 256;
/// Maximum plugin summaries retained inside [`MobilePluginState`].
pub const MAX_MOBILE_PLUGINS: usize = 64;
/// Maximum validated plugin UI slots retained inside [`MobilePluginState`].
pub const MAX_MOBILE_PLUGIN_SLOTS: usize = 32;
/// Maximum sanitized plain-text lines retained per [`MobilePluginSlotView`].
pub const MAX_MOBILE_SLOT_LINES: usize = 32;
/// Maximum compute-mesh peer badges retained inside [`MobilePostureState`].
pub const MAX_MOBILE_MESH_PEERS: usize = 32;

const DRAFT_STORE_MAGIC: &[u8; 4] = b"SRXD";
const DRAFT_STORE_VERSION: u8 = 1;
const DRAFT_STORE_INFO: &[u8] = b"srx.draft.v1";
const DRAFT_STORE_HEADER_LEN: usize = 4 + 1 + 16 + 12;

struct KeyLen(usize);

impl KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Decrypts `<= 2,600 B` E2E push boxes and tracks signed `Clear` dismissals (`VER-SURF-56`).
#[derive(Debug, Default)]
pub struct PushBoxDecryptor {
    dismissed_boxes: BTreeMap<[u8; 16], i64>,
    seen_boxes: BTreeMap<[u8; 16], i64>,
}

impl PushBoxDecryptor {
    /// Creates a push-box decryptor.
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_expired(&mut self, now_ns: i64) {
        self.seen_boxes.retain(|_, exp| *exp > now_ns);
        self.dismissed_boxes.retain(|_, exp| *exp > now_ns);
    }

    fn check_seen_capacity(&self, box_id: &[u8; 16]) -> Result<(), MobileError> {
        if !self.seen_boxes.contains_key(box_id) && self.seen_boxes.len() >= MAX_SEEN_PUSH_BOXES {
            return Err(MobileError::Codec("push replay table full".to_owned()));
        }
        Ok(())
    }

    fn check_dismissed_capacity(&self, box_id: &[u8; 16]) -> Result<(), MobileError> {
        if !self.dismissed_boxes.contains_key(box_id)
            && self.dismissed_boxes.len() >= MAX_SEEN_PUSH_BOXES
        {
            return Err(MobileError::Codec("push dismiss table full".to_owned()));
        }
        Ok(())
    }

    fn decode_plaintext(plain: &[u8]) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        let Some((&kind_byte, payload)) = plain.split_first() else {
            return Err(MobileError::Codec("empty push box plaintext".to_owned()));
        };
        let kind = match kind_byte {
            1 => PushEventKind::Permission,
            2 => PushEventKind::Form,
            3 => PushEventKind::Turn,
            4 => PushEventKind::Plugin,
            5 => PushEventKind::Clear,
            6 => PushEventKind::IdentitySync,
            _ => return Err(MobileError::Codec("unknown PushEventKind".to_owned())),
        };
        Ok((kind, payload.to_vec()))
    }

    /// Decodes and validates a `PushEventKind::IdentitySync` (`6`) wakeup pointer payload.
    pub fn decode_identity_sync_wakeup(payload: &[u8]) -> Result<String, MobileError> {
        const MAX_WAKEUP_BYTES: usize = 512;
        if payload.is_empty() {
            return Err(MobileError::Codec(
                "identity sync wakeup payload is empty".to_owned(),
            ));
        }
        if payload.len() > MAX_WAKEUP_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: payload.len(),
            });
        }
        let text = std::str::from_utf8(payload)
            .map_err(|_| MobileError::Codec("identity sync wakeup must be UTF-8".to_owned()))?;
        if text.contains("SRX-RK1-") {
            return Err(MobileError::Codec(
                "identity sync wakeup must not contain recovery kit secret".to_owned(),
            ));
        }
        if text
            .chars()
            .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec(
                "identity sync wakeup contains unsafe control characters".to_owned(),
            ));
        }
        Ok(text.to_owned())
    }

    /// Decodes and validates a `PushEventKind::Plugin` (`4`) approval card payload (`FF-169`).
    pub fn decode_plugin_approval_payload(
        payload: &[u8],
    ) -> Result<srx_proto::PluginPushApprovalCard, MobileError> {
        if payload.len() > srx_proto::MAX_PLUGIN_PUSH_PAYLOAD_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: payload.len(),
            });
        }
        srx_proto::decode_plugin_push_payload(payload)
            .map_err(|e| MobileError::Codec(e.to_string()))
    }

    /// Verifies sender and device binding, TTL, replay uniqueness, and signature before decryption.
    pub fn decrypt_verified(
        &mut self,
        push_box: &EncryptedPushBox,
        aead_key: &[u8; 32],
        expected_sender_node_id: &[u8; 32],
        expected_device_id: [u8; 16],
        now_ns: i64,
    ) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        self.prune_expired(now_ns);
        if &push_box.sender_node_id != expected_sender_node_id
            || push_box.device_id != expected_device_id
        {
            return Err(MobileError::InvalidSignature);
        }
        if push_box.expires_ns <= now_ns
            || push_box.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }
        if self.seen_boxes.contains_key(&push_box.box_id)
            || self.dismissed_boxes.contains_key(&push_box.box_id)
        {
            return Err(MobileError::NonceReplayed);
        }
        self.check_seen_capacity(&push_box.box_id)?;
        let out = self.decrypt(push_box, aead_key)?;
        self.seen_boxes.insert(push_box.box_id, push_box.expires_ns);
        Ok(out)
    }

    /// Verifies signature and decrypts one legacy `v1` [`EncryptedPushBox`] (`ChaCha20-Poly1305`).
    /// Legacy `v1` `PushEventKind::Clear` is self-referencing and dismisses `push_box.box_id`.
    pub fn decrypt(
        &mut self,
        push_box: &EncryptedPushBox,
        aead_key: &[u8; 32],
    ) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        if push_box.version != 1
            || push_box.sender_ephemeral_x25519 != [0u8; 32]
            || push_box.sender_node_id == [0u8; 32]
            || push_box.device_id == [0u8; 16]
            || aead_key == &[0u8; 32]
            || push_box.box_id == [0u8; 16]
            || push_box.nonce == [0u8; 12]
        {
            return Err(MobileError::InvalidSignature);
        }
        if self.dismissed_boxes.contains_key(&push_box.box_id) {
            return Err(MobileError::NonceReplayed);
        }
        let encoded =
            postcard::to_allocvec(push_box).map_err(|e| MobileError::Codec(e.to_string()))?;
        if encoded.len() > MAX_PUSH_BOX_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: encoded.len(),
            });
        }

        let aad = push_box_aad(push_box);
        let signed = push_box_signing_bytes(push_box);

        let pk = VerifyingKey::from_bytes(&push_box.sender_node_id)
            .map_err(|_| MobileError::InvalidSignature)?;
        let sig = Signature::from_bytes(&push_box.ed25519_sig);
        pk.verify_strict(&signed, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key)
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(push_box.ciphertext.clone());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(push_box.nonce),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| MobileError::InvalidSignature)?;

        let (kind, out_payload) = Self::decode_plaintext(plain)?;
        if kind == PushEventKind::Clear {
            self.check_dismissed_capacity(&push_box.box_id)?;
            self.dismissed_boxes
                .entry(push_box.box_id)
                .and_modify(|e| *e = (*e).max(push_box.expires_ns))
                .or_insert(push_box.expires_ns);
        }
        Ok((kind, out_payload))
    }

    /// Verifies and decrypts one `v2` X25519 + HKDF-SHA256 [`EncryptedPushBox`].
    pub fn decrypt_x25519(
        &mut self,
        push_box: &EncryptedPushBox,
        device_key: &dyn DeviceX25519Key,
        expected_sender_node_id: &[u8; 32],
        expected_device_id: [u8; 16],
        now_ns: i64,
    ) -> Result<(PushEventKind, Vec<u8>), MobileError> {
        if push_box.version != 2
            || push_box.sender_ephemeral_x25519 == [0u8; 32]
            || push_box.sender_node_id == [0u8; 32]
            || push_box.device_id == [0u8; 16]
            || push_box.box_id == [0u8; 16]
            || push_box.nonce == [0u8; 12]
        {
            return Err(MobileError::InvalidSignature);
        }
        let encoded =
            postcard::to_allocvec(push_box).map_err(|e| MobileError::Codec(e.to_string()))?;
        if encoded.len() > MAX_PUSH_BOX_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: encoded.len(),
            });
        }
        if &push_box.sender_node_id != expected_sender_node_id
            || push_box.device_id != expected_device_id
        {
            return Err(MobileError::InvalidSignature);
        }
        if push_box.expires_ns <= now_ns
            || push_box.expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS
        {
            return Err(MobileError::PairingExpired);
        }

        self.prune_expired(now_ns);
        if self.seen_boxes.contains_key(&push_box.box_id)
            || self.dismissed_boxes.contains_key(&push_box.box_id)
        {
            return Err(MobileError::NonceReplayed);
        }
        self.check_seen_capacity(&push_box.box_id)?;

        let aad = push_box_aad(push_box);
        let signed = push_box_signing_bytes(push_box);
        let pk = VerifyingKey::from_bytes(&push_box.sender_node_id)
            .map_err(|_| MobileError::InvalidSignature)?;
        let sig = Signature::from_bytes(&push_box.ed25519_sig);
        pk.verify_strict(&signed, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;

        let shared_secret = device_key.agree_x25519(&push_box.sender_ephemeral_x25519)?;
        let mut salt_input = Zeroizing::new(Vec::with_capacity(
            PUSH_V2_SALT_DOMAIN.len() + 32 + 16 + 32 + 16 + 12,
        ));
        salt_input.extend_from_slice(PUSH_V2_SALT_DOMAIN);
        salt_input.extend_from_slice(&push_box.sender_node_id);
        salt_input.extend_from_slice(&push_box.device_id);
        salt_input.extend_from_slice(&push_box.sender_ephemeral_x25519);
        salt_input.extend_from_slice(&push_box.box_id);
        salt_input.extend_from_slice(&push_box.nonce);

        let salt = Salt::new(HKDF_SHA256, salt_input.as_slice());
        let prk = salt.extract(shared_secret.as_ref());
        let mut aead_key = Zeroizing::new([0u8; 32]);
        let okm = prk
            .expand(&[PUSH_V2_AEAD_INFO], KeyLen(32))
            .map_err(|_| MobileError::InvalidSignature)?;
        okm.fill(aead_key.as_mut())
            .map_err(|_| MobileError::InvalidSignature)?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, aead_key.as_ref())
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(push_box.ciphertext.clone());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(push_box.nonce),
                Aad::from(&aad),
                &mut buf,
            )
            .map_err(|_| MobileError::InvalidSignature)?;

        let (kind, out_payload) = Self::decode_plaintext(plain)?;
        if kind == PushEventKind::Clear {
            let target_box_id: [u8; 16] = out_payload
                .as_slice()
                .try_into()
                .map_err(|_| MobileError::Codec("clear payload must be 16 bytes".to_owned()))?;
            if target_box_id == [0u8; 16] {
                return Err(MobileError::InvalidSignature);
            }
            self.check_dismissed_capacity(&target_box_id)?;
            self.dismissed_boxes
                .entry(target_box_id)
                .and_modify(|e| *e = (*e).max(push_box.expires_ns))
                .or_insert(push_box.expires_ns);
        }
        self.seen_boxes.insert(push_box.box_id, push_box.expires_ns);
        Ok((kind, out_payload))
    }

    /// Applies a `v2` signed `Clear` event bound to sender and expiry.
    pub fn apply_signed_clear(
        &mut self,
        box_id: [u8; 16],
        sender_node_id: &[u8; 32],
        expected_sender_node_id: &[u8; 32],
        expires_ns: i64,
        sender_sig: &[u8; 64],
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if box_id == [0u8; 16]
            || sender_node_id == &[0u8; 32]
            || sender_node_id != expected_sender_node_id
        {
            return Err(MobileError::InvalidSignature);
        }
        if expires_ns <= now_ns || expires_ns.saturating_sub(now_ns) > MAX_PUSH_BOX_TTL_NS {
            return Err(MobileError::PairingExpired);
        }
        let pk =
            VerifyingKey::from_bytes(sender_node_id).map_err(|_| MobileError::InvalidSignature)?;
        let sig = Signature::from_bytes(sender_sig);
        let msg = clear_event_signing_bytes_v2(&box_id, sender_node_id, expires_ns);
        pk.verify_strict(&msg, &sig)
            .map_err(|_| MobileError::InvalidSignature)?;
        self.prune_expired(now_ns);
        self.check_dismissed_capacity(&box_id)?;
        self.dismissed_boxes
            .entry(box_id)
            .and_modify(|e| *e = (*e).max(expires_ns))
            .or_insert(expires_ns);
        Ok(())
    }

    /// Clears all replay and dismissal state on suspension or logout.
    pub fn clear_sensitive(&mut self) {
        self.seen_boxes.clear();
        self.dismissed_boxes.clear();
    }

    /// Returns `true` when a signed `Clear` event dismissed `box_id`.
    pub fn is_dismissed(&self, box_id: &[u8; 16]) -> bool {
        self.dismissed_boxes.contains_key(box_id)
    }
}

/// Predictive terminal echo buffer with sticky modifier latches (`VER-SURF-56`).
#[derive(Clone, Debug, Default)]
pub struct PredictiveTerminalState {
    pub confirmed: String,
    pub speculative: String,
    pub echo_suppressed: bool,
    pub ctrl_latched: bool,
    pub alt_latched: bool,
    pub meta_latched: bool,
}

impl Drop for PredictiveTerminalState {
    fn drop(&mut self) {
        self.confirmed.zeroize();
        self.speculative.zeroize();
    }
}

impl PredictiveTerminalState {
    /// Appends speculative echo bytes up to [`MAX_PREDICTIVE_SPECULATIVE_BYTES`].
    pub fn push_speculative(&mut self, text: &str) {
        if self.echo_suppressed {
            return;
        }
        let remaining = MAX_PREDICTIVE_SPECULATIVE_BYTES.saturating_sub(self.speculative.len());
        if remaining == 0 {
            return;
        }
        let mut end = remaining.min(text.len());
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        self.speculative.push_str(&text[..end]);
    }

    /// Reconciles daemon echo bytes. Keeps the speculative suffix on match and limits history.
    pub fn reconcile_daemon_echo(&mut self, daemon_text: &str) -> bool {
        let append_slice = if daemon_text.len() > MAX_PREDICTIVE_CONFIRMED_BYTES {
            self.confirmed.clear();
            let mut start = daemon_text.len() - MAX_PREDICTIVE_CONFIRMED_BYTES;
            while start < daemon_text.len() && !daemon_text.is_char_boundary(start) {
                start += 1;
            }
            &daemon_text[start..]
        } else {
            daemon_text
        };
        self.confirmed.push_str(append_slice);
        if self.confirmed.len() > MAX_PREDICTIVE_CONFIRMED_BYTES {
            let mut cut = self.confirmed.len() - MAX_PREDICTIVE_CONFIRMED_BYTES;
            while cut < self.confirmed.len() && !self.confirmed.is_char_boundary(cut) {
                cut += 1;
            }
            self.confirmed.drain(..cut);
        }
        if let Some(rest) = self.speculative.strip_prefix(daemon_text) {
            let remaining = rest.to_owned();
            self.speculative.zeroize();
            self.speculative = remaining;
            true
        } else {
            self.speculative.zeroize();
            self.speculative.clear();
            false
        }
    }

    /// Consumes sticky modifier latches after the caller emits one chord.
    pub fn consume_latches(&mut self) -> (bool, bool, bool) {
        let out = (self.ctrl_latched, self.alt_latched, self.meta_latched);
        self.ctrl_latched = false;
        self.alt_latched = false;
        self.meta_latched = false;
        out
    }
}

/// One queued offline outbound draft.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OfflineDraft {
    pub idempotency_key: IdempotencyKey,
    pub body: String,
    pub requires_approval: bool,
    #[serde(default)]
    pub target_vault_id: Option<[u8; 32]>,
    #[serde(default)]
    pub target_rel_path: Option<String>,
    #[serde(default)]
    pub capture_utc_date: Option<String>,
}

impl Drop for OfflineDraft {
    fn drop(&mut self) {
        self.body.zeroize();
        if let Some(p) = self.target_rel_path.as_mut() {
            p.zeroize();
        }
        if let Some(d) = self.capture_utc_date.as_mut() {
            d.zeroize();
        }
    }
}

fn strip_obfuscation(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let mut scan = chars.clone();
                    let _ = scan.next();
                    let mut matched = false;
                    for c in scan.by_ref() {
                        if ('\x30'..='\x3f').contains(&c) || ('\x20'..='\x2f').contains(&c) {
                            continue;
                        }
                        if ('\x40'..='\x7e').contains(&c) {
                            matched = true;
                        }
                        break;
                    }
                    if matched {
                        chars = scan;
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let mut scan = chars.clone();
                    let _ = scan.next();
                    let mut prev_esc = false;
                    let mut terminated = false;
                    for c in scan.by_ref() {
                        if c == '\x07' || c == '\u{009C}' || (prev_esc && c == '\\') {
                            terminated = true;
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                    if terminated {
                        chars = scan;
                    }
                }
                _ => {}
            }
            continue;
        }
        if ('\u{0080}'..='\u{009F}').contains(&ch)
            || ('\u{200B}'..='\u{200F}').contains(&ch)
            || ('\u{202A}'..='\u{202E}').contains(&ch)
            || ('\u{2060}'..='\u{206F}').contains(&ch)
            || ('\u{FE00}'..='\u{FE0F}').contains(&ch)
            || ('\u{E0000}'..='\u{E007F}').contains(&ch)
            || matches!(ch, '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{FEFF}' | '\0')
            || ((ch.is_control() || ch.is_whitespace()) && !matches!(ch, ' ' | '\t' | '\n'))
        {
            continue;
        }
        out.push(ch);
    }
    out
}

fn draft_payload_digest(body: &str, requires_approval: bool) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.draft-key.v1");
    hasher.update([u8::from(requires_approval)]);
    hasher.update((body.len() as u64).to_le_bytes());
    hasher.update(body.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Idempotent FIFO queue for offline drafts with secret checks (`VER-SURF-56`).
#[derive(Debug, Default)]
pub struct OfflineDraftQueue {
    queue: VecDeque<OfflineDraft>,
    total_bytes: usize,
    seen_keys: BTreeMap<[u8; 16], [u8; 32]>,
    replayed_keys: BTreeSet<[u8; 16]>,
    secrets: LinearSecretMatcher,
}

impl Drop for OfflineDraftQueue {
    fn drop(&mut self) {
        self.clear();
    }
}

impl OfflineDraftQueue {
    /// Creates an empty draft queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of queued offline drafts.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` when no offline drafts are queued.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Checks raw and stripped draft text for secrets, then enqueues the draft (`K-INV-12`).
    pub fn enqueue(
        &mut self,
        idempotency_key: IdempotencyKey,
        body: impl Into<String>,
        requires_approval: bool,
    ) -> Result<usize, MobileError> {
        let mut body = body.into();
        if idempotency_key.0 == [0u8; 16] {
            body.zeroize();
            return Err(MobileError::InvalidSignature);
        }
        if body.len() > MAX_DRAFT_BODY_BYTES {
            let bytes = body.len();
            body.zeroize();
            return Err(MobileError::DraftTooLarge {
                bytes,
                max_bytes: MAX_DRAFT_BODY_BYTES,
            });
        }
        let mut stripped = strip_obfuscation(&body);
        let has_secret = matches!(
            self.secrets.scan(body.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || matches!(
            self.secrets.scan(stripped.as_bytes()),
            ScrubStatus::SecretFound { .. }
        );
        stripped.zeroize();
        if has_secret {
            body.zeroize();
            return Err(MobileError::SecretBlocked);
        }
        let digest = draft_payload_digest(&body, requires_approval);
        if let Some(prev) = self.seen_keys.get(&idempotency_key.0) {
            body.zeroize();
            if bool::from(prev.ct_eq(&digest)) {
                return Ok(self.queue.len());
            }
            return Err(MobileError::NonceReplayed);
        }
        if self.queue.len() >= MAX_OFFLINE_DRAFTS || self.seen_keys.len() >= MAX_DRAFT_KEYS {
            body.zeroize();
            return Err(MobileError::Codec("offline draft queue full".to_owned()));
        }
        if self.total_bytes.saturating_add(body.len()) > MAX_TOTAL_DRAFT_BYTES {
            body.zeroize();
            return Err(MobileError::Codec(
                "offline draft byte cap reached".to_owned(),
            ));
        }
        self.seen_keys.insert(idempotency_key.0, digest);
        self.total_bytes = self.total_bytes.saturating_add(body.len());
        self.queue.push_back(OfflineDraft {
            idempotency_key,
            body,
            requires_approval,
            target_vault_id: None,
            target_rel_path: None,
            capture_utc_date: None,
        });
        Ok(self.queue.len())
    }

    /// Validates an optional vault target path, scrubs secrets, and enqueues an outliner draft.
    pub fn enqueue_outliner(
        &mut self,
        idempotency_key: IdempotencyKey,
        body: impl Into<String>,
        requires_approval: bool,
        target_vault_id: Option<[u8; 32]>,
        target_rel_path: Option<String>,
        capture_utc_date: Option<String>,
    ) -> Result<usize, MobileError> {
        if let Some(rel) = target_rel_path.as_deref()
            && !srx_policy::is_safe_vault_rel_path(rel)
        {
            return Err(MobileError::Codec(format!(
                "unsafe vault target path: {rel}"
            )));
        }
        let count = self.enqueue(idempotency_key, body, requires_approval)?;
        if let Some(back) = self.queue.back_mut()
            && back.idempotency_key == idempotency_key
        {
            back.target_vault_id = target_vault_id;
            back.target_rel_path = target_rel_path;
            back.capture_utc_date = capture_utc_date;
        }
        Ok(count)
    }

    /// Replays queued drafts once in FIFO order. Does not auto-approve mutations.
    pub fn replay_once(&mut self) -> Vec<OfflineDraft> {
        let mut out = Vec::new();
        while self.replayed_keys.len() < MAX_DRAFT_KEYS {
            let Some(draft) = self.queue.pop_front() else {
                break;
            };
            self.total_bytes = self.total_bytes.saturating_sub(draft.body.len());
            if self.replayed_keys.insert(draft.idempotency_key.0) {
                out.push(draft);
            }
        }
        out
    }

    /// Encrypts queued drafts with HKDF-SHA256 and ChaCha20-Poly1305 (`SRXD` format).
    pub fn seal_encrypted_drafts(&self, key_material: &[u8; 32]) -> Result<Vec<u8>, MobileError> {
        if key_material == &[0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        let rng = SystemRandom::new();
        let mut salt_bytes = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut salt_bytes)
            .map_err(|_| MobileError::InvalidSignature)?;
        rng.fill(&mut nonce_bytes)
            .map_err(|_| MobileError::InvalidSignature)?;

        let salt = Salt::new(HKDF_SHA256, &salt_bytes);
        let prk = salt.extract(key_material);
        let mut subkey = Zeroizing::new([0u8; 32]);
        prk.expand(&[DRAFT_STORE_INFO], KeyLen(32))
            .map_err(|_| MobileError::InvalidSignature)?
            .fill(subkey.as_mut())
            .map_err(|_| MobileError::InvalidSignature)?;

        let drafts: Vec<&OfflineDraft> = self.queue.iter().collect();
        let mut plaintext = Zeroizing::new(
            postcard::to_allocvec(&drafts).map_err(|e| MobileError::Codec(e.to_string()))?,
        );

        let mut header = [0u8; DRAFT_STORE_HEADER_LEN];
        header[0..4].copy_from_slice(DRAFT_STORE_MAGIC);
        header[4] = DRAFT_STORE_VERSION;
        header[5..21].copy_from_slice(&salt_bytes);
        header[21..33].copy_from_slice(&nonce_bytes);

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, subkey.as_ref())
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&header),
            &mut *plaintext,
        )
        .map_err(|_| MobileError::InvalidSignature)?;

        let mut out = Vec::with_capacity(DRAFT_STORE_HEADER_LEN + plaintext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&plaintext);
        Ok(out)
    }

    /// Decrypts `SRXD` draft storage, re-scans every draft for secrets, and preserves approval flags.
    pub fn open_encrypted_drafts(
        &mut self,
        blob: &[u8],
        key_material: &[u8; 32],
    ) -> Result<usize, MobileError> {
        if key_material == &[0u8; 32] {
            return Err(MobileError::InvalidSignature);
        }
        if blob.len() > MAX_ENCRYPTED_DRAFT_STORE_BYTES {
            return Err(MobileError::Codec(
                "draft store exceeds size cap".to_owned(),
            ));
        }
        if blob.len() < DRAFT_STORE_HEADER_LEN + 16 {
            return Err(MobileError::Codec("draft store too short".to_owned()));
        }
        let header = &blob[..DRAFT_STORE_HEADER_LEN];
        if &header[0..4] != DRAFT_STORE_MAGIC || header[4] != DRAFT_STORE_VERSION {
            return Err(MobileError::Codec("invalid draft store header".to_owned()));
        }
        let salt_bytes = &header[5..21];
        let nonce_bytes: [u8; 12] = header[21..33]
            .try_into()
            .map_err(|_| MobileError::Codec("invalid draft store nonce".to_owned()))?;

        let salt = Salt::new(HKDF_SHA256, salt_bytes);
        let prk = salt.extract(key_material);
        let mut subkey = Zeroizing::new([0u8; 32]);
        prk.expand(&[DRAFT_STORE_INFO], KeyLen(32))
            .map_err(|_| MobileError::InvalidSignature)?
            .fill(subkey.as_mut())
            .map_err(|_| MobileError::InvalidSignature)?;

        let unbound = UnboundKey::new(&CHACHA20_POLY1305, subkey.as_ref())
            .map_err(|_| MobileError::InvalidSignature)?;
        let key = LessSafeKey::new(unbound);
        let mut buf = Zeroizing::new(blob[DRAFT_STORE_HEADER_LEN..].to_vec());
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(header),
                &mut buf,
            )
            .map_err(|_| MobileError::InvalidSignature)?;

        let (drafts, rest): (Vec<OfflineDraft>, &[u8]) =
            postcard::take_from_bytes(plain).map_err(|e| MobileError::Codec(e.to_string()))?;
        if !rest.is_empty() {
            return Err(MobileError::Codec(
                "trailing bytes in draft store".to_owned(),
            ));
        }

        // Validate every draft atomically before mutating self.
        let mut pending_keys = self.seen_keys.clone();
        let mut pending_queue_len = self.queue.len();
        let mut pending_total_bytes = self.total_bytes;
        for draft in &drafts {
            if draft.idempotency_key.0 == [0u8; 16] {
                return Err(MobileError::InvalidSignature);
            }
            if self.replayed_keys.contains(&draft.idempotency_key.0) {
                return Err(MobileError::NonceReplayed);
            }
            if draft.body.len() > MAX_DRAFT_BODY_BYTES {
                return Err(MobileError::DraftTooLarge {
                    bytes: draft.body.len(),
                    max_bytes: MAX_DRAFT_BODY_BYTES,
                });
            }
            let mut stripped = strip_obfuscation(&draft.body);
            let has_secret = matches!(
                self.secrets.scan(draft.body.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) || matches!(
                self.secrets.scan(stripped.as_bytes()),
                ScrubStatus::SecretFound { .. }
            );
            stripped.zeroize();
            if has_secret {
                return Err(MobileError::SecretBlocked);
            }
            let digest = draft_payload_digest(&draft.body, draft.requires_approval);
            if let Some(prev) = pending_keys.get(&draft.idempotency_key.0) {
                if !bool::from(prev.ct_eq(&digest)) {
                    return Err(MobileError::NonceReplayed);
                }
                continue;
            }
            if pending_queue_len >= MAX_OFFLINE_DRAFTS || pending_keys.len() >= MAX_DRAFT_KEYS {
                return Err(MobileError::Codec("offline draft queue full".to_owned()));
            }
            if pending_total_bytes.saturating_add(draft.body.len()) > MAX_TOTAL_DRAFT_BYTES {
                return Err(MobileError::Codec(
                    "offline draft byte cap reached".to_owned(),
                ));
            }
            pending_keys.insert(draft.idempotency_key.0, digest);
            pending_queue_len = pending_queue_len.saturating_add(1);
            pending_total_bytes = pending_total_bytes.saturating_add(draft.body.len());
        }

        let mut count = self.queue.len();
        for mut draft in drafts {
            let key = draft.idempotency_key;
            let body = std::mem::take(&mut draft.body);
            let req = draft.requires_approval;
            count = self.enqueue(key, body, req)?;
        }
        Ok(count)
    }

    /// Clears queued draft text on memory pressure or suspension.
    pub fn clear(&mut self) {
        self.queue.clear();
        self.total_bytes = 0;
    }
}

/// Offline queue for tablet stylus strokes. Deduplicates entries by `stroke_id` (`VER-SURF-14`).
#[derive(Debug, Default)]
pub struct StylusQueue {
    strokes: Vec<StylusStroke>,
    seen_ids: BTreeSet<u64>,
}

impl StylusQueue {
    /// Creates an empty stylus stroke queue.
    pub fn new() -> Self {
        Self::default()
    }

    /// Buffers one stroke if `stroke_id` is new and the queue stays within [`MAX_STYLUS_STROKES`].
    pub fn push(&mut self, stroke: StylusStroke) -> bool {
        if stroke.points.is_empty() || stroke.points.len() > MAX_STYLUS_POINTS_PER_STROKE {
            return false;
        }
        if self.strokes.len() >= MAX_STYLUS_STROKES {
            return false;
        }
        if !self.seen_ids.contains(&stroke.stroke_id)
            && self.seen_ids.len() >= MAX_STYLUS_STROKES * 4
        {
            return false;
        }
        if !self.seen_ids.insert(stroke.stroke_id) {
            return false;
        }
        self.strokes.push(stroke);
        true
    }

    /// Checks stroke metadata, point bounds, finite coordinates, and queue capacity before push.
    pub fn push_validated(&mut self, stroke: StylusStroke) -> Result<bool, MobileError> {
        if stroke.doc_ref.trim().is_empty()
            || stroke.doc_ref.len() > MAX_STYLUS_DOC_REF_BYTES
            || stroke.doc_ref.contains("..")
            || stroke.doc_ref.contains('\\')
            || stroke
                .doc_ref
                .chars()
                .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec(
                "stylus doc_ref is empty, oversized, or unsafe".to_owned(),
            ));
        }
        if stroke.points.is_empty() || stroke.points.len() > MAX_STYLUS_POINTS_PER_STROKE {
            return Err(MobileError::Codec(format!(
                "stylus stroke point count {} out of bounds (1..={MAX_STYLUS_POINTS_PER_STROKE})",
                stroke.points.len()
            )));
        }
        for pt in &stroke.points {
            if !pt.x_px.is_finite()
                || !pt.y_px.is_finite()
                || !pt.pressure.is_finite()
                || !(0.0..=1.0).contains(&pt.pressure)
                || !pt.tilt_x_deg.is_finite()
                || !pt.tilt_y_deg.is_finite()
                || pt.timestamp_ns < 0
            {
                return Err(MobileError::Codec(
                    "stylus point contains invalid coordinate, pressure, or timestamp".to_owned(),
                ));
            }
        }
        if self.strokes.len() >= MAX_STYLUS_STROKES {
            return Err(MobileError::Codec("stylus queue full".to_owned()));
        }
        Ok(self.push(stroke))
    }

    /// Drains all buffered strokes for handoff sync.
    pub fn drain(&mut self) -> Vec<StylusStroke> {
        std::mem::take(&mut self.strokes)
    }
}

/// Controller for TV D-pad focus and overscan safe areas (`VER-SURF-15`).
#[derive(Clone, Debug)]
pub struct TvFocusController {
    pub safe_area: TvSafeArea,
    pub cols: u8,
    pub rows: u8,
    pub focus_col: u8,
    pub focus_row: u8,
    row_memory: BTreeMap<u8, u8>,
}

impl TvFocusController {
    /// Creates a TV controller with an overscan margin clamped to `5..=25%` (`INV-SURF-11`).
    pub fn new(mut safe_area: TvSafeArea, cols: u8, rows: u8) -> Self {
        safe_area.overscan_margin_pct = safe_area.overscan_margin_pct.clamp(5, 25);
        Self {
            safe_area,
            cols: cols.max(1),
            rows: rows.max(1),
            focus_col: 0,
            focus_row: 0,
            row_memory: BTreeMap::new(),
        }
    }

    /// Returns the last focused column remembered for `row`, if any.
    #[must_use]
    pub fn last_col_for_row(&self, row: u8) -> Option<u8> {
        self.row_memory.get(&row).copied()
    }

    /// Clears all remembered per-row column positions.
    pub fn clear_row_memory(&mut self) {
        self.row_memory.clear();
    }

    /// Moves focus along rail rows while remembering and restoring each row's last column.
    pub fn step_rail(&mut self, dir: DpadDirection) -> Result<u64, MobileError> {
        let max_col = self.cols.saturating_sub(1);
        let max_row = self.rows.saturating_sub(1);
        match dir {
            DpadDirection::Left => {
                self.focus_col = self.focus_col.saturating_sub(1);
                self.row_memory.insert(self.focus_row, self.focus_col);
            }
            DpadDirection::Right => {
                self.focus_col = self.focus_col.saturating_add(1).min(max_col);
                self.row_memory.insert(self.focus_row, self.focus_col);
            }
            DpadDirection::Up => {
                self.row_memory.insert(self.focus_row, self.focus_col);
                self.focus_row = self.focus_row.saturating_sub(1);
                self.focus_col = self
                    .row_memory
                    .get(&self.focus_row)
                    .copied()
                    .unwrap_or(self.focus_col)
                    .min(max_col);
            }
            DpadDirection::Down => {
                self.row_memory.insert(self.focus_row, self.focus_col);
                self.focus_row = self.focus_row.saturating_add(1).min(max_row);
                self.focus_col = self
                    .row_memory
                    .get(&self.focus_row)
                    .copied()
                    .unwrap_or(self.focus_col)
                    .min(max_col);
            }
            DpadDirection::Select | DpadDirection::Back => {
                self.row_memory.insert(self.focus_row, self.focus_col);
            }
        }
        let _ = max_row;
        Ok(u64::from(self.focus_row) * u64::from(self.cols) + u64::from(self.focus_col))
    }

    /// Moves focus from a D-pad input and clamps it inside the grid bounds.
    pub fn step(&mut self, dir: DpadDirection) -> Result<u64, MobileError> {
        match dir {
            DpadDirection::Left => self.focus_col = self.focus_col.saturating_sub(1),
            DpadDirection::Right => {
                self.focus_col = self
                    .focus_col
                    .saturating_add(1)
                    .min(self.cols.saturating_sub(1));
            }
            DpadDirection::Up => self.focus_row = self.focus_row.saturating_sub(1),
            DpadDirection::Down => {
                self.focus_row = self
                    .focus_row
                    .saturating_add(1)
                    .min(self.rows.saturating_sub(1));
            }
            DpadDirection::Select | DpadDirection::Back => {}
        }
        Ok(u64::from(self.focus_row) * u64::from(self.cols) + u64::from(self.focus_col))
    }

    /// Rejects destructive mutations from a TV remote (`INV-SURF-10`).
    pub fn confirm_mutation(&self, reversible: bool) -> Result<(), MobileError> {
        if !reversible {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(())
    }
}

/// Maximum serialized byte size accepted for [`MobileIdeSummary`].
pub const MAX_MOBILE_IDE_SUMMARY_BYTES: usize = 4_096;
/// Maximum byte length allowed for profile and locale labels in [`MobileIdeSummary`].
pub const MAX_MOBILE_IDE_LABEL_BYTES: usize = 64;

fn sanitize_ide_label(raw: &str, fallback: &str) -> String {
    let stripped = strip_obfuscation(raw);
    let mut cleaned = String::with_capacity(stripped.len().min(MAX_MOBILE_IDE_LABEL_BYTES));
    for ch in stripped.chars() {
        if ch.is_control() || crate::security::is_bidi_or_invisible_control(ch) {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > MAX_MOBILE_IDE_LABEL_BYTES {
            break;
        }
        cleaned.push(ch);
    }
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Read-only companion IDE status summary synced from `srxd` (`VER-SURF-68`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileIdeSummary {
    pub workspace_trusted: bool,
    pub tasks_auto_run_denied: bool,
    pub active_profile: String,
    pub active_locale: String,
    pub problem_errors: u32,
    pub problem_warnings: u32,
    pub active_breakpoints: u32,
    pub tests_passed: u32,
    pub tests_failed: u32,
    pub zen_mode: bool,
}

impl Default for MobileIdeSummary {
    fn default() -> Self {
        Self {
            workspace_trusted: false,
            tasks_auto_run_denied: true,
            active_profile: "Default".to_owned(),
            active_locale: "en".to_owned(),
            problem_errors: 0,
            problem_warnings: 0,
            active_breakpoints: 0,
            tests_passed: 0,
            tests_failed: 0,
            zen_mode: false,
        }
    }
}

impl MobileIdeSummary {
    /// Returns a fail-closed, sanitized copy with bounded labels and safe task policy.
    pub fn sanitized(&self) -> Self {
        let active_profile = sanitize_ide_label(&self.active_profile, "Default");
        let active_locale = sanitize_ide_label(&self.active_locale, "en");
        let tasks_auto_run_denied = if self.workspace_trusted {
            self.tasks_auto_run_denied
        } else {
            true
        };
        Self {
            workspace_trusted: self.workspace_trusted,
            tasks_auto_run_denied,
            active_profile,
            active_locale,
            problem_errors: self.problem_errors,
            problem_warnings: self.problem_warnings,
            active_breakpoints: self.active_breakpoints,
            tests_passed: self.tests_passed,
            tests_failed: self.tests_failed,
            zen_mode: self.zen_mode,
        }
    }

    /// Serializes a sanitized summary to JSON bytes within [`MAX_MOBILE_IDE_SUMMARY_BYTES`].
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        let clean = self.sanitized();
        let bytes = serde_json::to_vec(&clean).map_err(|e| MobileError::Codec(e.to_string()))?;
        if bytes.len() > MAX_MOBILE_IDE_SUMMARY_BYTES {
            return Err(MobileError::Codec(
                "mobile IDE summary exceeds size cap".to_owned(),
            ));
        }
        Ok(bytes)
    }

    /// Deserializes a bounded summary JSON payload and enforces fail-closed sanitization.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        if bytes.len() > MAX_MOBILE_IDE_SUMMARY_BYTES {
            return Err(MobileError::Codec(
                "mobile IDE summary exceeds size cap".to_owned(),
            ));
        }
        let parsed: Self =
            serde_json::from_slice(bytes).map_err(|e| MobileError::Codec(e.to_string()))?;
        Ok(parsed.sanitized())
    }
}

/// Thin companion observer wrapper for `J13` Structured Output and Eval Gates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MobileEvalGateState {
    pub view: srx_kit::EvalGateView,
}

impl MobileEvalGateState {
    /// Creates a pending fail-closed mobile eval gate state.
    pub fn new(grammar_id: &str, schema_digest_hex: &str, prompt_tokens: u32) -> Self {
        Self {
            view: srx_kit::EvalGateView::new(grammar_id, schema_digest_hex, prompt_tokens),
        }
    }

    /// Records one sanitized eval case and recomputes fail-closed status.
    pub fn record_case(&mut self, id: &str, schema_name: &str, passed: bool, detail: &str) {
        self.view.record_case(id, schema_name, passed, detail);
    }

    /// Returns `true` only when at least one case passed and zero cases failed.
    pub const fn can_promote(&self) -> bool {
        self.view.can_promote()
    }

    /// Returns the compact cross-surface status badge.
    pub fn summary_badge(&self) -> String {
        self.view.summary_badge()
    }
}

/// Thin companion wrapper bridging `PtcTraceViewModel` into the frozen `MobileApprovalCard` lane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobilePtcTraceState {
    pub view: srx_kit::PtcTraceViewModel,
}

impl MobilePtcTraceState {
    /// Projects a [`srx_proto::PtcRunRep`] onto a mobile or read-only TV companion view model.
    #[must_use]
    pub fn from_run_rep(rep: &srx_proto::PtcRunRep, kiosk_tv: bool) -> Self {
        let surface = if kiosk_tv {
            srx_proto::SurfaceKind::TvKiosk
        } else {
            srx_proto::SurfaceKind::Mobile
        };
        Self {
            view: srx_kit::PtcTraceViewModel::from_run_rep(rep, surface, false),
        }
    }

    /// Returns the compact cross-surface status pill safe for TV kiosks (`INV-SURF-10`).
    #[must_use]
    pub fn status_pill(&self) -> &srx_kit::PtcStatusPill {
        &self.view.status_pill
    }

    /// Converts a pending PTC approval into a validated [`crate::MobileApprovalCard`].
    ///
    /// Refuses suspended approvals on TV kiosks with [`MobileError::TvRemoteConfirmRejected`].
    pub fn to_mobile_approval_card(
        &self,
        kiosk_tv: bool,
    ) -> Result<Option<crate::MobileApprovalCard>, MobileError> {
        if (kiosk_tv || self.view.is_tv_readonly())
            && matches!(self.view.status, srx_kit::PtcTraceStatus::Suspended)
        {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        let Some(banner) = self.view.approval_banner.as_ref() else {
            return Ok(None);
        };
        let origin = banner.server_id.as_deref().unwrap_or("local");
        let raw_scope = format!(
            "{} on {} (origin={origin}, taint={})",
            banner.tool_name,
            banner.resource_path,
            srx_kit::trust_rank_label(banner.taint_rank),
        );
        let (scope_summary, _) = srx_kit::sanitize_ptc_display(&raw_scope, 4_096);
        let raw_badge = if banner.non_reversible {
            format!(
                "{} NON-REVERSIBLE",
                srx_kit::action_risk_label(banner.action_risk)
            )
        } else {
            srx_kit::action_risk_label(banner.action_risk).to_owned()
        };
        let (risk_badge, _) = srx_kit::sanitize_ptc_display(&raw_badge, 64);
        let impacted_files = u32::try_from(self.view.rolled_back_paths.len().max(1)).unwrap_or(1);
        let card = crate::MobileApprovalCard {
            request_id: banner.checkpoint_id,
            scope_summary,
            impacted_files,
            impacted_symbols: 0,
            prompt_options: vec!["Allow Once".to_owned(), "Deny".to_owned()],
            risk_badge,
            reversible: !banner.non_reversible,
        };
        crate::ApprovalVerifier::validate_card(&card)?;
        Ok(Some(card))
    }

    /// Builds a `CMD_PTC_RESUME` request when interactive; rejects `TvKiosk` (`INV-SURF-10`).
    pub fn build_resume_request(
        &self,
        session_id: srx_proto::SessionId,
        approved: bool,
        kiosk_tv: bool,
    ) -> Result<Option<srx_proto::PtcResumeReq>, MobileError> {
        if kiosk_tv || self.view.is_tv_readonly() {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(self.view.build_resume_request(session_id, approved))
    }

    /// Builds a `CMD_PTC_ROLLBACK` request when interactive; rejects `TvKiosk` (`INV-SURF-10`).
    pub fn build_rollback_request(
        &self,
        kiosk_tv: bool,
    ) -> Result<Option<srx_proto::PtcRollbackReq>, MobileError> {
        if kiosk_tv || self.view.is_tv_readonly() {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(self.view.build_rollback_request())
    }

    /// Builds a lazy `CMD_PTC_READ_SPAN` request when interactive; rejects `TvKiosk` (`INV-SURF-10`).
    pub fn build_read_span_request(
        &self,
        session_id: srx_proto::SessionId,
        step_index: u32,
        kiosk_tv: bool,
    ) -> Result<Option<srx_proto::PtcReadSpanReq>, MobileError> {
        if kiosk_tv || self.view.is_tv_readonly() {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        Ok(self.view.build_read_span_request(session_id, step_index))
    }
}

#[cfg(test)]
mod ide_summary_tests {
    use super::*;

    #[test]
    fn mobile_ide_summary_enforces_fail_closed_defaults_sanitization_and_bounds() {
        let def = MobileIdeSummary::default();
        assert!(!def.workspace_trusted);
        assert!(def.tasks_auto_run_denied);
        assert_eq!(def.active_profile, "Default");
        assert_eq!(def.active_locale, "en");
        assert_eq!(def.problem_errors, 0);
        assert_eq!(def.problem_warnings, 0);
        assert_eq!(def.active_breakpoints, 0);
        assert_eq!(def.tests_passed, 0);
        assert_eq!(def.tests_failed, 0);
        assert!(!def.zen_mode);

        let dirty = MobileIdeSummary {
            workspace_trusted: false,
            tasks_auto_run_denied: false,
            active_profile: format!("\x1b[31mDev\u{202E}Role{}", "X".repeat(120)),
            active_locale: "\u{200B}\x07".to_owned(),
            problem_errors: 2,
            problem_warnings: 5,
            active_breakpoints: 3,
            tests_passed: 40,
            tests_failed: 1,
            zen_mode: true,
        };
        let clean = dirty.sanitized();
        assert!(!clean.workspace_trusted);
        assert!(clean.tasks_auto_run_denied);
        assert!(!clean.active_profile.contains('\x1b'));
        assert!(!clean.active_profile.contains('\u{202E}'));
        assert!(clean.active_profile.starts_with("DevRole"));
        assert!(clean.active_profile.len() <= MAX_MOBILE_IDE_LABEL_BYTES);
        assert_eq!(clean.active_locale, "en");

        let bytes = match dirty.to_json_bytes() {
            Ok(b) => b,
            Err(e) => panic!("serialize summary failed: {e}"),
        };
        let roundtrip = match MobileIdeSummary::from_json_bytes(&bytes) {
            Ok(s) => s,
            Err(e) => panic!("deserialize summary failed: {e}"),
        };
        assert_eq!(roundtrip, clean);

        let trusted = MobileIdeSummary {
            workspace_trusted: true,
            tasks_auto_run_denied: false,
            ..MobileIdeSummary::default()
        };
        assert!(!trusted.sanitized().tasks_auto_run_denied);

        let oversized = vec![b' '; MAX_MOBILE_IDE_SUMMARY_BYTES + 1];
        assert!(MobileIdeSummary::from_json_bytes(&oversized).is_err());

        let unknown = br#"{"workspace_trusted":false,"extra":1}"#;
        assert!(MobileIdeSummary::from_json_bytes(unknown).is_err());
    }
}

/// Hard row and shard cap matching `HubDisplayShard` (`<= 100`).
pub const MAX_MOBILE_MARKET_ROWS: usize = srx_proto::HUB_MAX_DISPLAY_SHARD_ROWS;
/// Maximum UTF-8 byte length accepted for a mobile marketplace query.
pub const MAX_MOBILE_MARKET_QUERY_BYTES: usize = 256;
const MAX_MOBILE_ROOT_JSON_BYTES: usize = 256 * 1024;
const MAX_MOBILE_MARKET_ID_BYTES: usize = 128;
const MAX_MOBILE_MARKET_SUMMARY_BYTES: usize = 512;

fn sanitize_market_text(raw: &str, max_bytes: usize) -> String {
    let stripped: String = raw
        .chars()
        .filter(|&c| !c.is_control() && !crate::security::is_bidi_or_invisible_control(c))
        .collect();
    let (redacted, _) = srx_policy::LinearSecretMatcher::new().redact(&stripped);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let mut end = max_bytes;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

fn is_valid_class_slug(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

/// Verified, bounded, read-only Sharbh Marketplace catalog for mobile/tablet/TV companions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobileMarketplaceCatalog {
    snapshot_version: u64,
    revocation_epoch: u64,
    source: String,
    shard_ids: Vec<String>,
    rows: Vec<crate::types::MobileMarketplaceRow>,
}

impl MobileMarketplaceCatalog {
    /// Returns the verified snapshot version loaded into this catalog (`0` when empty).
    pub const fn snapshot_version(&self) -> u64 {
        self.snapshot_version
    }

    /// Returns the verified revocation epoch loaded into this catalog (`0` when empty).
    pub const fn revocation_epoch(&self) -> u64 {
        self.revocation_epoch
    }

    /// Returns the committed display shard identifiers advertised by the snapshot.
    pub fn shard_ids(&self) -> &[String] {
        &self.shard_ids
    }

    /// Verifies a signed static Hub snapshot against a pinned TUF root and populates the catalog.
    pub fn load_verified_snapshot(
        &mut self,
        snapshot_json: &[u8],
        root_json: &[u8],
        now_utc_secs: i64,
    ) -> Result<(usize, usize), MobileError> {
        if snapshot_json.is_empty() || snapshot_json.len() > srx_proto::HUB_MAX_SNAPSHOT_BYTES {
            return Err(MobileError::Codec(
                "marketplace snapshot size out of bounds".to_owned(),
            ));
        }
        if root_json.is_empty() || root_json.len() > MAX_MOBILE_ROOT_JSON_BYTES {
            return Err(MobileError::Codec(
                "marketplace root size out of bounds".to_owned(),
            ));
        }
        let root: srx_proto::TufRootMetadata = serde_json::from_slice(root_json)
            .map_err(|e| MobileError::Codec(format!("invalid hub root metadata: {e}")))?;
        let verified = srx_policy::hub::verify_static_hub_snapshot(
            snapshot_json,
            &root,
            &srx_proto::TufClientState::default(),
            now_utc_secs,
            srx_policy::hub::HubVerifyOptions::default(),
        )
        .map_err(|e| MobileError::Codec(format!("hub snapshot verification failed: {e}")))?;

        let mut rows: Vec<crate::types::MobileMarketplaceRow> = verified
            .manifests
            .values()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|entry| {
                let m = &entry.manifest;
                let id = sanitize_market_text(&m.id, MAX_MOBILE_MARKET_ID_BYTES);
                let version = sanitize_market_text(&m.version, 64);
                let coordinate = sanitize_market_text(
                    &format!("{}/{id}@{version}", srx_proto::HUB_DEFAULT_TAP_ID),
                    MAX_MOBILE_MARKET_QUERY_BYTES,
                );
                crate::types::MobileMarketplaceRow {
                    install_command: Some(format!("srx plugin add {coordinate}")),
                    coordinate,
                    id,
                    class: sanitize_market_text(m.class.as_str(), 64),
                    version,
                    summary: String::new(),
                    license_spdx: sanitize_market_text(&m.license_spdx, MAX_MOBILE_MARKET_ID_BYTES),
                    trust_tier: "signed_manifest".to_owned(),
                    status: "active".to_owned(),
                    byte_size: m.byte_size,
                    sha256: sanitize_market_text(&m.sha256, 64),
                }
            })
            .collect();
        rows.sort_by(|a, b| a.id.cmp(&b.id));

        let shard_ids: Vec<String> = verified
            .snapshot
            .display_shards
            .iter()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|s| sanitize_market_text(&s.shard_id, MAX_MOBILE_MARKET_ID_BYTES))
            .collect();

        let row_count = rows.len();
        let shard_count = shard_ids.len();
        self.snapshot_version = verified.snapshot.version;
        self.revocation_epoch = verified.revocation.epoch;
        self.source = "verified_snapshot".to_owned();
        self.shard_ids = shard_ids;
        self.rows = rows;
        Ok((row_count, shard_count))
    }

    /// Loads a `MARKET_SEARCH` (`0x0F81`) response with fail-closed sanitization and caps.
    pub fn load_search_response(&mut self, resp: &srx_proto::MarketSearchResp) {
        self.snapshot_version = resp.snapshot_version;
        self.revocation_epoch = resp.revocation_epoch;
        self.source = sanitize_market_text(&resp.source, 64);
        self.shard_ids = resp
            .shards
            .iter()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|s| sanitize_market_text(&s.shard_id, MAX_MOBILE_MARKET_ID_BYTES))
            .collect();
        self.rows = resp
            .rows
            .iter()
            .take(MAX_MOBILE_MARKET_ROWS)
            .map(|r| {
                let trust_tier = sanitize_market_text(&r.trust_tier, 32);
                let status = sanitize_market_text(&r.status, 32);
                let install_command = if trust_tier == "blocked" || status == "tombstone" {
                    None
                } else {
                    r.install_command
                        .as_deref()
                        .map(|cmd| sanitize_market_text(cmd, MAX_MOBILE_MARKET_QUERY_BYTES))
                };
                crate::types::MobileMarketplaceRow {
                    coordinate: sanitize_market_text(&r.coordinate, MAX_MOBILE_MARKET_QUERY_BYTES),
                    id: sanitize_market_text(&r.id, MAX_MOBILE_MARKET_ID_BYTES),
                    class: sanitize_market_text(&r.class, 64),
                    version: sanitize_market_text(&r.version, 64),
                    summary: sanitize_market_text(&r.summary, MAX_MOBILE_MARKET_SUMMARY_BYTES),
                    license_spdx: sanitize_market_text(&r.license_spdx, MAX_MOBILE_MARKET_ID_BYTES),
                    trust_tier,
                    status,
                    byte_size: r.byte_size,
                    sha256: sanitize_market_text(&r.sha256, 64),
                    install_command,
                }
            })
            .collect();
    }

    /// Searches loaded catalog rows deterministically with prefix-first ranking.
    pub fn query(
        &self,
        raw_query: &str,
        class: Option<&str>,
        include_tombstone: bool,
        limit: u16,
    ) -> Result<crate::types::MobileMarketplacePage, MobileError> {
        if raw_query.len() > MAX_MOBILE_MARKET_QUERY_BYTES {
            return Err(MobileError::Codec(format!(
                "marketplace query exceeds {MAX_MOBILE_MARKET_QUERY_BYTES} bytes"
            )));
        }
        if raw_query
            .chars()
            .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec(
                "marketplace query contains control or BiDi characters".to_owned(),
            ));
        }
        let max_rows = u16::try_from(MAX_MOBILE_MARKET_ROWS).unwrap_or(100);
        if limit == 0 || limit > max_rows {
            return Err(MobileError::Codec(format!(
                "marketplace limit must be in 1..={max_rows}"
            )));
        }
        if let Some(cls) = class
            && (cls
                .chars()
                .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
                || !is_valid_class_slug(cls))
        {
            return Err(MobileError::Codec(
                "marketplace class filter must be lowercase ASCII slug".to_owned(),
            ));
        }

        let needle = raw_query.trim().to_ascii_lowercase();
        let mut ranked: Vec<(u8, String, crate::types::MobileMarketplaceRow)> = Vec::new();
        for row in &self.rows {
            if row.status == "tombstone" && !include_tombstone {
                continue;
            }
            if let Some(cls) = class
                && !row.class.eq_ignore_ascii_case(cls)
            {
                continue;
            }
            let id_l = row.id.to_ascii_lowercase();
            let coord_l = row.coordinate.to_ascii_lowercase();
            let rank = if needle.is_empty() || id_l == needle {
                0
            } else if id_l.starts_with(&needle) {
                1
            } else if id_l.contains(&needle) || coord_l.contains(&needle) {
                2
            } else if row.summary.to_ascii_lowercase().contains(&needle)
                || row.class.to_ascii_lowercase().contains(&needle)
                || row.version.to_ascii_lowercase().contains(&needle)
                || row.license_spdx.to_ascii_lowercase().contains(&needle)
            {
                3
            } else {
                continue;
            };
            ranked.push((rank, row.id.clone(), row.clone()));
        }
        ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let total_matched = u32::try_from(ranked.len()).unwrap_or(u32::MAX);
        let rows = ranked
            .into_iter()
            .take(usize::from(limit))
            .map(|(_, _, row)| row)
            .collect();
        Ok(crate::types::MobileMarketplacePage {
            snapshot_version: self.snapshot_version,
            revocation_epoch: self.revocation_epoch,
            source: self.source.clone(),
            total_matched,
            rows,
            shard_ids: self.shard_ids.clone(),
        })
    }
}

/// Hard upper bound for cross-surface pinned sessions stored on mobile.
pub const MAX_PINNED_SESSIONS: usize = 64;

/// Cross-surface pinned session order matching Desktop `OpenCodeDeskState` and `DrawerPinDrag`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinOrderState {
    pub pinned_ids: Vec<String>,
}

impl PinOrderState {
    /// Replaces pinned IDs while preserving first-seen order and enforcing bounds.
    pub fn replace_dedup(&mut self, ids: Vec<String>) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for id in ids {
            let trimmed = id.trim();
            if trimmed.is_empty() || out.len() >= MAX_PINNED_SESSIONS {
                continue;
            }
            if seen.insert(trimmed.to_owned()) {
                out.push(trimmed.to_owned());
            }
        }
        self.pinned_ids = out;
        self.pinned_ids.clone()
    }

    /// Toggles `session_id` in the pinned list.
    pub fn toggle(&mut self, session_id: &str) -> Vec<String> {
        let trimmed = session_id.trim();
        if trimmed.is_empty() {
            return self.pinned_ids.clone();
        }
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == trimmed) {
            self.pinned_ids.remove(pos);
        } else if self.pinned_ids.len() < MAX_PINNED_SESSIONS {
            self.pinned_ids.push(trimmed.to_owned());
        }
        self.pinned_ids.clone()
    }

    /// Moves a pinned session one position earlier.
    pub fn move_up(&mut self, session_id: &str) -> Vec<String> {
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id)
            && pos > 0
        {
            self.pinned_ids.swap(pos - 1, pos);
        }
        self.pinned_ids.clone()
    }

    /// Moves a pinned session one position later.
    pub fn move_down(&mut self, session_id: &str) -> Vec<String> {
        if let Some(pos) = self.pinned_ids.iter().position(|id| id == session_id)
            && pos + 1 < self.pinned_ids.len()
        {
            self.pinned_ids.swap(pos, pos + 1);
        }
        self.pinned_ids.clone()
    }

    /// Moves an item from `from_idx` to `to_idx` (safe bounds check).
    pub fn reorder(&mut self, from_idx: usize, to_idx: usize) -> Vec<String> {
        if from_idx < self.pinned_ids.len() && to_idx < self.pinned_ids.len() {
            let item = self.pinned_ids.remove(from_idx);
            self.pinned_ids.insert(to_idx, item);
        }
        self.pinned_ids.clone()
    }
}

/// Mobile client preferences synchronized in parity with Desktop, Web, and TUI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileSettingsProfile {
    pub theme_slug: String,
    pub cvd_safe: bool,
    pub default_provider: String,
    pub default_model: String,
    pub default_agent_mode: String,
    pub reasoning_effort: String,
    pub compaction_buffer_pct: u8,
    pub require_biometric_tier3: bool,
    pub push_alerts_enabled: bool,
    pub voice_safety_gate: bool,
    pub diff_style: String,
}

impl Default for MobileSettingsProfile {
    fn default() -> Self {
        Self {
            theme_slug: "sharbh-dark".to_owned(),
            cvd_safe: false,
            default_provider: "anthropic".to_owned(),
            default_model: "claude-sonnet-4".to_owned(),
            default_agent_mode: "Build".to_owned(),
            reasoning_effort: "medium".to_owned(),
            compaction_buffer_pct: 20,
            require_biometric_tier3: true,
            push_alerts_enabled: true,
            voice_safety_gate: true,
            diff_style: "unified".to_owned(),
        }
    }
}

impl MobileSettingsProfile {
    /// Clamps configurable compaction buffer to a safe `5..=50%` range.
    pub fn set_compaction_buffer_pct(&mut self, pct: u8) {
        self.compaction_buffer_pct = pct.clamp(5, 50);
    }
}

/// Fail-closed air-gap, proximity, and compute-mesh posture state for mobile, tablet, and TV.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePostureState {
    pub airgap: AirgapSurfaceView,
    pub proximity: ProximitySurfaceView,
    #[serde(default)]
    pub mesh: MeshBannerState,
}

impl Default for MobilePostureState {
    fn default() -> Self {
        Self {
            airgap: AirgapSurfaceView::default(),
            proximity: ProximitySurfaceView::disabled(),
            mesh: MeshBannerState::disabled(),
        }
    }
}

impl MobilePostureState {
    fn sanitize_mesh_banner(mut banner: MeshBannerState) -> MeshBannerState {
        banner.peers.truncate(MAX_MOBILE_MESH_PEERS);
        for peer in &mut banner.peers {
            peer.peer_short_id = sanitize_lane_b_display(&peer.peer_short_id);
            peer.active_device = peer.active_device.as_deref().map(sanitize_lane_b_display);
        }
        banner
    }
    /// Updates air-gap posture and forces proximity and mesh disabled while `AirgapLocal` is active.
    pub fn apply_airgap(&mut self, view: AirgapSurfaceView) {
        self.airgap = view;
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.proximity = ProximitySurfaceView::for_airgap_override();
            self.mesh = MeshBannerState::for_airgap_override();
        }
    }

    /// Updates proximity posture, refusing activation while `AirgapLocal` is active.
    pub fn apply_proximity(&mut self, view: ProximitySurfaceView) {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.proximity = ProximitySurfaceView::for_airgap_override();
        } else {
            self.proximity = view;
        }
    }

    /// Updates compute-mesh posture, refusing activation while `AirgapLocal` is active.
    pub fn apply_mesh(&mut self, banner: MeshBannerState) {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            self.mesh = MeshBannerState::for_airgap_override();
        } else {
            self.mesh = Self::sanitize_mesh_banner(banner);
        }
    }

    /// Returns the compute-mesh badge label, or `None` under `AirgapLocal`.
    pub fn mesh_badge_label(&self) -> Option<String> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal {
            return None;
        }
        self.mesh.badge_label()
    }

    /// Returns active badge labels without allowing `AIRGAP:LOCAL` and `BLE:ACTIVE` together.
    pub fn posture_badges(&self) -> Vec<&str> {
        let mut badges = Vec::with_capacity(2);
        if !self.airgap.badge_label.is_empty() {
            badges.push(self.airgap.badge_label.as_str());
        }
        if self.airgap.egress_tier != EgressTier::AirgapLocal
            && self.proximity.radio_active
            && !self.proximity.badge_label.is_empty()
        {
            badges.push(self.proximity.badge_label.as_str());
        }
        badges
    }

    /// Strips ANSI CSI/OSC escapes, controls, and BiDi/invisible chars from Lane B previews.
    pub fn sanitize_lane_b_preview(raw: &str) -> String {
        sanitize_lane_b_display(raw)
    }

    /// Returns the compact DTN spool HUD badge when proximity radio is active outside `AirgapLocal`.
    pub fn dtn_spool_summary(&self) -> Option<String> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal || !self.proximity.radio_active {
            return None;
        }
        self.proximity.dtn_spool_summary()
    }

    /// Returns mandatory sanitized proximity disclosure lines while active outside `AirgapLocal`.
    pub fn proximity_disclosures(&self) -> Vec<String> {
        if self.airgap.egress_tier == EgressTier::AirgapLocal || !self.proximity.radio_active {
            return Vec::new();
        }
        let mut lines = vec![
            sanitize_lane_b_display(&self.proximity.hostname_exposure_warning),
            sanitize_lane_b_display(&self.proximity.controller_power_disclosure),
            sanitize_lane_b_display(&format!(
                "TTL remaining: {}s",
                self.proximity.ttl_remaining_secs
            )),
            sanitize_lane_b_display(&self.proximity.oversize_fallback_hint),
        ];
        if self.proximity.transport_mode.is_some()
            && let Some(summary) = self.dtn_spool_summary()
        {
            lines.push(sanitize_lane_b_display(&summary));
        }
        lines
    }

    /// Encodes posture state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self).map_err(|e| MobileError::Codec(format!("encode posture: {e}")))
    }

    /// Decodes posture state from UTF-8 JSON bytes and enforces the `AirgapLocal` override.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let mut decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode posture: {e}")))?;
        if decoded.airgap.egress_tier == EgressTier::AirgapLocal {
            decoded.proximity = ProximitySurfaceView::for_airgap_override();
            decoded.mesh = MeshBannerState::for_airgap_override();
        } else {
            decoded.mesh = Self::sanitize_mesh_banner(decoded.mesh);
        }
        Ok(decoded)
    }
}

/// Maximum queued offline proximity DTN envelopes inside [`MobileDtnSpoolQueue`].
pub const MOBILE_DTN_MAX_ITEMS: usize = 32;
/// Maximum payload bytes for one queued offline proximity DTN envelope (`256 KiB`).
pub const MOBILE_DTN_MAX_ITEM_BYTES: usize = 256 * 1024;
/// Maximum aggregate payload bytes retained inside [`MobileDtnSpoolQueue`] (`2 MiB`).
pub const MOBILE_DTN_MAX_TOTAL_BYTES: usize = 2 * 1024 * 1024;
/// Maximum delivery tombstones retained inside [`MobileDtnSpoolQueue`].
pub const MOBILE_DTN_MAX_TOMBSTONES: usize = 256;

/// One bounded opaque proximity DTN envelope buffered for mobile foreground sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileDtnSpoolItem {
    pub envelope_id: [u8; 16],
    pub payload: Vec<u8>,
    pub expires_ns: i64,
}

/// Fail-closed, bounded mobile offline DTN spool queue (ABI v1 unchanged).
#[derive(Clone, Debug, Default)]
pub struct MobileDtnSpoolQueue {
    items: VecDeque<MobileDtnSpoolItem>,
    seen_ids: BTreeSet<[u8; 16]>,
    tombstones: BTreeSet<[u8; 16]>,
    tombstone_order: VecDeque<[u8; 16]>,
    total_bytes: usize,
}

impl MobileDtnSpoolQueue {
    /// Enqueues an envelope with `AirgapLocal`, TTL, replay, and memory-cap enforcement.
    pub fn enqueue(
        &mut self,
        item: MobileDtnSpoolItem,
        egress: EgressTier,
        now_ns: i64,
    ) -> Result<(), MobileError> {
        if egress == EgressTier::AirgapLocal {
            return Err(MobileError::Codec(
                "proximity DTN spool disabled under AirgapLocal".to_owned(),
            ));
        }
        if now_ns <= 0 {
            return Err(MobileError::Codec(
                "invalid mobile DTN timestamp".to_owned(),
            ));
        }
        if item.envelope_id == [0u8; 16] {
            return Err(MobileError::Codec("zero mobile DTN envelope id".to_owned()));
        }
        if item.payload.is_empty() {
            return Err(MobileError::Codec("empty mobile DTN payload".to_owned()));
        }
        if self.tombstones.contains(&item.envelope_id) {
            return Err(MobileError::NonceReplayed);
        }
        if item.expires_ns <= now_ns {
            return Err(MobileError::PairingExpired);
        }
        if self.seen_ids.contains(&item.envelope_id) {
            return Err(MobileError::NonceReplayed);
        }
        if item.payload.len() > MOBILE_DTN_MAX_ITEM_BYTES {
            return Err(MobileError::PushBoxTooLarge {
                bytes: item.payload.len(),
            });
        }
        let _ = self.evict_expired(now_ns);
        let next_total = self
            .total_bytes
            .checked_add(item.payload.len())
            .ok_or_else(|| MobileError::Codec("mobile DTN spool size overflow".to_owned()))?;
        if self.items.len() >= MOBILE_DTN_MAX_ITEMS || next_total > MOBILE_DTN_MAX_TOTAL_BYTES {
            return Err(MobileError::Codec("mobile DTN spool full".to_owned()));
        }
        self.seen_ids.insert(item.envelope_id);
        self.total_bytes = next_total;
        self.items.push_back(item);
        Ok(())
    }

    /// Removes expired envelopes and returns the number evicted.
    pub fn evict_expired(&mut self, now_ns: i64) -> usize {
        let before = self.items.len();
        let mut kept = VecDeque::with_capacity(self.items.len());
        let mut new_total = 0usize;
        for item in self.items.drain(..) {
            if item.expires_ns <= now_ns {
                self.seen_ids.remove(&item.envelope_id);
            } else {
                new_total = new_total.saturating_add(item.payload.len());
                kept.push_back(item);
            }
        }
        self.items = kept;
        self.total_bytes = new_total;
        before.saturating_sub(self.items.len())
    }

    /// Returns `(control, bulk)` counts using the `4 KiB` DTN control preemption boundary.
    pub fn control_and_bulk_counts(&self) -> (u32, u32) {
        let mut control = 0u32;
        let mut bulk = 0u32;
        for item in &self.items {
            if item.payload.len() <= 4_096 {
                control = control.saturating_add(1);
            } else {
                bulk = bulk.saturating_add(1);
            }
        }
        (control, bulk)
    }

    /// Zeroizes and drops all buffered payloads on `AirgapLocal` transition or `SuspendNow`.
    pub fn clear_on_airgap_or_suspend(&mut self) {
        for mut item in self.items.drain(..) {
            item.payload.zeroize();
        }
        self.seen_ids.clear();
        self.tombstones.clear();
        self.tombstone_order.clear();
        self.total_bytes = 0;
    }

    /// Zeroizes and removes any buffered envelope matching `envelope_id`, then records a bounded tombstone.
    pub fn mark_tombstoned(&mut self, envelope_id: [u8; 16]) -> bool {
        if envelope_id == [0u8; 16] {
            return false;
        }
        let mut kept = VecDeque::with_capacity(self.items.len());
        let mut new_total = 0usize;
        for mut item in self.items.drain(..) {
            if item.envelope_id == envelope_id {
                item.payload.zeroize();
                self.seen_ids.remove(&envelope_id);
            } else {
                new_total = new_total.saturating_add(item.payload.len());
                kept.push_back(item);
            }
        }
        self.items = kept;
        self.total_bytes = new_total;
        if !self.tombstones.contains(&envelope_id) {
            while self.tombstone_order.len() >= MOBILE_DTN_MAX_TOMBSTONES {
                if let Some(evicted) = self.tombstone_order.pop_front() {
                    self.tombstones.remove(&evicted);
                }
            }
            self.tombstones.insert(envelope_id);
            self.tombstone_order.push_back(envelope_id);
        }
        true
    }

    /// Returns the number of recorded delivery tombstones.
    pub fn tombstone_count(&self) -> u32 {
        u32::try_from(self.tombstones.len()).unwrap_or(u32::MAX)
    }

    /// Evicts expired envelopes and pops the earliest `Control` (`<= 4 KiB`) item ahead of `Bulk`.
    pub fn pop_next_prioritized(&mut self, now_ns: i64) -> Option<MobileDtnSpoolItem> {
        let _ = self.evict_expired(now_ns);
        let idx = self
            .items
            .iter()
            .position(|item| item.payload.len() <= 4_096)
            .or((!self.items.is_empty()).then_some(0))?;
        let item = self.items.remove(idx)?;
        self.total_bytes = self.total_bytes.saturating_sub(item.payload.len());
        self.seen_ids.remove(&item.envelope_id);
        Some(item)
    }

    /// Attaches live spool telemetry onto a [`ProximitySurfaceView`] (fail-closed when inactive).
    pub fn to_surface_view(
        &self,
        active: &ProximitySurfaceView,
        transport: &str,
    ) -> ProximitySurfaceView {
        let (control, bulk) = self.control_and_bulk_counts();
        let queued = u32::try_from(self.items.len()).unwrap_or(u32::MAX);
        active.clone().with_dtn_telemetry(
            Some(transport.to_owned()),
            queued,
            control,
            bulk,
            self.tombstone_count(),
        )
    }

    /// Returns the number of buffered envelopes.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` when no envelopes are buffered.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Returns aggregate buffered payload bytes.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Evicts expired envelopes and drains all remaining items in FIFO order.
    pub fn drain_ready(&mut self, now_ns: i64) -> Vec<MobileDtnSpoolItem> {
        let _ = self.evict_expired(now_ns);
        self.total_bytes = 0;
        self.seen_ids.clear();
        self.items.drain(..).collect()
    }
}

/// Bounded, sanitized plugin inventory and fail-closed `UiSlotTree` state for mobile hosts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MobilePluginState {
    safe_mode: bool,
    plugins: Vec<PluginSummaryDto>,
    slots: Vec<MobilePluginSlotView>,
    rejected_slot_count: u32,
}

impl MobilePluginState {
    fn scrub_text(raw: &str) -> String {
        let cleaned = sanitize_lane_b_display(raw);
        LinearSecretMatcher::new().redact(&cleaned).0
    }

    /// Replaces the mirrored plugin summary list and validated `UiSlotTree` views.
    pub fn sync(
        &mut self,
        safe_mode: bool,
        mut plugins: Vec<PluginSummaryDto>,
        slots: Vec<UiSlotTree>,
    ) -> (usize, usize, u32) {
        plugins.truncate(MAX_MOBILE_PLUGINS);
        for p in &mut plugins {
            p.plugin_id = Self::scrub_text(&p.plugin_id);
            p.scope = Self::scrub_text(&p.scope);
            p.license_spdx = Self::scrub_text(&p.license_spdx);
            p.source_uri = Self::scrub_text(&p.source_uri);
        }

        let mut accepted = Vec::new();
        let mut rejected_slot_count: u32 = 0;
        for tree in slots {
            if accepted.len() >= MAX_MOBILE_PLUGIN_SLOTS {
                rejected_slot_count = rejected_slot_count.saturating_add(1);
                continue;
            }
            match srx_kit::render_ui_slot_tree_plain(&tree) {
                Ok(raw_lines) => {
                    let lines = raw_lines
                        .into_iter()
                        .take(MAX_MOBILE_SLOT_LINES)
                        .map(|line| Self::scrub_text(&line))
                        .collect();
                    accepted.push(MobilePluginSlotView {
                        plugin_id: Self::scrub_text(&tree.plugin_id),
                        slot_id: Self::scrub_text(&tree.slot_id),
                        title: Self::scrub_text(&tree.title),
                        lines,
                    });
                }
                Err(_) => {
                    rejected_slot_count = rejected_slot_count.saturating_add(1);
                }
            }
        }

        self.safe_mode = safe_mode;
        self.plugins = plugins;
        self.slots = accepted;
        self.rejected_slot_count = rejected_slot_count;
        (
            self.plugins.len(),
            self.slots.len(),
            self.rejected_slot_count,
        )
    }

    /// Returns a cloned snapshot of the sanitized plugin inventory and validated slots.
    pub fn snapshot(&self) -> MobilePluginSnapshot {
        MobilePluginSnapshot {
            safe_mode: self.safe_mode,
            plugins: self.plugins.clone(),
            slots: self.slots.clone(),
            rejected_slot_count: self.rejected_slot_count,
        }
    }

    /// Builds a surface-specific approval plan enforcing biometric and TV-kiosk invariants.
    pub fn plan_approval(
        prompt: &PluginApprovalPrompt,
        surface: SurfaceKind,
        voice_origin: bool,
    ) -> Result<PluginApprovalSurfacePlan, MobileError> {
        if prompt.plugin_id.trim().is_empty() || prompt.bundle_cas_digest.trim().is_empty() {
            return Err(MobileError::BlastRadiusMissing);
        }
        Ok(srx_kit::plan_plugin_approval_for_surface(
            prompt,
            surface,
            voice_origin,
        ))
    }
}

#[cfg(test)]
mod opencode_companion_tests {
    use super::*;

    #[test]
    fn pin_order_dedup_toggle_and_reorder() {
        let mut pins = PinOrderState::default();
        assert_eq!(
            pins.replace_dedup(vec![
                "s1".to_owned(),
                "s2".to_owned(),
                "s1".to_owned(),
                "  ".to_owned(),
            ]),
            vec!["s1", "s2"]
        );
        assert_eq!(pins.toggle("s3"), vec!["s1", "s2", "s3"]);
        assert_eq!(pins.move_up("s3"), vec!["s1", "s3", "s2"]);
        assert_eq!(pins.move_down("s1"), vec!["s3", "s1", "s2"]);
        assert_eq!(pins.reorder(2, 0), vec!["s2", "s3", "s1"]);
        assert_eq!(pins.toggle("s3"), vec!["s2", "s1"]);
    }

    #[test]
    fn mobile_settings_profile_defaults_and_clamps() {
        let mut profile = MobileSettingsProfile::default();
        assert!(profile.require_biometric_tier3);
        assert!(profile.voice_safety_gate);
        assert_eq!(profile.compaction_buffer_pct, 20);
        profile.set_compaction_buffer_pct(0);
        assert_eq!(profile.compaction_buffer_pct, 5);
        profile.set_compaction_buffer_pct(90);
        assert_eq!(profile.compaction_buffer_pct, 50);
    }

    #[test]
    fn mobile_thread_hub_state_bounds_defaults_and_selection() {
        let mut hub = MobileThreadHubState::default();
        assert_eq!(hub.default_provider, "claude");
        assert_eq!(hub.default_env_mode, "worktree");
        assert_eq!(hub.default_prompt_delivery, "steer");
        assert_eq!(hub.control_plane_port, 3773);
        assert_eq!(hub.control_plane_port_offset, 0);
        assert_eq!(hub.effective_control_plane_port(), 3773);
        assert!(hub.auto_checkpoint_per_turn);
        assert_eq!(hub.default_pr_base_branch, "main");
        assert!(hub.show_byo_quota_telemetry);
        assert_eq!(hub.provider_filter, "all");
        assert!(hub.require_approval_for_new_devices);
        assert!(hub.t3_untrusted_hooks_blocked);

        let many: Vec<MobileThreadSummary> = (0..80)
            .map(|i| MobileThreadSummary {
                id: format!("thr-{i}"),
                title: format!("Thread {i}"),
                provider: if i % 2 == 0 {
                    "claude".to_owned()
                } else {
                    "codex".to_owned()
                },
                model: "default".to_owned(),
                env_mode: "worktree".to_owned(),
                turn_count: i,
                queued_count: 0,
            })
            .collect();
        hub.sync_threads(many);
        assert_eq!(hub.threads.len(), MAX_MOBILE_THREADS);
        assert_eq!(hub.active_thread_id.as_deref(), Some("thr-0"));
        assert!(hub.select_thread("thr-5"));
        assert_eq!(hub.active_thread_id.as_deref(), Some("thr-5"));
        assert!(!hub.select_thread("thr-missing"));
        assert_eq!(hub.cycle_default_provider(), "codex");
        assert_eq!(hub.toggle_env_mode(), "local");
        assert_eq!(hub.toggle_env_mode(), "worktree");
        assert_eq!(hub.toggle_prompt_delivery(), "queue");
        assert_eq!(hub.toggle_prompt_delivery(), "steer");
        assert!(!hub.toggle_auto_checkpoint());
        assert!(hub.toggle_auto_checkpoint());
        hub.set_port_offset(5_000);
        assert_eq!(hub.control_plane_port_offset, 1_000);
        assert_eq!(hub.effective_control_plane_port(), 4773);
        hub.control_plane_port = 0;
        assert_eq!(hub.effective_control_plane_port(), 4773);
        hub.set_provider_filter("codex");
        assert_eq!(hub.provider_filter, "codex");
        assert_eq!(hub.filtered_threads().len(), MAX_MOBILE_THREADS / 2);
        hub.set_provider_filter("unknown");
        assert_eq!(hub.provider_filter, "all");
        assert_eq!(hub.filtered_threads().len(), MAX_MOBILE_THREADS);
        hub.set_pending_device_approvals(3);
        assert_eq!(hub.pending_device_approvals, 3);
    }
}

/// Hard upper bound for Thread Hub entries synchronized on mobile surfaces.
pub const MAX_MOBILE_THREADS: usize = 64;

/// Compact Thread Hub summary synced across Desktop, Web, TUI, iOS, and Android (`FF-189`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileThreadSummary {
    pub id: String,
    pub title: String,
    pub provider: String,
    pub model: String,
    pub env_mode: String,
    pub turn_count: u32,
    pub queued_count: u32,
}

const MOBILE_T3_PROVIDERS: [&str; 7] = [
    "claude",
    "codex",
    "opencode",
    "cursor",
    "grok",
    "antigravity",
    "local",
];

/// Headless pure-Rust Thread Hub & T3 Code control-plane state for mobile clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MobileThreadHubState {
    pub threads: Vec<MobileThreadSummary>,
    pub active_thread_id: Option<String>,
    pub pending_device_approvals: usize,
    pub default_provider: String,
    pub default_env_mode: String,
    pub default_prompt_delivery: String,
    pub auto_checkpoint_per_turn: bool,
    pub default_pr_base_branch: String,
    pub control_plane_port: u16,
    pub control_plane_port_offset: u16,
    pub require_approval_for_new_devices: bool,
    pub t3_untrusted_hooks_blocked: bool,
    pub show_byo_quota_telemetry: bool,
    pub provider_filter: String,
}

impl Default for MobileThreadHubState {
    fn default() -> Self {
        Self {
            threads: Vec::new(),
            active_thread_id: None,
            pending_device_approvals: 0,
            default_provider: "claude".to_owned(),
            default_env_mode: "worktree".to_owned(),
            default_prompt_delivery: "steer".to_owned(),
            auto_checkpoint_per_turn: true,
            default_pr_base_branch: "main".to_owned(),
            control_plane_port: 3773,
            control_plane_port_offset: 0,
            require_approval_for_new_devices: true,
            t3_untrusted_hooks_blocked: true,
            show_byo_quota_telemetry: true,
            provider_filter: "all".to_owned(),
        }
    }
}

impl MobileThreadHubState {
    /// Replaces thread summaries bounded to [`MAX_MOBILE_THREADS`] while preserving a valid selection.
    pub fn sync_threads(&mut self, mut incoming: Vec<MobileThreadSummary>) {
        incoming.truncate(MAX_MOBILE_THREADS);
        self.threads = incoming;
        if let Some(id) = &self.active_thread_id
            && !self.threads.iter().any(|t| &t.id == id)
        {
            self.active_thread_id = None;
        }
        if self.active_thread_id.is_none() {
            self.active_thread_id = self.threads.first().map(|t| t.id.clone());
        }
    }

    /// Updates the pending unapproved device counter surfaced on mobile badges.
    pub fn set_pending_device_approvals(&mut self, count: usize) {
        self.pending_device_approvals = count;
    }

    /// Selects an active thread by ID if present.
    pub fn select_thread(&mut self, id: &str) -> bool {
        if self.threads.iter().any(|t| t.id == id) {
            self.active_thread_id = Some(id.to_owned());
            true
        } else {
            false
        }
    }

    /// Cycles the default Thread Hub provider through the T3 Code roster.
    pub fn cycle_default_provider(&mut self) -> &str {
        let idx = MOBILE_T3_PROVIDERS
            .iter()
            .position(|&p| p == self.default_provider.as_str())
            .unwrap_or(0);
        self.default_provider =
            MOBILE_T3_PROVIDERS[(idx + 1) % MOBILE_T3_PROVIDERS.len()].to_owned();
        self.default_provider.as_str()
    }

    /// Toggles default prompt delivery between `steer` and `queue`.
    pub fn toggle_prompt_delivery(&mut self) -> &str {
        self.default_prompt_delivery = if self.default_prompt_delivery == "steer" {
            "queue".to_owned()
        } else {
            "steer".to_owned()
        };
        self.default_prompt_delivery.as_str()
    }

    /// Toggles default thread environment mode between `worktree` and `local`.
    pub fn toggle_env_mode(&mut self) -> &str {
        self.default_env_mode = if self.default_env_mode == "worktree" {
            "local".to_owned()
        } else {
            "worktree".to_owned()
        };
        self.default_env_mode.as_str()
    }

    /// Toggles automatic per-turn checkpoint creation and returns the new value.
    pub fn toggle_auto_checkpoint(&mut self) -> bool {
        self.auto_checkpoint_per_turn = !self.auto_checkpoint_per_turn;
        self.auto_checkpoint_per_turn
    }

    /// Returns the effective control-plane port, defaulting base port `0` to `3773`.
    pub fn effective_control_plane_port(&self) -> u16 {
        let base = if self.control_plane_port == 0 {
            3773
        } else {
            self.control_plane_port
        };
        base.saturating_add(self.control_plane_port_offset)
    }

    /// Sets the bounded control-plane port offset (clamped to `0..=1000`).
    pub fn set_port_offset(&mut self, offset: u16) {
        self.control_plane_port_offset = offset.min(1_000);
    }

    /// Sets the active provider filter (`all` or a known provider slug).
    pub fn set_provider_filter(&mut self, filter: &str) {
        let normalized = filter.trim().to_ascii_lowercase();
        if normalized == "all" || MOBILE_T3_PROVIDERS.contains(&normalized.as_str()) {
            self.provider_filter = normalized;
        } else {
            self.provider_filter = "all".to_owned();
        }
    }

    /// Returns threads matching the active provider filter.
    pub fn filtered_threads(&self) -> Vec<&MobileThreadSummary> {
        self.threads
            .iter()
            .filter(|t| self.provider_filter == "all" || t.provider == self.provider_filter)
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Clean-room Zed Delta mobile companion hub (zero C-ABI changes)
// ---------------------------------------------------------------------------

/// Maximum causal provenance operations cached on mobile.
pub const MAX_MOBILE_DELTA_OPS: usize = 64;
/// Maximum virtual worktrees cached on mobile.
pub const MAX_MOBILE_DELTA_WORKTREES: usize = 32;
/// Maximum anchored review comments cached on mobile.
pub const MAX_MOBILE_DELTA_COMMENTS: usize = 64;

/// Sanitized causal provenance op surfaced on phone/tablet companion views.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaOp {
    pub op_id: u64,
    pub worktree_id: String,
    pub author_label: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub summary: String,
}

/// Sanitized virtual worktree summary surfaced on phone/tablet companion views.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaWorktree {
    pub id: String,
    pub name: String,
    pub head_op_id: u64,
    pub thread_id: String,
}

/// Sanitized line-anchored review comment or staged mobile draft.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaComment {
    pub id: u64,
    pub file_path: String,
    pub line_1based: u32,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Companion Zed Delta state keeping the frozen 8-symbol `srx_mobile.h` C-ABI unchanged.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileDeltaHubState {
    pub active_worktree_id: String,
    pub ops: Vec<MobileDeltaOp>,
    pub worktrees: Vec<MobileDeltaWorktree>,
    pub comments: Vec<MobileDeltaComment>,
    pub comment_drafts: Vec<MobileDeltaComment>,
    next_draft_id: u64,
}

impl MobileDeltaHubState {
    /// Syncs a sanitized [`srx_proto::DeltaSnapshotResp`] bounded to mobile caps.
    pub fn sync_snapshot(&mut self, snap: &srx_proto::DeltaSnapshotResp) {
        self.active_worktree_id =
            MobilePostureState::sanitize_lane_b_preview(&snap.active_worktree_id);
        self.worktrees = snap
            .worktrees
            .iter()
            .take(MAX_MOBILE_DELTA_WORKTREES)
            .map(|wt| MobileDeltaWorktree {
                id: MobilePostureState::sanitize_lane_b_preview(&wt.id),
                name: MobilePostureState::sanitize_lane_b_preview(&wt.name),
                head_op_id: wt.head_op_id,
                thread_id: MobilePostureState::sanitize_lane_b_preview(&wt.thread_id),
            })
            .collect();
        self.ops = snap
            .ops
            .iter()
            .rev()
            .take(MAX_MOBILE_DELTA_OPS)
            .rev()
            .map(|op| MobileDeltaOp {
                op_id: op.op_id,
                worktree_id: MobilePostureState::sanitize_lane_b_preview(&op.worktree_id),
                author_label: MobilePostureState::sanitize_lane_b_preview(&op.author_label),
                file_path: MobilePostureState::sanitize_lane_b_preview(&op.file_path),
                line_start: op.line_start,
                line_end: op.line_end,
                summary: MobilePostureState::sanitize_lane_b_preview(&op.summary),
            })
            .collect();
        self.comments = snap
            .comments
            .iter()
            .take(MAX_MOBILE_DELTA_COMMENTS)
            .map(|c| MobileDeltaComment {
                id: c.id,
                file_path: MobilePostureState::sanitize_lane_b_preview(&c.file_path),
                line_1based: u32::try_from(c.line_1based).unwrap_or(u32::MAX),
                author: MobilePostureState::sanitize_lane_b_preview(&c.author),
                body: MobilePostureState::sanitize_lane_b_preview(&c.body),
                resolved: c.resolved,
            })
            .collect();
    }

    /// Selects an active virtual worktree if present in the synced snapshot.
    pub fn select_worktree(&mut self, id: &str) -> bool {
        if self.worktrees.iter().any(|w| w.id == id) {
            self.active_worktree_id = id.to_owned();
            true
        } else {
            false
        }
    }

    /// Stages an offline line-anchored review comment draft (refused on TV kiosks).
    pub fn stage_comment_draft(
        &mut self,
        file: &str,
        line: u32,
        body: &str,
        kiosk_tv: bool,
    ) -> Result<usize, MobileError> {
        if kiosk_tv {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        if file.is_empty() || line == 0 || self.comment_drafts.len() >= MAX_MOBILE_DELTA_COMMENTS {
            return Err(MobileError::Codec(
                "invalid mobile Delta comment draft".to_owned(),
            ));
        }
        let clean_body = MobilePostureState::sanitize_lane_b_preview(body);
        if clean_body.is_empty() {
            return Err(MobileError::Codec(
                "empty mobile Delta comment draft".to_owned(),
            ));
        }
        self.next_draft_id = self.next_draft_id.saturating_add(1);
        self.comment_drafts.push(MobileDeltaComment {
            id: self.next_draft_id,
            file_path: MobilePostureState::sanitize_lane_b_preview(file),
            line_1based: line,
            author: "mobile".to_owned(),
            body: clean_body,
            resolved: false,
        });
        Ok(self.comment_drafts.len())
    }

    /// Validates a self-hosted `srx://thread/<id>?relay=<url>` link, refusing proprietary clouds and SSRF targets.
    pub fn validate_share_link(link: &str) -> Result<(String, String), MobileError> {
        let trimmed = link.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .any(|c| c.is_control() || srx_policy::is_invisible_format(c))
        {
            return Err(MobileError::Codec("invalid Delta share link".to_owned()));
        }
        let Some(rest) = trimmed.strip_prefix("srx://thread/") else {
            return Err(MobileError::Codec(
                "share link must use srx://thread/ scheme".to_owned(),
            ));
        };
        let Some((thread_id, relay_url)) = rest.split_once("?relay=") else {
            return Err(MobileError::Codec(
                "share link missing ?relay= parameter".to_owned(),
            ));
        };
        if thread_id.is_empty()
            || thread_id.len() > 128
            || thread_id == "."
            || thread_id == ".."
            || thread_id.contains("..")
            || !thread_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(MobileError::Codec(
                "invalid thread ID in share link".to_owned(),
            ));
        }
        let validated = srx_policy::validate_relay_authority(relay_url)
            .map_err(|err| MobileError::Codec(err.to_string()))?;
        Ok((thread_id.to_owned(), validated.canonical_url))
    }
}

#[cfg(test)]
mod mobile_delta_tests {
    use super::*;
    use srx_proto::{DeltaCommentDto, DeltaOpDto, DeltaSnapshotResp, DeltaWorktreeDto};

    #[test]
    fn mobile_delta_hub_syncs_sanitizes_blocks_kiosk_and_refuses_clouds() {
        let mut hub = MobileDeltaHubState::default();
        hub.sync_snapshot(&DeltaSnapshotResp {
            active_worktree_id: "vwt-1".to_owned(),
            worktrees: vec![DeltaWorktreeDto {
                id: "vwt-1".to_owned(),
                name: "main".to_owned(),
                base_op_id: 0,
                head_op_id: 1,
                parent_worktree_id: None,
                thread_id: "thread-1".to_owned(),
                active_files: vec!["src/lib.rs".to_owned()],
                materialized_git_branch: None,
            }],
            ops: vec![DeltaOpDto {
                op_id: 1,
                parent_op_ids: Vec::new(),
                thread_id: "thread-1".to_owned(),
                turn_id: 1,
                worktree_id: "vwt-1".to_owned(),
                author_kind: "agent".to_owned(),
                author_label: "local".to_owned(),
                acp_source: Some("srx".to_owned()),
                change_id_hex: "0".repeat(32),
                patch_hash_hex: "a".repeat(64),
                prompt_digest_hex: "b".repeat(64),
                file_path: "src/lib.rs".to_owned(),
                line_start: 1,
                line_end: 4,
                line_delta: 2,
                summary: "Clean\u{202E} edit".to_owned(),
                timestamp_ns: 10,
            }],
            comments: vec![DeltaCommentDto {
                id: 7,
                thread_id: "thread-1".to_owned(),
                file_path: "src/lib.rs".to_owned(),
                line_1based: 2,
                op_id: 1,
                author: "rev".to_owned(),
                body: "Check\u{202E} edge".to_owned(),
                resolved: false,
            }],
        });
        assert!(hub.select_worktree("vwt-1"));
        assert!(!hub.select_worktree("vwt-missing"));
        assert!(!hub.ops[0].summary.contains('\u{202E}'));
        assert!(!hub.comments[0].body.contains('\u{202E}'));
        assert!(
            hub.stage_comment_draft("src/lib.rs", 3, "lgtm", true)
                .is_err()
        );
        assert_eq!(
            hub.stage_comment_draft("src/lib.rs", 3, "lgtm", false).ok(),
            Some(1)
        );
        for bad in [
            "srx://thread/t1?relay=https://delta.dev/r",
            "srx://thread/t1?relay=https://api.zed.dev/r",
            "srx://thread/t1?relay=https://zed.industries/r",
            "srx://thread/t1?relay=http://127.0.0.1/r",
            "srx://thread/t1?relay=http://[::1]:8080/r",
            "srx://thread/t1?relay=https://169.254.169.254/latest",
            "srx://thread/t1?relay=https://ok@delta.dev/r",
            "srx://thread/../bad?relay=https://relay.example.org",
            "srx://thread/t1\u{202E}?relay=https://relay.example.org",
        ] {
            assert!(
                MobileDeltaHubState::validate_share_link(bad).is_err(),
                "expected refusal for {bad}"
            );
        }
        assert_eq!(
            MobileDeltaHubState::validate_share_link(
                "srx://thread/t1?relay=https://relay.example.org"
            )
            .ok(),
            Some(("t1".to_owned(), "https://relay.example.org".to_owned()))
        );
    }
}

#[cfg(test)]
mod posture_tests {
    use super::*;
    use srx_kit::{
        AIRGAP_BADGE_LOCAL, PROXIMITY_BADGE_ACTIVE, PROXIMITY_CONTROLLER_POWER_DISCLOSURE,
        PROXIMITY_HOSTNAME_EXPOSURE_WARNING,
    };
    use srx_proto::HostRadioAdvisory;

    #[test]
    fn mobile_posture_defaults_and_enforces_airgap_override() -> Result<(), MobileError> {
        let mut posture = MobilePostureState::default();
        assert_eq!(posture.airgap.egress_tier, EgressTier::AirgapLocal);
        assert!(!posture.proximity.radio_active);
        assert_eq!(posture.posture_badges(), vec![AIRGAP_BADGE_LOCAL]);

        posture.apply_proximity(ProximitySurfaceView::active(3_600, None));
        assert!(!posture.proximity.radio_active);
        assert_eq!(posture.posture_badges(), vec![AIRGAP_BADGE_LOCAL]);

        // Untrusted JSON claiming AirgapLocal + active proximity/mesh must fail closed on decode.
        let forged = MobilePostureState {
            airgap: AirgapSurfaceView::from_posture(
                EgressTier::AirgapLocal,
                HostRadioAdvisory::Clear,
            ),
            proximity: ProximitySurfaceView::active(900, None),
            mesh: MeshBannerState {
                enabled: true,
                paused_until_ns: None,
                hold_reason: None,
                peers: Vec::new(),
            },
        };
        let raw = forged.to_json_bytes()?;
        let sanitized = MobilePostureState::from_json_bytes(&raw)?;
        assert!(!sanitized.proximity.radio_active);
        assert!(!sanitized.mesh.enabled);
        assert_eq!(sanitized.mesh_badge_label(), None);
        assert_eq!(sanitized.posture_badges(), vec![AIRGAP_BADGE_LOCAL]);

        // Switching to LanVpnMesh allows active proximity with mandatory disclosures.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Partial,
        ));
        posture.apply_proximity(ProximitySurfaceView::active(1_800, None));
        assert!(posture.proximity.radio_active);
        assert_eq!(
            posture.posture_badges(),
            vec!["LAN:MESH", PROXIMITY_BADGE_ACTIVE]
        );
        assert_eq!(
            posture.proximity.hostname_exposure_warning,
            PROXIMITY_HOSTNAME_EXPOSURE_WARNING
        );
        assert_eq!(
            posture.proximity.controller_power_disclosure,
            PROXIMITY_CONTROLLER_POWER_DISCLOSURE
        );

        let rt = MobilePostureState::from_json_bytes(&posture.to_json_bytes()?)?;
        assert_eq!(rt, posture);

        assert_eq!(
            MobilePostureState::sanitize_lane_b_preview("\x1b[31m+ok\x1b[0m\u{202E}txt\x00"),
            "+oktxt"
        );
        Ok(())
    }

    #[test]
    fn mobile_posture_mesh_enforces_airgap_override_sanitizes_peers_and_keeps_abi_frozen()
    -> Result<(), MobileError> {
        use srx_kit::MeshPeerBadge;
        use srx_proto::MeshTrustTier;

        let active = MeshBannerState {
            enabled: true,
            paused_until_ns: None,
            hold_reason: None,
            peers: vec![MeshPeerBadge {
                peer_short_id: "\x1b[31mdeadbeef\x1b[0m\u{202E}".to_owned(),
                trust_tier: MeshTrustTier::PersonalFleet,
                online: true,
                active_device: Some("gpu\x00-0".to_owned()),
            }],
        };

        // Default AirgapLocal blocks apply_mesh and forged JSON decode.
        let mut posture = MobilePostureState::default();
        posture.apply_mesh(active.clone());
        assert!(!posture.mesh.enabled);
        assert_eq!(posture.mesh_badge_label(), None);

        // Switching to LanVpnMesh sanitizes peer labels and exposes MESH:1P.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Partial,
        ));
        posture.apply_mesh(active.clone());
        assert_eq!(posture.mesh_badge_label().as_deref(), Some("MESH:1P"));
        assert_eq!(posture.mesh.peers[0].peer_short_id, "deadbeef");
        assert_eq!(
            posture.mesh.peers[0].active_device.as_deref(),
            Some("gpu-0")
        );

        let rt = MobilePostureState::from_json_bytes(&posture.to_json_bytes()?)?;
        assert_eq!(rt.mesh_badge_label().as_deref(), Some("MESH:1P"));
        assert_eq!(rt.mesh.peers[0].peer_short_id, "deadbeef");

        let mut paused = active;
        paused.paused_until_ns = Some(42);
        posture.apply_mesh(paused);
        assert_eq!(posture.mesh_badge_label().as_deref(), Some("MESH:PAUSED"));

        // Switching back to AirgapLocal clears mesh state immediately.
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::AirgapLocal,
            HostRadioAdvisory::Clear,
        ));
        assert!(!posture.mesh.enabled);
        assert!(posture.mesh.peers.is_empty());
        assert_eq!(posture.mesh_badge_label(), None);

        // Legacy JSON without "mesh" field decodes cleanly via #[serde(default)].
        let mut legacy_val: serde_json::Value =
            serde_json::from_slice(&posture.to_json_bytes()?)
                .map_err(|e| MobileError::Codec(format!("parse posture json: {e}")))?;
        if let Some(obj) = legacy_val.as_object_mut() {
            obj.remove("mesh");
        }
        let legacy = serde_json::to_vec(&legacy_val)
            .map_err(|e| MobileError::Codec(format!("encode legacy json: {e}")))?;
        let decoded_legacy = MobilePostureState::from_json_bytes(&legacy)?;
        assert!(!decoded_legacy.mesh.enabled);
        assert_eq!(crate::SRX_MOBILE_ABI_VERSION, 1);
        Ok(())
    }

    #[test]
    fn mobile_proximity_disclosures_and_dtn_spool_enforce_bounds() -> Result<(), MobileError> {
        let mut posture = MobilePostureState::default();
        assert!(posture.proximity_disclosures().is_empty());
        posture.apply_airgap(AirgapSurfaceView::from_posture(
            EgressTier::LanVpnMesh,
            HostRadioAdvisory::Partial,
        ));
        posture.apply_proximity(ProximitySurfaceView::active(600, None));
        let lines = posture.proximity_disclosures();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("0x2A00"));
        assert!(lines[1].contains("Bluetooth controller"));
        assert!(lines[2].contains("600s"));
        assert!(lines[3].contains("srx bundle export --change <id>"));

        posture.apply_proximity(ProximitySurfaceView::active(600, None).with_dtn_telemetry(
            Some("gatt".to_owned()),
            3,
            1,
            2,
            0,
        ));
        assert_eq!(
            posture.dtn_spool_summary().as_deref(),
            Some("[BLE:GATT] q=3 ctrl=1 bulk=2 tomb=0")
        );
        let tel_lines = posture.proximity_disclosures();
        assert_eq!(tel_lines.len(), 5);
        assert_eq!(tel_lines[4], "[BLE:GATT] q=3 ctrl=1 bulk=2 tomb=0");

        let mut spool = MobileDtnSpoolQueue::default();
        let now_ns = 1_000_000i64;
        assert_eq!(spool.control_and_bulk_counts(), (0, 0));
        // AirgapLocal rejects enqueue.
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [1u8; 16],
                        payload: b"a".to_vec(),
                        expires_ns: now_ns + 500,
                    },
                    EgressTier::AirgapLocal,
                    now_ns,
                )
                .is_err()
        );
        // Expired rejects.
        assert!(matches!(
            spool.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [2u8; 16],
                    payload: b"a".to_vec(),
                    expires_ns: now_ns,
                },
                EgressTier::LanVpnMesh,
                now_ns,
            ),
            Err(MobileError::PairingExpired)
        ));
        // Oversize rejects.
        assert!(matches!(
            spool.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: [3u8; 16],
                    payload: vec![0u8; MOBILE_DTN_MAX_ITEM_BYTES + 1],
                    expires_ns: now_ns + 500,
                },
                EgressTier::LanVpnMesh,
                now_ns,
            ),
            Err(MobileError::PushBoxTooLarge { .. })
        ));
        // Valid enqueue + replay reject.
        let item = MobileDtnSpoolItem {
            envelope_id: [4u8; 16],
            payload: vec![0x42u8; 64],
            expires_ns: now_ns + 500,
        };
        spool.enqueue(item.clone(), EgressTier::LanVpnMesh, now_ns)?;
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.total_bytes(), 64);
        assert_eq!(spool.control_and_bulk_counts(), (1, 0));
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [9u8; 16],
                payload: vec![0x99u8; 4_097],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        assert_eq!(spool.control_and_bulk_counts(), (1, 1));
        assert!(matches!(
            spool.enqueue(item, EgressTier::LanVpnMesh, now_ns),
            Err(MobileError::NonceReplayed)
        ));
        // Clear on airgap/suspend zeroes buffer and drops entries.
        spool.clear_on_airgap_or_suspend();
        assert!(spool.is_empty());
        assert_eq!(spool.total_bytes(), 0);
        // TTL eviction works.
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: [5u8; 16],
                payload: vec![0x11u8; 16],
                expires_ns: now_ns + 100,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        assert_eq!(spool.evict_expired(now_ns + 200), 1);
        assert!(spool.is_empty());

        // Reject invalid timestamp, zero envelope id, and empty payload.
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [6u8; 16],
                        payload: vec![1u8; 8],
                        expires_ns: 100,
                    },
                    EgressTier::LanVpnMesh,
                    0,
                )
                .is_err()
        );
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [0u8; 16],
                        payload: vec![1u8; 8],
                        expires_ns: now_ns + 500,
                    },
                    EgressTier::LanVpnMesh,
                    now_ns,
                )
                .is_err()
        );
        assert!(
            spool
                .enqueue(
                    MobileDtnSpoolItem {
                        envelope_id: [7u8; 16],
                        payload: Vec::new(),
                        expires_ns: now_ns + 500,
                    },
                    EgressTier::LanVpnMesh,
                    now_ns,
                )
                .is_err()
        );

        // Control (<= 4 KiB) preempts earlier Bulk (> 4 KiB) in pop_next_prioritized.
        let bulk_id = [0xA1u8; 16];
        let ctrl_id = [0xB2u8; 16];
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: bulk_id,
                payload: vec![0xBBu8; 4_200],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;
        spool.enqueue(
            MobileDtnSpoolItem {
                envelope_id: ctrl_id,
                payload: vec![0xCCu8; 64],
                expires_ns: now_ns + 500,
            },
            EgressTier::LanVpnMesh,
            now_ns,
        )?;

        // Surface view attaches live telemetry only when radio is active with valid transport.
        let active_view = ProximitySurfaceView::active(60, None);
        let l2cap_view = spool.to_surface_view(&active_view, "l2cap_coc");
        assert_eq!(l2cap_view.transport_mode.as_deref(), Some("l2cap_coc"));
        assert_eq!(l2cap_view.spool_queued, 2);
        assert_eq!(l2cap_view.spool_control, 1);
        assert_eq!(l2cap_view.spool_bulk, 1);
        assert_eq!(l2cap_view.spool_tombstones, 0);
        let disabled_view = spool.to_surface_view(&ProximitySurfaceView::disabled(), "l2cap_coc");
        assert_eq!(disabled_view.transport_mode, None);
        let bad_transport_view = spool.to_surface_view(&active_view, "bluetooth_classic");
        assert_eq!(bad_transport_view.transport_mode, None);

        let first = spool.pop_next_prioritized(now_ns);
        assert_eq!(first.as_ref().map(|i| i.envelope_id), Some(ctrl_id));
        assert_eq!(spool.len(), 1);
        assert_eq!(spool.total_bytes(), 4_200);

        // Tombstone rejects zero id, purges buffered bulk item, and blocks replay.
        assert!(!spool.mark_tombstoned([0u8; 16]));
        assert!(spool.mark_tombstoned(bulk_id));
        assert!(spool.is_empty());
        assert_eq!(spool.total_bytes(), 0);
        assert_eq!(spool.tombstone_count(), 1);
        assert!(matches!(
            spool.enqueue(
                MobileDtnSpoolItem {
                    envelope_id: bulk_id,
                    payload: vec![0xBBu8; 4_200],
                    expires_ns: now_ns + 500,
                },
                EgressTier::LanVpnMesh,
                now_ns,
            ),
            Err(MobileError::NonceReplayed)
        ));
        spool.clear_on_airgap_or_suspend();
        assert_eq!(spool.tombstone_count(), 0);
        Ok(())
    }
}

/// Maximum file sections stored inside [`MobileDiffTriageState`].
pub const MAX_MOBILE_DIFF_SECTIONS: usize = 128;
/// Maximum lines stored inside one [`MobileDiffSection`].
pub const MAX_MOBILE_DIFF_LINES_PER_SECTION: usize = 400;
/// Maximum steps stored inside [`MobilePlanChecklistState`].
pub const MAX_MOBILE_PLAN_STEPS: usize = 128;

/// One risk-classified unified diff section for mobile and tablet review.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileDiffSection {
    pub path: String,
    pub risk_label: String,
    pub folded: bool,
    pub lines: Vec<String>,
}

impl Default for MobileDiffSection {
    fn default() -> Self {
        Self {
            path: String::new(),
            risk_label: srx_kit::DiffHunkRisk::Normal.label().to_owned(),
            folded: false,
            lines: Vec::new(),
        }
    }
}

impl MobileDiffSection {
    /// Recomputes the canonical [`srx_kit::DiffHunkRisk`] for this section.
    #[must_use]
    pub fn risk(&self) -> srx_kit::DiffHunkRisk {
        let joined = self.lines.join("\n");
        srx_kit::classify_hunk_risk(&self.path, &joined)
    }
}

/// Risk-sorted diff triage state with automatic boilerplate folding.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileDiffTriageState {
    pub sections: Vec<MobileDiffSection>,
    pub truncated: bool,
}

impl MobileDiffTriageState {
    /// Parses a unified diff, scrubs Lane B text, classifies risk, and auto-folds boilerplate.
    #[must_use]
    pub fn from_unified_diff(diff_utf8: &str) -> Self {
        let mut raw_sections: Vec<(String, Vec<String>)> = Vec::new();
        let mut cur_path = "diff".to_owned();
        let mut cur_lines: Vec<String> = Vec::new();
        let mut truncated = false;

        for line in diff_utf8.lines() {
            if let Some(rest) = line.strip_prefix("diff --git ") {
                if !cur_lines.is_empty() {
                    if raw_sections.len() < MAX_MOBILE_DIFF_SECTIONS {
                        raw_sections.push((
                            std::mem::take(&mut cur_path),
                            std::mem::take(&mut cur_lines),
                        ));
                    } else {
                        truncated = true;
                        cur_lines.clear();
                    }
                }
                let next_path = rest
                    .split_once(" b/")
                    .map(|(_, b)| b.trim())
                    .unwrap_or_else(|| rest.trim());
                cur_path = MobilePostureState::sanitize_lane_b_preview(next_path);
                if cur_lines.len() < MAX_MOBILE_DIFF_LINES_PER_SECTION {
                    cur_lines.push(MobilePostureState::sanitize_lane_b_preview(line));
                } else {
                    truncated = true;
                }
            } else {
                if cur_path == "diff"
                    && let Some(path) = line.strip_prefix("+++ b/")
                {
                    let clean = MobilePostureState::sanitize_lane_b_preview(path.trim());
                    if !clean.is_empty() {
                        cur_path = clean;
                    }
                }
                if cur_lines.len() < MAX_MOBILE_DIFF_LINES_PER_SECTION {
                    cur_lines.push(MobilePostureState::sanitize_lane_b_preview(line));
                } else {
                    truncated = true;
                }
            }
        }
        if !cur_lines.is_empty() {
            if raw_sections.len() < MAX_MOBILE_DIFF_SECTIONS {
                raw_sections.push((cur_path, cur_lines));
            } else {
                truncated = true;
            }
        }

        let mut sections: Vec<MobileDiffSection> = raw_sections
            .into_iter()
            .map(|(path, lines)| {
                let joined = lines.join("\n");
                let risk = srx_kit::classify_hunk_risk(&path, &joined);
                MobileDiffSection {
                    path,
                    risk_label: risk.label().to_owned(),
                    folded: risk == srx_kit::DiffHunkRisk::Boilerplate,
                    lines,
                }
            })
            .collect();
        sections.sort_by_key(MobileDiffSection::risk);
        Self {
            sections,
            truncated,
        }
    }

    /// Returns `(high, normal, boilerplate)` section counts.
    #[must_use]
    pub fn risk_counts(&self) -> (usize, usize, usize) {
        let mut high = 0usize;
        let mut normal = 0usize;
        let mut boilerplate = 0usize;
        for section in &self.sections {
            match section.risk() {
                srx_kit::DiffHunkRisk::High => high += 1,
                srx_kit::DiffHunkRisk::Normal => normal += 1,
                srx_kit::DiffHunkRisk::Boilerplate => boilerplate += 1,
            }
        }
        (high, normal, boilerplate)
    }

    /// Toggles the folded state for `index` and returns the new state.
    pub fn toggle_fold(&mut self, index: usize) -> bool {
        let Some(section) = self.sections.get_mut(index) else {
            return false;
        };
        section.folded = !section.folded;
        section.folded
    }

    /// Expands all diff sections.
    pub fn expand_all(&mut self) {
        for section in &mut self.sections {
            section.folded = false;
        }
    }

    /// Folds all boilerplate diff sections.
    pub fn fold_boilerplate(&mut self) {
        for section in &mut self.sections {
            if section.risk() == srx_kit::DiffHunkRisk::Boilerplate {
                section.folded = true;
            }
        }
    }

    /// Encodes diff triage state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self).map_err(|e| MobileError::Codec(format!("encode diff triage: {e}")))
    }

    /// Decodes diff triage state from JSON, sanitizes strings, and recomputes risk labels.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let mut decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode diff triage: {e}")))?;
        if decoded.sections.len() > MAX_MOBILE_DIFF_SECTIONS {
            decoded.sections.truncate(MAX_MOBILE_DIFF_SECTIONS);
            decoded.truncated = true;
        }
        for section in &mut decoded.sections {
            section.path = MobilePostureState::sanitize_lane_b_preview(&section.path);
            if section.lines.len() > MAX_MOBILE_DIFF_LINES_PER_SECTION {
                section.lines.truncate(MAX_MOBILE_DIFF_LINES_PER_SECTION);
                decoded.truncated = true;
            }
            for line in &mut section.lines {
                *line = MobilePostureState::sanitize_lane_b_preview(line);
            }
            let risk = section.risk();
            section.risk_label = risk.label().to_owned();
        }
        decoded.sections.sort_by_key(MobileDiffSection::risk);
        Ok(decoded)
    }
}

/// Ambient token, USD spend, and circuit-breaker status mirrored to companion surfaces.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobileAmbientUsageState {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_usd_micros: u64,
    pub task_usd_cap_micros: u64,
    pub breaker_state: String,
    pub badge_label: String,
    pub alert: bool,
}

impl MobileAmbientUsageState {
    /// Formats a sanitized ambient usage state from raw telemetry values.
    #[must_use]
    pub fn from_usage(
        prompt_tokens: u64,
        completion_tokens: u64,
        total_usd_micros: u64,
        task_usd_cap_micros: u64,
        breaker_state: &str,
    ) -> Self {
        let clean_breaker = MobilePostureState::sanitize_lane_b_preview(breaker_state);
        let (badge_label, alert) = srx_kit::format_ambient_usage_badge(
            prompt_tokens,
            completion_tokens,
            total_usd_micros,
            task_usd_cap_micros,
            &clean_breaker,
        );
        Self {
            prompt_tokens,
            completion_tokens,
            total_usd_micros,
            task_usd_cap_micros,
            breaker_state: clean_breaker,
            badge_label,
            alert,
        }
    }

    /// Builds ambient usage state directly from a daemon [`srx_proto::UsageSummaryResp`].
    #[must_use]
    pub fn from_usage_resp(resp: &srx_proto::UsageSummaryResp) -> Self {
        Self::from_usage(
            resp.prompt_tokens,
            resp.completion_tokens,
            resp.total_usd_micros,
            resp.task_usd_cap_micros,
            &resp.circuit_breaker_state,
        )
    }

    /// Encodes ambient usage state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self)
            .map_err(|e| MobileError::Codec(format!("encode ambient usage: {e}")))
    }

    /// Decodes ambient usage state from JSON and recomputes `badge_label` and `alert`.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode ambient usage: {e}")))?;
        Ok(Self::from_usage(
            decoded.prompt_tokens,
            decoded.completion_tokens,
            decoded.total_usd_micros,
            decoded.task_usd_cap_micros,
            &decoded.breaker_state,
        ))
    }
}

/// One selectable proposal step inside [`MobilePlanChecklistState`].
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePlanStep {
    pub id: String,
    pub op_tag: String,
    pub summary: String,
    pub selected: bool,
}

/// Editable Plan Preview checklist with fail-closed taint and declassification gating.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MobilePlanChecklistState {
    pub steps: Vec<MobilePlanStep>,
    pub cursor: usize,
    pub has_tainted_sources: bool,
    pub declassification_confirmed: bool,
}

impl MobilePlanChecklistState {
    /// Creates a bounded, sanitized checklist with declassification unconfirmed by default.
    #[must_use]
    pub fn new(steps: Vec<MobilePlanStep>, has_tainted_sources: bool) -> Self {
        let clean_steps: Vec<MobilePlanStep> = steps
            .into_iter()
            .take(MAX_MOBILE_PLAN_STEPS)
            .map(|step| MobilePlanStep {
                id: MobilePostureState::sanitize_lane_b_preview(&step.id),
                op_tag: MobilePostureState::sanitize_lane_b_preview(&step.op_tag),
                summary: MobilePostureState::sanitize_lane_b_preview(&step.summary),
                selected: step.selected,
            })
            .collect();
        Self {
            steps: clean_steps,
            cursor: 0,
            has_tainted_sources,
            declassification_confirmed: false,
        }
    }

    /// Moves the selection cursor with modular wrap-around.
    pub fn move_cursor(&mut self, delta: isize) {
        let len = self.steps.len();
        if len == 0 {
            self.cursor = 0;
            return;
        }
        let len_i = isize::try_from(len).unwrap_or(isize::MAX);
        let cur_i = isize::try_from(self.cursor.min(len - 1)).unwrap_or(0);
        let next = (cur_i.saturating_add(delta % len_i) + len_i) % len_i;
        self.cursor = usize::try_from(next).unwrap_or(0);
    }

    /// Toggles selection for `index` and returns the new selection state.
    pub fn toggle_index(&mut self, index: usize) -> Option<bool> {
        let step = self.steps.get_mut(index)?;
        step.selected = !step.selected;
        Some(step.selected)
    }

    /// Toggles selection for the step under the current cursor.
    pub fn toggle_cursor(&mut self) -> Option<bool> {
        self.toggle_index(self.cursor)
    }

    /// Selects every plan step.
    pub fn select_all(&mut self) {
        for step in &mut self.steps {
            step.selected = true;
        }
    }

    /// Clears selection on every plan step.
    pub fn clear_all(&mut self) {
        for step in &mut self.steps {
            step.selected = false;
        }
    }

    /// Counts currently selected plan steps.
    #[must_use]
    pub fn selected_count(&self) -> usize {
        self.steps.iter().filter(|s| s.selected).count()
    }

    /// Returns total step count in the checklist.
    #[must_use]
    pub fn total_count(&self) -> usize {
        self.steps.len()
    }

    /// Returns IDs of all selected steps in display order.
    #[must_use]
    pub fn selected_ids(&self) -> Vec<String> {
        self.steps
            .iter()
            .filter(|s| s.selected)
            .map(|s| s.id.clone())
            .collect()
    }

    /// Records explicit operator confirmation for tainted external sources.
    pub fn confirm_declassification(&mut self) {
        self.declassification_confirmed = true;
    }

    /// Returns `true` when at least one step is selected and taint gating is satisfied.
    #[must_use]
    pub fn can_apply(&self) -> bool {
        self.selected_count() > 0 && (!self.has_tainted_sources || self.declassification_confirmed)
    }

    /// Encodes plan checklist state as UTF-8 JSON bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, MobileError> {
        serde_json::to_vec(self)
            .map_err(|e| MobileError::Codec(format!("encode plan checklist: {e}")))
    }

    /// Decodes plan checklist state from JSON, bounds lengths, scrubs text, and clamps cursor.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, MobileError> {
        let mut decoded: Self = serde_json::from_slice(bytes)
            .map_err(|e| MobileError::Codec(format!("decode plan checklist: {e}")))?;
        decoded.steps.truncate(MAX_MOBILE_PLAN_STEPS);
        for step in &mut decoded.steps {
            step.id = MobilePostureState::sanitize_lane_b_preview(&step.id);
            step.op_tag = MobilePostureState::sanitize_lane_b_preview(&step.op_tag);
            step.summary = MobilePostureState::sanitize_lane_b_preview(&step.summary);
        }
        decoded.cursor = if decoded.steps.is_empty() {
            0
        } else {
            decoded.cursor.min(decoded.steps.len() - 1)
        };
        Ok(decoded)
    }
}

#[cfg(test)]
mod ux_parity_tests {
    use super::*;
    use crate::TvResolution;

    #[test]
    fn tv_focus_controller_rail_memory_restores_per_row_column_and_clamps()
    -> Result<(), MobileError> {
        let mut tv = TvFocusController::new(
            TvSafeArea {
                resolution: TvResolution::Uhd4k,
                overscan_margin_pct: 5,
            },
            4,
            3,
        );
        // Move to (row 0, col 3) via rail stepping.
        let _ = tv.step_rail(DpadDirection::Right)?;
        let _ = tv.step_rail(DpadDirection::Right)?;
        let idx = tv.step_rail(DpadDirection::Right)?;
        assert_eq!((tv.focus_row, tv.focus_col, idx), (0, 3, 3));
        assert_eq!(tv.last_col_for_row(0), Some(3));

        // Step down to row 1 (inherits col 3), then move left to col 1.
        let _ = tv.step_rail(DpadDirection::Down)?;
        assert_eq!((tv.focus_row, tv.focus_col), (1, 3));
        let _ = tv.step_rail(DpadDirection::Left)?;
        let _ = tv.step_rail(DpadDirection::Left)?;
        assert_eq!((tv.focus_row, tv.focus_col), (1, 1));
        assert_eq!(tv.last_col_for_row(1), Some(1));

        // Step back up to row 0: restores remembered col 3.
        let _ = tv.step_rail(DpadDirection::Up)?;
        assert_eq!((tv.focus_row, tv.focus_col), (0, 3));

        // Original spatial `step` moves vertically without restoring row memory.
        let _ = tv.step(DpadDirection::Down)?;
        assert_eq!((tv.focus_row, tv.focus_col), (1, 3));

        tv.clear_row_memory();
        assert_eq!(tv.last_col_for_row(0), None);
        assert_eq!(tv.last_col_for_row(1), None);
        Ok(())
    }

    #[test]
    fn mobile_diff_triage_sorts_by_risk_autofolds_boilerplate_and_resists_json_downgrade()
    -> Result<(), MobileError> {
        let diff = "\
diff --git a/Cargo.lock b/Cargo.lock
@@ -1 +1 @@
+checksum = \"abc\"
diff --git a/src/lib.rs b/src/lib.rs
@@ -1 +1 @@
+pub fn \x1b[32mok\x1b[0m\u{202E}() {}
diff --git a/policies/main.cedar b/policies/main.cedar
@@ -1 +1 @@
+permit(principal);
";
        let mut triage = MobileDiffTriageState::from_unified_diff(diff);
        assert_eq!(triage.risk_counts(), (1, 1, 1));
        assert_eq!(triage.sections[0].path, "policies/main.cedar");
        assert_eq!(triage.sections[0].risk_label, "HIGH");
        assert!(!triage.sections[0].folded);
        assert_eq!(triage.sections[1].path, "src/lib.rs");
        assert!(!triage.sections[1].folded);
        assert!(triage.sections[1].lines[2].contains("ok()"));
        assert!(!triage.sections[1].lines[2].contains('\u{202E}'));
        assert_eq!(triage.sections[2].path, "Cargo.lock");
        assert_eq!(triage.sections[2].risk_label, "AUTO-FOLD");
        assert!(triage.sections[2].folded);

        assert!(!triage.toggle_fold(2));
        triage.fold_boilerplate();
        assert!(triage.sections[2].folded);
        triage.expand_all();
        assert!(!triage.sections[2].folded);

        // Forged JSON downgrading cedar risk label to "STD" must be recomputed back to "HIGH".
        let mut forged = triage.clone();
        forged.sections[0].risk_label = "STD".to_owned();
        let rt = MobileDiffTriageState::from_json_bytes(&forged.to_json_bytes()?)?;
        assert_eq!(rt.sections[0].risk_label, "HIGH");
        Ok(())
    }

    #[test]
    fn mobile_ambient_usage_formats_alerts_and_resists_json_alert_spoof() -> Result<(), MobileError>
    {
        let ok = MobileAmbientUsageState::from_usage(800, 100, 100_000, 500_000, "closed");
        assert_eq!(ok.badge_label, "900 tok · $0.10/$0.50");
        assert!(!ok.alert);

        let near_cap = MobileAmbientUsageState::from_usage(10_000, 2_500, 420_000, 500_000, "ok");
        assert_eq!(near_cap.badge_label, "12.5k tok · $0.42/$0.50");
        assert!(near_cap.alert);

        let resp = srx_proto::UsageSummaryResp {
            active_model: "local".to_owned(),
            prompt_tokens: 1_500_000,
            completion_tokens: 0,
            total_usd_micros: 1_230_000,
            task_usd_cap_micros: 0,
            campaign_usd_cap_micros: 0,
            active_sessions: 1,
            active_schedules: 0,
            circuit_breaker_state: "open".to_owned(),
        };
        let mut open = MobileAmbientUsageState::from_usage_resp(&resp);
        assert_eq!(open.badge_label, "1.5M tok · $1.23 [OPEN]");
        assert!(open.alert);

        // Forged JSON setting alert = false must fail closed on decode.
        open.alert = false;
        open.badge_label = "spoofed".to_owned();
        let rt = MobileAmbientUsageState::from_json_bytes(&open.to_json_bytes()?)?;
        assert!(rt.alert);
        assert_eq!(rt.badge_label, "1.5M tok · $1.23 [OPEN]");
        Ok(())
    }

    #[test]
    fn mobile_plan_checklist_sanitizes_navigates_and_enforces_taint_gate() -> Result<(), MobileError>
    {
        let mut checklist = MobilePlanChecklistState::new(
            vec![
                MobilePlanStep {
                    id: "s1\x00".to_owned(),
                    op_tag: "[CREATE]".to_owned(),
                    summary: "\x1b[31mAdd policy\x1b[0m\u{202E}".to_owned(),
                    selected: true,
                },
                MobilePlanStep {
                    id: "s2".to_owned(),
                    op_tag: "[PATCH]".to_owned(),
                    summary: "Update docs".to_owned(),
                    selected: false,
                },
            ],
            true,
        );
        assert_eq!(checklist.steps[0].id, "s1");
        assert_eq!(checklist.steps[0].summary, "Add policy");
        assert_eq!(checklist.selected_count(), 1);
        assert!(!checklist.can_apply());

        checklist.move_cursor(-1);
        assert_eq!(checklist.cursor, 1);
        assert_eq!(checklist.toggle_cursor(), Some(true));
        assert_eq!(checklist.selected_ids(), vec!["s1", "s2"]);

        checklist.confirm_declassification();
        assert!(checklist.can_apply());

        checklist.clear_all();
        assert!(!checklist.can_apply());
        checklist.select_all();
        assert!(checklist.can_apply());

        let rt = MobilePlanChecklistState::from_json_bytes(&checklist.to_json_bytes()?)?;
        assert_eq!(rt, checklist);
        Ok(())
    }
}

/// All 12 built-in Antigravity workflows available across mobile companion clients.
pub const ANTIGRAVITY_MOBILE_WORKFLOWS: &[&str] = &[
    "/plan",
    "/fast",
    "/btw",
    "/goal",
    "/compact",
    "/schedule",
    "/browser",
    "/grill-me",
    "/teamwork",
    "/learn",
    "/boost",
    "/ask",
];

/// Password-manager vault domains always denied by mobile browser preview controls.
const MOBILE_BLOCKED_VAULT_DOMAINS: &[&str] = &[
    "1password.com",
    "my.1password.com",
    "bitwarden.com",
    "vault.bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "passwords.google.com",
    "proton.me",
];

/// Fail-closed mobile browser URL validator blocking vault domains and non-HTTP(S) schemes.
#[derive(Clone, Debug, Default)]
pub struct MobileBrowserGuard;

impl MobileBrowserGuard {
    /// Checks whether `url` is safe to request from the isolated daemon browser worker.
    pub fn validate_url(url: &str) -> Result<String, &'static str> {
        let trimmed = url.trim();
        if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
            return Err("invalid browser url");
        }
        let lower = trimmed.to_ascii_lowercase();
        let rest = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
            .ok_or("only http or https urls allowed")?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority
            .rsplit('@')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim_end_matches('.');
        if host.is_empty() {
            return Err("missing browser host");
        }
        for blocked in MOBILE_BLOCKED_VAULT_DOMAINS {
            if host == *blocked || host.ends_with(&format!(".{blocked}")) {
                return Err("password manager vault domain blocked");
            }
        }
        Ok(trimmed.to_owned())
    }
}

/// Mobile-side Antigravity ADE settings with fail-closed untrusted tighten-only clamping.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AntigravityMobileSettings {
    pub active_model: String,
    pub thinking_level: String,
    pub preset: String,
    pub sandbox_enabled: bool,
    pub non_workspace_file_access: String,
    pub internet_access: String,
    pub notifications_enabled: bool,
    pub keep_awake: bool,
    pub browser_allowlist: Vec<String>,
}

impl Default for AntigravityMobileSettings {
    fn default() -> Self {
        Self {
            active_model: "local-default".to_owned(),
            thinking_level: "high".to_owned(),
            preset: "request_review".to_owned(),
            sandbox_enabled: true,
            non_workspace_file_access: "ask".to_owned(),
            internet_access: "ask".to_owned(),
            notifications_enabled: true,
            keep_awake: false,
            browser_allowlist: Vec::new(),
        }
    }
}

impl AntigravityMobileSettings {
    fn preset_rank(p: &str) -> u8 {
        match p {
            "strict" => 3,
            "request_review" => 2,
            "proceed_in_sandbox" => 1,
            _ => 0,
        }
    }

    fn access_rank(a: &str) -> u8 {
        match a {
            "deny" => 2,
            "ask" => 1,
            _ => 0,
        }
    }

    /// Applies an update while refusing to loosen security when `trusted_workspace` is false.
    pub fn apply_clamped(&mut self, incoming: &Self, trusted_workspace: bool) {
        self.active_model = incoming.active_model.clone();
        self.thinking_level = incoming.thinking_level.clone();
        self.notifications_enabled = incoming.notifications_enabled;
        self.keep_awake = incoming.keep_awake;
        if trusted_workspace {
            self.preset = incoming.preset.clone();
            self.sandbox_enabled = incoming.sandbox_enabled;
            self.non_workspace_file_access = incoming.non_workspace_file_access.clone();
            self.internet_access = incoming.internet_access.clone();
            self.browser_allowlist = incoming.browser_allowlist.clone();
        } else {
            if Self::preset_rank(&incoming.preset) >= Self::preset_rank(&self.preset) {
                self.preset = incoming.preset.clone();
            }
            if incoming.sandbox_enabled {
                self.sandbox_enabled = true;
            }
            if Self::access_rank(&incoming.non_workspace_file_access)
                >= Self::access_rank(&self.non_workspace_file_access)
            {
                self.non_workspace_file_access = incoming.non_workspace_file_access.clone();
            }
            if Self::access_rank(&incoming.internet_access)
                >= Self::access_rank(&self.internet_access)
            {
                self.internet_access = incoming.internet_access.clone();
            }
        }
    }
}

/// Mobile representation of a live `srxd` subagent card.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileSubagentCard {
    pub conversation_id: String,
    pub type_name: String,
    pub role: String,
    pub state: String,
}

/// Mobile representation of a scheduled cron or one-shot task.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileScheduleCard {
    pub automation_id: String,
    pub cron_expr: String,
    pub prompt_text: String,
    pub enabled: bool,
}

/// Mobile representation of a discovered `.agents/` customization entry.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileCustomizationCard {
    pub name: String,
    pub kind: String,
    pub scope: String,
    pub trigger: Option<String>,
}

/// Mobile representation of a digest-pinned `/learn` draft awaiting approval.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileLearnDraftCard {
    pub kind: String,
    pub slug: String,
    pub target_rel_path: String,
    pub confirmed_sha256_hex: String,
}

/// Mobile representation of an interactive single- or multi-select AskQuestion card.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MobileAskQuestionCard {
    pub question: String,
    pub options: Vec<String>,
    pub multi_select: bool,
}

#[cfg(test)]
mod antigravity_companion_tests {
    use super::*;

    #[test]
    fn browser_guard_blocks_vault_and_non_http() {
        assert!(MobileBrowserGuard::validate_url("https://example.com/docs").is_ok());
        assert!(MobileBrowserGuard::validate_url("https://vault.bitwarden.com").is_err());
        assert!(MobileBrowserGuard::validate_url("https://sub.1password.com/login").is_err());
        assert!(MobileBrowserGuard::validate_url("javascript:alert(1)").is_err());
    }

    #[test]
    fn mobile_settings_tighten_only_on_untrusted_workspace() {
        let mut s = AntigravityMobileSettings::default();
        let loosen = AntigravityMobileSettings {
            preset: "auto".to_owned(),
            sandbox_enabled: false,
            non_workspace_file_access: "allow".to_owned(),
            internet_access: "allow".to_owned(),
            ..AntigravityMobileSettings::default()
        };
        s.apply_clamped(&loosen, false);
        assert_eq!(s.preset, "request_review");
        assert!(s.sandbox_enabled);
        assert_eq!(s.non_workspace_file_access, "ask");
        assert_eq!(s.internet_access, "ask");

        let tighten = AntigravityMobileSettings {
            preset: "strict".to_owned(),
            non_workspace_file_access: "deny".to_owned(),
            ..AntigravityMobileSettings::default()
        };
        s.apply_clamped(&tighten, false);
        assert_eq!(s.preset, "strict");
        assert_eq!(s.non_workspace_file_access, "deny");
        assert_eq!(ANTIGRAVITY_MOBILE_WORKFLOWS.len(), 12);
    }
}

/// Pure-Rust adaptive fidelity controller for phone, tablet, and TV companion surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileMorphState {
    pub surface_kind: SurfaceKind,
    pub morph_engine: MorphPolicyEngine,
    pub morph_slider: MorphSliderState,
    pub host_snapshot: HostCapabilitySnapshot,
    last_effect_intent: EffectIntent,
}

impl MobileMorphState {
    /// Creates a new companion morph state bounded for `surface_kind`.
    pub fn new(surface_kind: SurfaceKind) -> Self {
        let is_tv = surface_kind == SurfaceKind::TvKiosk;
        let tier_range = TierRange::new(
            FidelityProfile::Flat,
            if is_tv {
                FidelityProfile::Flat
            } else {
                FidelityProfile::Layered
            },
        );
        let mut morph_engine = MorphPolicyEngine::new(tier_range);
        let host_snapshot = HostCapabilitySnapshot {
            display_refresh_mhz: DEFAULT_REFRESH_MHZ,
            gpu_kind: GpuAdapterKind::Unified,
            supports_verified_backdrop_blur: !is_tv,
            available_ram_bytes: Some(4 * 1024 * 1024 * 1024),
            power_source: if is_tv {
                PowerSource::Ac
            } else {
                PowerSource::Battery
            },
            thermal_state: ThermalLevel::Nominal,
            remote_session: RemoteKind::Local,
            true_black_oled: is_tv,
            health: ProbeHealthMap::all_live(),
            ..HostCapabilitySnapshot::default()
        };
        let mut morph_slider = MorphSliderState::default();
        let last_effect_intent = morph_engine.evaluate(&host_snapshot, &morph_slider, &[], 0);
        morph_slider.active_profile = last_effect_intent.profile;
        Self {
            surface_kind,
            morph_engine,
            morph_slider,
            host_snapshot,
            last_effect_intent,
        }
    }

    /// Returns the most recently evaluated adaptive fidelity [`EffectIntent`].
    pub const fn active_intent(&self) -> EffectIntent {
        self.last_effect_intent
    }

    /// Re-evaluates adaptive fidelity policy with monotonic timestamp `now_ms`.
    pub fn evaluate(&mut self, now_ms: u64) -> EffectIntent {
        let intent =
            self.morph_engine
                .evaluate(&self.host_snapshot, &self.morph_slider, &[], now_ms);
        self.morph_slider.active_profile = intent.profile;
        self.last_effect_intent = intent;
        intent
    }

    /// Updates the Morph Level Slider, rejecting mutations on read-only TV kiosks.
    pub fn set_morph_slider(
        &mut self,
        auto: bool,
        level_pct: u8,
        preferred_profile: Option<FidelityProfile>,
        now_ms: u64,
    ) -> Result<EffectIntent, MobileError> {
        if self.surface_kind == SurfaceKind::TvKiosk {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        self.morph_slider.auto = auto;
        self.morph_slider.level_pct = level_pct.min(100);
        self.morph_slider.preferred_profile = if auto { None } else { preferred_profile };
        self.morph_engine.reset_backoff();
        Ok(self.evaluate(now_ms))
    }

    /// Updates reported refresh rate, power, thermal, and RAM telemetry and re-evaluates policy.
    pub fn update_device_telemetry(
        &mut self,
        refresh_mhz: u32,
        power: PowerSource,
        thermal: ThermalLevel,
        available_ram_bytes: Option<u64>,
        now_ms: u64,
    ) -> EffectIntent {
        self.host_snapshot.display_refresh_mhz = if refresh_mhz == 0 {
            DEFAULT_REFRESH_MHZ
        } else {
            refresh_mhz
        };
        self.host_snapshot.power_source = power;
        self.host_snapshot.thermal_state = thermal;
        self.host_snapshot.available_ram_bytes = available_ram_bytes;
        self.host_snapshot.health.display = ProbeHealth::Live;
        self.host_snapshot.health.power = ProbeHealth::Live;
        self.host_snapshot.health.thermal = ProbeHealth::Live;
        self.host_snapshot.health.memory = ProbeHealth::Live;
        self.evaluate(now_ms)
    }

    /// Records one active rendered frame duration in microseconds and re-evaluates policy.
    pub fn record_frame_time_us(&mut self, frame_us: u64, now_ms: u64) -> EffectIntent {
        self.morph_engine.record_frame_time_us(frame_us, now_ms);
        self.evaluate(now_ms)
    }
}

#[cfg(test)]
mod morph_tests {
    use super::*;

    #[test]
    fn mobile_morph_state_enforces_battery_thermal_and_tv_readonly() {
        let mut phone = MobileMorphState::new(SurfaceKind::Mobile);
        assert!((phone.active_intent().profile as u8) <= (FidelityProfile::Balanced as u8));

        // On AC with 120 Hz, Nominal thermal, and 6 GiB RAM, stability promotes to Layered.
        let _ = phone.update_device_telemetry(
            120_000,
            PowerSource::Ac,
            ThermalLevel::Nominal,
            Some(6 * 1024 * 1024 * 1024),
            0,
        );
        let promoted = phone.evaluate(6_000);
        assert_eq!(promoted.profile, FidelityProfile::Layered);

        // Sustained slow frames demote below Layered.
        let mut now_ms = 6_250u64;
        while now_ms <= 11_250 {
            let _ = phone.record_frame_time_us(30_000, now_ms);
            now_ms += 250;
        }
        assert!((phone.active_intent().profile as u8) < (FidelityProfile::Layered as u8));

        // ThermalLevel::Serious drops immediately to Flat.
        let thermal = phone.update_device_telemetry(
            120_000,
            PowerSource::Ac,
            ThermalLevel::Serious,
            Some(6 * 1024 * 1024 * 1024),
            12_000,
        );
        assert_eq!(thermal.profile, FidelityProfile::Flat);

        // TV kiosk stays Flat with true_black_oled and rejects slider mutation.
        let mut tv = MobileMorphState::new(SurfaceKind::TvKiosk);
        assert_eq!(tv.active_intent().profile, FidelityProfile::Flat);
        assert!(tv.host_snapshot.true_black_oled);
        assert!(matches!(
            tv.set_morph_slider(false, 100, Some(FidelityProfile::Optical), 100),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
    }
}

/// Packs an `srx_icons::theme::Rgba8` color into `0xRRGGBBAA` order.
const fn pack_rgba8(c: srx_icons::theme::Rgba8) -> u32 {
    ((c.r as u32) << 24) | ((c.g as u32) << 16) | ((c.b as u32) << 8) | (c.a as u32)
}

/// Converts a `FidelityProfile` byte (`0..=5`) into the typed enum.
const fn fidelity_from_u8(raw: u8) -> Option<FidelityProfile> {
    FidelityProfile::from_u8(raw)
}

/// Returns the human-readable display name for one built-in `ThemeId`.
const fn theme_display_name(id: srx_icons::theme::ThemeId) -> &'static str {
    use srx_icons::theme::ThemeId;
    match id {
        ThemeId::SharbhDark => "Sharbh Dark",
        ThemeId::SharbhLight => "Sharbh Light",
        ThemeId::PatraDark => "Patra Dark",
        ThemeId::PatraLight => "Patra Light",
        ThemeId::SandhyaDark => "Sandhya Dark",
        ThemeId::SandhyaLight => "Sandhya Light",
        ThemeId::ShunyaDark => "Shunya Dark",
        ThemeId::ShunyaLight => "Shunya Light",
        ThemeId::SutraDark => "Sutra Dark",
        ThemeId::SutraLight => "Sutra Light",
        ThemeId::AranyaDark => "Aranya Dark",
        ThemeId::AranyaLight => "Aranya Light",
        ThemeId::NalandaDark => "Nalanda Dark",
        ThemeId::NalandaLight => "Nalanda Light",
        ThemeId::YantraDark => "Yantra Dark",
        ThemeId::YantraLight => "Yantra Light",
        ThemeId::ShulniDark => "Shulni Dark",
        ThemeId::ShulniLight => "Shulni Light",
        ThemeId::PrangriDark => "Prangri Dark",
        ThemeId::PrangriLight => "Prangri Light",
        ThemeId::HcDark => "High Contrast Dark",
        ThemeId::HcLight => "High Contrast Light",
    }
}

/// Single-source appearance state backing the frozen ABI-v1 appearance bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MobileAppearanceState {
    surface_kind: SurfaceKind,
    theme_ref: srx_icons::community::ThemeRef,
    cvd_safe: bool,
    density: srx_kit::density::UiDensity,
    fidelity: FidelityProfile,
    fallback_clamp_reason: Option<String>,
}

impl Default for MobileAppearanceState {
    fn default() -> Self {
        Self::new(SurfaceKind::Mobile)
    }
}

impl MobileAppearanceState {
    /// Creates appearance state initialized to `sharbh-dark`, `Normal`, and `F2 Flat`.
    pub fn new(surface_kind: SurfaceKind) -> Self {
        let is_tv = surface_kind == SurfaceKind::TvKiosk;
        Self {
            surface_kind,
            theme_ref: srx_icons::community::ThemeRef::Builtin(
                srx_icons::theme::ThemeId::SharbhDark,
            ),
            cvd_safe: false,
            density: if is_tv {
                srx_kit::density::UiDensity::Comfortable
            } else {
                srx_kit::density::UiDensity::Normal
            },
            fidelity: FidelityProfile::Flat,
            fallback_clamp_reason: None,
        }
    }

    /// Updates the host surface kind, applying the read-only `Comfortable` + `F2 Flat` lock on TV kiosks.
    pub fn set_surface(&mut self, surface_kind: SurfaceKind) {
        self.surface_kind = surface_kind;
        if surface_kind == SurfaceKind::TvKiosk {
            if self.density != srx_kit::density::UiDensity::Comfortable {
                self.fallback_clamp_reason = Some("tv_kiosk_locked".to_owned());
            }
            self.density = srx_kit::density::UiDensity::Comfortable;
            self.fidelity = FidelityProfile::Flat;
        }
    }

    /// Returns the resolved appearance snapshot with packed `0xRRGGBBAA` tokens from `srx-icons`.
    pub fn snapshot(&self) -> crate::MobileAppearanceDto {
        let is_tv = self.surface_kind == SurfaceKind::TvKiosk;
        let density_res = srx_kit::density::resolve_effective_density(
            self.density,
            srx_kit::density::DensitySource::Interactive,
            is_tv,
            None,
        );
        let touch_target_ios_pt = srx_kit::density::effective_touch_target_pt(
            density_res.effective,
            srx_kit::BreakpointClass::Compact,
        );
        let touch_target_android_dp = srx_kit::density::effective_touch_target_android_dp(
            density_res.effective,
            srx_kit::BreakpointClass::Compact,
        );
        let tv_touch_target_pt = srx_kit::density::effective_touch_target_pt(
            srx_kit::density::UiDensity::Comfortable,
            srx_kit::BreakpointClass::TenFoot,
        );
        let palette = srx_icons::community::palette_for(self.theme_ref, self.cvd_safe);
        let chrome = palette.chrome();
        let safety = palette.safety();
        let effective_fidelity = if is_tv {
            FidelityProfile::Flat
        } else {
            self.fidelity
        };
        let clamp_reason = density_res
            .clamp_reason
            .map(|r| r.as_str().to_owned())
            .or_else(|| self.fallback_clamp_reason.clone());

        crate::MobileAppearanceDto {
            theme_slug: self.theme_ref.slug().to_owned(),
            is_dark: palette.is_dark(),
            cvd_safe: self.cvd_safe,
            density_u8: density_res.effective.to_u8(),
            density_card_pad_px: density_res.metrics.card_pad_px,
            density_section_gap_px: density_res.metrics.section_gap_px,
            density_item_gap_px: density_res.metrics.item_gap_px,
            density_row_h_px: density_res.metrics.row_h_px,
            touch_target_ios_pt,
            touch_target_android_dp,
            tv_touch_target_pt,
            fidelity_u8: effective_fidelity as u8,
            clamp_reason,
            bg_canvas_rgba: pack_rgba8(chrome.bg_canvas),
            bg_elevated_rgba: pack_rgba8(chrome.bg_elevated),
            bg_recessed_rgba: pack_rgba8(chrome.bg_recessed),
            fg_primary_rgba: pack_rgba8(chrome.fg_primary),
            fg_muted_rgba: pack_rgba8(chrome.fg_muted),
            border_default_rgba: pack_rgba8(chrome.border_default),
            accent_primary_rgba: pack_rgba8(chrome.accent_primary),
            status_pass_rgba: pack_rgba8(chrome.status_pass),
            status_warn_rgba: pack_rgba8(chrome.status_warn),
            status_fail_rgba: pack_rgba8(chrome.status_fail),
            status_info_rgba: pack_rgba8(chrome.status_info),
            capsule_cedar_bg_rgba: pack_rgba8(safety.cedar.bg()),
            capsule_cedar_fg_rgba: pack_rgba8(safety.cedar.fg()),
            capsule_cedar_border_rgba: pack_rgba8(safety.cedar.border()),
            capsule_tainted_bg_rgba: pack_rgba8(safety.tainted.bg()),
            capsule_tainted_fg_rgba: pack_rgba8(safety.tainted.fg()),
            capsule_tainted_border_rgba: pack_rgba8(safety.tainted.border()),
            capsule_tv_bg_rgba: pack_rgba8(safety.tv_readonly.bg()),
            capsule_tv_fg_rgba: pack_rgba8(safety.tv_readonly.fg()),
            capsule_tv_border_rgba: pack_rgba8(safety.tv_readonly.border()),
        }
    }

    /// Applies an appearance mutation, rejecting TV kiosk mutations (`INV-SURF-10`).
    pub fn apply(
        &mut self,
        theme_slug: &str,
        cvd_safe: bool,
        density_u8: u8,
        fidelity_u8: Option<u8>,
    ) -> Result<crate::MobileAppearanceDto, MobileError> {
        if self.surface_kind == SurfaceKind::TvKiosk {
            return Err(MobileError::TvRemoteConfirmRejected);
        }
        let trimmed = theme_slug.trim();
        if trimmed.len() > 128
            || trimmed
                .chars()
                .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
        {
            return Err(MobileError::Codec("invalid theme slug".to_owned()));
        }
        let density = srx_kit::density::UiDensity::from_u8(density_u8)
            .ok_or_else(|| MobileError::Codec(format!("invalid density code: {density_u8}")))?;
        let fidelity = match fidelity_u8 {
            Some(raw) => fidelity_from_u8(raw)
                .ok_or_else(|| MobileError::Codec(format!("invalid fidelity code: {raw}")))?,
            None => self.fidelity,
        };
        let normalized = trimmed.to_ascii_lowercase();
        let resolved = srx_icons::community::resolve_ref(srx_icons::theme::ResolveInput {
            cli_theme: Some(&normalized),
            os_prefers_dark: Some(true),
            explicit_cvd_safe: Some(cvd_safe),
            ..srx_icons::theme::ResolveInput::default()
        });
        let clamp_reason = resolved.fallback_reason.map(str::to_owned);
        self.theme_ref = resolved.theme_ref;
        self.cvd_safe = resolved.cvd_safe;
        self.density = density;
        self.fidelity = fidelity;
        self.fallback_clamp_reason = clamp_reason;
        Ok(self.snapshot())
    }

    /// Returns the static catalog of all 62 compiled themes (22 Trinity + 40 MIT Community).
    pub fn theme_catalog() -> Vec<crate::MobileThemeEntry> {
        srx_icons::community::ThemeRef::all_catalog()
            .iter()
            .copied()
            .map(|theme_ref| {
                let palette = srx_icons::community::palette_for(theme_ref, false);
                let chrome = palette.chrome();
                let (display_name, family, group) = match theme_ref {
                    srx_icons::community::ThemeRef::Builtin(id) => (
                        theme_display_name(id).to_owned(),
                        id.family().map(|f| f.slug()).unwrap_or("accessibility"),
                        "trinity",
                    ),
                    srx_icons::community::ThemeRef::Community(id) => {
                        (id.display_name().to_owned(), id.family(), "community")
                    }
                };
                crate::MobileThemeEntry {
                    slug: theme_ref.slug().to_owned(),
                    display_name,
                    family: family.to_owned(),
                    group: group.to_owned(),
                    is_dark: palette.is_dark(),
                    is_high_contrast: theme_ref.is_high_contrast(),
                    swatch_bg_rgba: pack_rgba8(chrome.bg_canvas),
                    swatch_accent_rgba: pack_rgba8(chrome.accent_primary),
                    swatch_fg_rgba: pack_rgba8(chrome.fg_primary),
                }
            })
            .collect()
    }
}

/// Maximum daemon-projected terminal rows retained per mobile patch.
pub const MAX_TERMINAL_GRID_ROWS: usize = 200;
/// Maximum UTF-8 bytes retained per terminal grid row.
pub const MAX_TERMINAL_GRID_ROW_BYTES: usize = 1_024;
/// Maximum byte length of a single SSE v2 line before dropping overflow.
pub const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
/// Maximum byte length of a single SSE v2 `event:` topic name.
pub const MAX_SSE_EVENT_BYTES: usize = 64;
/// Maximum buffered incomplete SSE bytes retained between chunks.
pub const MAX_SSE_BUFFER_BYTES: usize = 256 * 1024;

fn skip_control_string(bytes: &[u8], mut i: usize, allow_bel: bool) -> usize {
    while i < bytes.len() {
        if allow_bel && bytes[i] == 0x07 {
            return i + 1;
        }
        if bytes[i] == 0x1B && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
            return i + 2;
        }
        // 8-bit C1 ST (`U+009C`, UTF-8 `[0xC2, 0x9C]`).
        if bytes[i] == 0xC2 && i + 1 < bytes.len() && bytes[i + 1] == 0x9C {
            return i + 2;
        }
        i += 1;
    }
    i
}

fn skip_csi_sequence(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        let b = bytes[i];
        i += 1;
        if (0x40..=0x7E).contains(&b) {
            break;
        }
        if !(0x20..=0x3F).contains(&b) {
            // Unexpected byte outside CSI parameter/intermediate range; rewind one if non-control.
            if !b.is_ascii_control() {
                return i - 1;
            }
            break;
        }
    }
    i
}

/// Strips terminal escape sequences (`OSC`, `DCS`/`SOS`/`PM`/`APC`, `CSI`, 2-byte `ESC`), removes
/// control/BiDi chars, and redacts secrets.
pub fn strip_osc52_and_sanitize(
    raw: &str,
    matcher: &LinearSecretMatcher,
    max_bytes: usize,
) -> String {
    let bytes = raw.as_bytes();
    let cleaned_cap = max_bytes.saturating_mul(4).max(4_096);
    let mut cleaned = String::with_capacity(raw.len().min(cleaned_cap));
    let mut i = 0usize;
    while i < bytes.len() && cleaned.len() < cleaned_cap {
        if bytes[i] == 0x1B {
            if i + 1 >= bytes.len() {
                break;
            }
            match bytes[i + 1] {
                // 7-bit OSC (`ESC ] ... BEL|ST`).
                b']' => {
                    i = skip_control_string(bytes, i + 2, true);
                    continue;
                }
                // 7-bit DCS / SOS / PM / APC (`ESC P|X|^|_ ... ST`).
                b'P' | b'X' | b'^' | b'_' => {
                    i = skip_control_string(bytes, i + 2, false);
                    continue;
                }
                // 7-bit CSI (`ESC [ params final`).
                b'[' => {
                    i = skip_csi_sequence(bytes, i + 2);
                    continue;
                }
                // Single-char 2-byte escape sequence (e.g., `ESC c` RIS).
                next => {
                    i += 2;
                    if !next.is_ascii_control() {
                        continue;
                    }
                    continue;
                }
            }
        }
        let Some(ch) = raw[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
        match ch {
            // 8-bit C1 OSC (`U+009D`).
            '\u{009D}' => {
                i = skip_control_string(bytes, i, true);
                continue;
            }
            // 8-bit C1 DCS / SOS / PM / APC.
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                i = skip_control_string(bytes, i, false);
                continue;
            }
            // 8-bit C1 CSI (`U+009B`).
            '\u{009B}' => {
                i = skip_csi_sequence(bytes, i);
                continue;
            }
            _ => {}
        }
        if ch.is_control() || crate::security::is_bidi_or_invisible_control(ch) {
            continue;
        }
        if cleaned.len().saturating_add(ch.len_utf8()) > cleaned_cap {
            break;
        }
        cleaned.push(ch);
    }
    let (redacted, _) = matcher.redact(&cleaned);
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let mut end = max_bytes;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

/// Sanitizes daemon-projected terminal grid rows for safe mobile rendering.
pub fn sanitize_terminal_grid_rows(
    mut rows: Vec<crate::TerminalGridRow>,
    matcher: &LinearSecretMatcher,
) -> Vec<crate::TerminalGridRow> {
    rows.truncate(MAX_TERMINAL_GRID_ROWS);
    for r in &mut rows {
        r.text = strip_osc52_and_sanitize(&r.text, matcher, MAX_TERMINAL_GRID_ROW_BYTES);
    }
    rows
}

/// One parsed SSE v2 event frame emitted by [`SseV2ChunkParser`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSseFrame {
    pub id: Option<u64>,
    pub event: String,
    pub data: String,
}

/// Bounded incremental SSE v2 chunk parser tracking monotonic `last_seq`.
#[derive(Clone, Debug, Default)]
pub struct SseV2ChunkParser {
    buf: Vec<u8>,
    cur_id: Option<u64>,
    cur_event: Option<String>,
    cur_data: String,
    last_seq: u64,
}

impl SseV2ChunkParser {
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    fn reset_in_progress(&mut self) {
        self.buf.clear();
        self.cur_id = None;
        self.cur_event = None;
        self.cur_data.clear();
    }

    pub fn ingest(&mut self, chunk: &[u8]) -> Result<Vec<ParsedSseFrame>, MobileError> {
        if self.buf.len().saturating_add(chunk.len()) > MAX_SSE_BUFFER_BYTES {
            self.reset_in_progress();
            return Err(MobileError::Codec(
                "SSE chunk buffer cap exceeded".to_owned(),
            ));
        }
        self.buf.extend_from_slice(chunk);

        let mut out = Vec::new();
        while let Some(nl) = self.buf.iter().position(|&b| b == b'\n') {
            let mut raw_line: Vec<u8> = self.buf.drain(..=nl).collect();
            raw_line.pop(); // remove trailing `\n`
            if raw_line.last() == Some(&b'\r') {
                raw_line.pop();
            }
            if raw_line.len() > MAX_SSE_LINE_BYTES {
                self.reset_in_progress();
                return Err(MobileError::Codec("SSE line cap exceeded".to_owned()));
            }
            let line = match std::str::from_utf8(&raw_line) {
                Ok(s) => s,
                Err(_) => {
                    self.reset_in_progress();
                    return Err(MobileError::Codec("SSE line is not valid UTF-8".to_owned()));
                }
            };
            if line.is_empty() {
                let id = self.cur_id.take();
                let event = self.cur_event.take();
                let data = std::mem::take(&mut self.cur_data);
                if event.is_some() || !data.is_empty() {
                    if let Some(seq) = id
                        && seq > self.last_seq
                    {
                        self.last_seq = seq;
                    }
                    out.push(ParsedSseFrame {
                        id,
                        event: event.unwrap_or_else(|| "message".to_owned()),
                        data,
                    });
                }
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            if let Some(val) = line.strip_prefix("id:") {
                self.cur_id = val.trim().parse::<u64>().ok();
            } else if let Some(val) = line.strip_prefix("event:") {
                let trimmed = val.trim();
                if trimmed.len() > MAX_SSE_EVENT_BYTES
                    || trimmed
                        .chars()
                        .any(|c| c.is_control() || crate::security::is_bidi_or_invisible_control(c))
                {
                    self.reset_in_progress();
                    return Err(MobileError::Codec("SSE event name invalid".to_owned()));
                }
                self.cur_event = Some(trimmed.to_owned());
            } else if let Some(val) = line.strip_prefix("data:") {
                let trimmed = val.strip_prefix(' ').unwrap_or(val);
                let extra = usize::from(!self.cur_data.is_empty()).saturating_add(trimmed.len());
                if self.cur_data.len().saturating_add(extra) > MAX_SSE_LINE_BYTES {
                    self.reset_in_progress();
                    return Err(MobileError::Codec("SSE data cap exceeded".to_owned()));
                }
                if !self.cur_data.is_empty() {
                    self.cur_data.push('\n');
                }
                self.cur_data.push_str(trimmed);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod sse_and_escape_tests {
    use super::*;

    #[test]
    fn strip_osc52_strips_c1_osc8_csi_bidi_and_redacts_secrets() {
        let matcher = LinearSecretMatcher::new();
        let raw = concat!(
            "pre",
            "\u{009D}52;c;ZXZpbA==\u{009C}",
            "\x1b]8;;https://evil.test\x07link\x1b]8;;\x07",
            "\x1b[31mred\x1b[0m",
            "\u{202E}bidi",
            " tok=ghp_1234567890abcdef1234"
        );
        let clean = strip_osc52_and_sanitize(raw, &matcher, MAX_TERMINAL_GRID_ROW_BYTES);
        assert!(clean.starts_with("prelinkredbidi tok="));
        assert!(!clean.contains("ZXZpbA=="));
        assert!(!clean.contains("evil.test"));
        assert!(!clean.contains("[31m"));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains("ghp_1234567890abcdef1234"));
    }

    #[test]
    fn sse_v2_parser_handles_split_utf8_caps_data_and_clears_stale_id() {
        let mut parser = SseV2ChunkParser::default();
        let full = "id: 4\nevent: chat.node\ndata: hi 🚀\n\n".as_bytes();
        let split = full.iter().position(|&b| b == 0xF0).unwrap_or(0) + 2;
        let first = parser.ingest(&full[..split]);
        assert_eq!(first.ok(), Some(Vec::new()));
        let second = parser
            .ingest(&full[split..])
            .unwrap_or_else(|e| panic!("split utf8 failed: {e}"));
        assert_eq!(second.len(), 1);
        assert_eq!(second[0].id, Some(4));
        assert_eq!(second[0].data, "hi 🚀");
        assert_eq!(parser.last_seq(), 4);

        // Stale id-only block must not bleed into next frame.
        let stale = parser
            .ingest(b"id: 99\n\nevent: chat.node\ndata: ok\n\n")
            .unwrap_or_else(|e| panic!("stale id failed: {e}"));
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].id, None);
        assert_eq!(stale[0].data, "ok");
        assert_eq!(parser.last_seq(), 4);

        // Multi-line data exceeding MAX_SSE_LINE_BYTES fails and resets cleanly.
        let line_payload = "a".repeat(MAX_SSE_LINE_BYTES - 10);
        let overflow = format!("event: chat.node\ndata: {line_payload}\ndata: {line_payload}\n\n");
        assert!(parser.ingest(overflow.as_bytes()).is_err());

        // Invalid event names with control chars fail and reset cleanly.
        assert!(parser.ingest(b"event: bad\x07name\ndata: x\n\n").is_err());

        // Parser remains usable after error resets.
        let recovered = parser
            .ingest(b"id: 5\nevent: chat.node\ndata: recovered\n\n")
            .unwrap_or_else(|e| panic!("recovery failed: {e}"));
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, Some(5));
        assert_eq!(recovered[0].data, "recovered");
    }

    #[test]
    fn mobile_ptc_approval_card_validates_and_blocks_tv_kiosk() {
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x77; 16],
                approval_nonce: [0x88; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("deploy".to_owned()),
                resource_path: "https://example.test/release".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Confirm deploy".to_owned(),
                expires_ns: 123_456,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 12,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 50,
                host_calls_used: 1,
                peak_heap_bytes: 2_048,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: Vec::new(),
                rolled_back_paths: Vec::new(),
                rollback_handle: None,
            },
        };

        let mobile = MobilePtcTraceState::from_run_rep(&rep, false);
        let card = match mobile.to_mobile_approval_card(false) {
            Ok(Some(c)) => c,
            other => panic!("expected validated approval card, got {other:?}"),
        };
        assert_eq!(card.request_id, [0x77; 16]);
        assert!(!card.reversible);
        assert!(card.risk_badge.contains("NON-REVERSIBLE"));
        assert!(crate::ApprovalVerifier::validate_card(&card).is_ok());
        assert!(matches!(
            mobile.to_mobile_approval_card(true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));

        let tv = MobilePtcTraceState::from_run_rep(&rep, true);
        assert_eq!(tv.status_pill().badge_text, "PTC PAUSED · Read-only TV");
        assert!(tv.status_pill().read_only_surface);
        assert!(matches!(
            tv.to_mobile_approval_card(true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
    }

    #[test]
    fn mobile_ptc_action_builders_enforce_tv_readonly() {
        let sid = srx_proto::SessionId([0xaa; 16]);
        let rep = srx_proto::PtcRunRep {
            outcome: srx_proto::PtcScriptOutcome::Suspended {
                checkpoint_id: [0x77; 16],
                approval_nonce: [0x88; 32],
                tool_name: "http_post".to_owned(),
                server_id: Some("deploy".to_owned()),
                resource_path: "https://example.test/release".to_owned(),
                action_risk: srx_proto::ActionRisk::ExternalMutation,
                non_reversible: true,
                reason: "Confirm deploy".to_owned(),
                expires_ns: 123_456,
            },
            log_utf8: Vec::new(),
            trace: srx_proto::PtcExecutionTrace {
                exec_id: 12,
                script_sha256: srx_proto::ContentDigest([0x33; 32]),
                vm_ops_used: 50,
                host_calls_used: 1,
                peak_heap_bytes: 2_048,
                wall_ms: 4,
                taint_rank_in: srx_proto::TrustRank::VerifiedArtifact,
                taint_rank_out: srx_proto::TrustRank::UntrustedExternal,
                rule_id: None,
                redacted_hits: 0,
                completed_calls: vec![srx_proto::PtcCallSummary {
                    index: 0,
                    tool_name: "read_file".to_owned(),
                    ok: true,
                    byte_len: 100,
                    trust_rank: srx_proto::TrustRank::ToolOutput,
                }],
                rolled_back_paths: Vec::new(),
                rollback_handle: Some(srx_proto::TurnRollbackHandle {
                    exec_id: 12,
                    session_id: sid,
                    entries: vec![srx_proto::PtcPreimageEntry {
                        rel_path: "src/lib.rs".to_owned(),
                        pre_digest: None,
                        post_digest: None,
                    }],
                }),
            },
        };

        let mut mobile = MobilePtcTraceState::from_run_rep(&rep, false);
        mobile.view.attach_spilled_slot(0, 9);
        assert!(matches!(
            mobile.build_resume_request(sid, true, false),
            Ok(Some(req)) if req.approved && req.session_id == sid
        ));
        assert!(matches!(
            mobile.build_rollback_request(false),
            Ok(Some(req)) if req.handle.exec_id == 12
        ));
        assert!(matches!(
            mobile.build_read_span_request(sid, 0, false),
            Ok(Some(req)) if req.slot_id == 9
        ));
        assert!(matches!(
            mobile.build_resume_request(sid, true, true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            mobile.build_rollback_request(true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            mobile.build_read_span_request(sid, 0, true),
            Err(MobileError::TvRemoteConfirmRejected)
        ));

        let tv = MobilePtcTraceState::from_run_rep(&rep, true);
        assert!(matches!(
            tv.build_resume_request(sid, false, false),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            tv.build_rollback_request(false),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
        assert!(matches!(
            tv.build_read_span_request(sid, 0, false),
            Err(MobileError::TvRemoteConfirmRejected)
        ));
    }
}
