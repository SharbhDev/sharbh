//! `SSHSIG`-signed Git COB store and causal peer revocation frontier (`FF-105`, `CLB-02`, `CLB-03`).

use crate::{
    ChangeId, CobKind, CobOp, CobStore, CollabError, ContentDigest, PeerIdentity,
    VerificationEnvelope, decode_sshsig_armor, encode_sshsig_armor, hex_encode,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

const COB_SIGN_DOMAIN: &[u8] = b"SRX-COB-SSHSIG-V1\0";
/// Maximum permitted COB payload size (`512 KiB`).
pub const MAX_COB_PAYLOAD_BYTES: usize = 512 * 1024;
/// Maximum permitted parent op IDs referenced by one COB op.
pub const MAX_COB_PARENTS: usize = 64;
/// Maximum permitted length for a COB `object_id`.
pub const MAX_COB_OBJECT_ID_BYTES: usize = 256;
/// Maximum verification badges stored per `change_id`.
pub const MAX_REVIEW_BADGES_PER_CHANGE: usize = 64;
/// Maximum distinct `(kind, object_id)` chains retained in [`SignedCobStore`].
pub const MAX_COB_OBJECTS: usize = 1_024;
/// Maximum operations retained per COB object chain in [`SignedCobStore`].
pub const MAX_COB_OPS_PER_OBJECT: usize = 4_096;
/// Maximum distinct changes carrying verification badges in [`SignedCobStore`].
pub const MAX_REVIEW_CHANGES: usize = 1_024;

/// Peer registry tracking trusted Ed25519 identities and causal revocations (`CLB-03`).
#[derive(Default, Debug, Clone)]
pub struct PeerRegistry {
    peers: BTreeMap<[u8; 32], PeerIdentity>,
    revoked: BTreeSet<[u8; 32]>,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a peer identity; revocation is monotonic and cannot be reverted by re-registering.
    pub fn register(&mut self, mut peer: PeerIdentity) {
        if peer.revoked || self.revoked.contains(&peer.node_id) {
            self.revoked.insert(peer.node_id);
            peer.revoked = true;
        }
        self.peers.insert(peer.node_id, peer);
    }

    /// Marks `node_id` revoked across the causal frontier.
    pub fn revoke_peer(&mut self, node_id: [u8; 32]) {
        self.revoked.insert(node_id);
        if let Some(peer) = self.peers.get_mut(&node_id) {
            peer.revoked = true;
        }
    }

    /// Returns `Ok(())` iff `node_id` is registered and not revoked.
    pub fn check_active(&self, node_id: &[u8; 32]) -> Result<&PeerIdentity, CollabError> {
        let hex = hex_encode(node_id);
        if node_id == &[0u8; 32] {
            return Err(CollabError::SignatureInvalid { op_id_hex: hex });
        }
        if self.revoked.contains(node_id) {
            return Err(CollabError::PeerRevoked { node_id_hex: hex });
        }
        let peer = self
            .peers
            .get(node_id)
            .ok_or(CollabError::SignatureInvalid { op_id_hex: hex })?;
        if peer.revoked {
            return Err(CollabError::PeerRevoked {
                node_id_hex: hex_encode(node_id),
            });
        }
        Ok(peer)
    }
}

/// Canonical domain-separated bytes signed for `CobOp` (excludes self-asserted `created_ns`).
fn canonical_cob_bytes(op: &CobOp) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + op.payload_cbor.len());
    buf.extend_from_slice(COB_SIGN_DOMAIN);
    buf.push(op.kind as u8);
    buf.extend_from_slice(&(op.object_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(op.object_id.as_bytes());
    buf.extend_from_slice(&op.op_id);
    buf.extend_from_slice(&(op.parent_op_ids.len() as u64).to_le_bytes());
    for parent in &op.parent_op_ids {
        buf.extend_from_slice(parent);
    }
    match op.change_id {
        Some(cid) => {
            buf.push(1);
            buf.extend_from_slice(&cid.0);
        }
        None => buf.push(0),
    }
    buf.extend_from_slice(&op.author_pubkey);
    buf.extend_from_slice(&op.payload_digest.0);
    buf.extend_from_slice(&(op.payload_cbor.len() as u64).to_le_bytes());
    buf.extend_from_slice(&op.payload_cbor);
    buf
}

/// Signs a [`CobOp`] with `signing_key`, computing its `payload_digest` and `SSHSIG` armor.
#[allow(clippy::too_many_arguments)]
pub fn sign_cob_op(
    signing_key: &SigningKey,
    kind: CobKind,
    object_id: &str,
    op_id: [u8; 32],
    parent_op_ids: Vec<[u8; 32]>,
    change_id: Option<ChangeId>,
    payload_cbor: Vec<u8>,
    created_ns: i64,
) -> CobOp {
    let payload_digest = ContentDigest::compute(&payload_cbor);
    let mut op = CobOp {
        kind,
        object_id: object_id.to_owned(),
        op_id,
        parent_op_ids,
        change_id,
        author_pubkey: signing_key.verifying_key().to_bytes(),
        payload_cbor,
        payload_digest,
        sshsig_armor: String::new(),
        created_ns,
    };
    let sig = signing_key.sign(&canonical_cob_bytes(&op));
    op.sshsig_armor = encode_sshsig_armor(&sig.to_bytes());
    op
}

/// Verifies bounds, `payload_digest`, peer revocation status, and strict Ed25519 `SSHSIG` armor (`CLB-02`/`03`).
pub fn verify_cob_op(op: &CobOp, peers: &PeerRegistry) -> Result<(), CollabError> {
    let op_hex = hex_encode(&op.op_id);
    if op
        .object_id
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
        || op.object_id.trim().is_empty()
        || op.object_id.trim() != op.object_id
        || op.object_id.len() > MAX_COB_OBJECT_ID_BYTES
    {
        return Err(CollabError::Transport("invalid cob object_id".to_owned()));
    }
    if op.op_id == [0u8; 32]
        || op.change_id == Some(ChangeId([0u8; 16]))
        || op.parent_op_ids.contains(&[0u8; 32])
    {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
    if op.payload_cbor.len() > MAX_COB_PAYLOAD_BYTES {
        return Err(CollabError::CrdtRssBudgetExceeded {
            rss_bytes: op.payload_cbor.len(),
            limit_bytes: MAX_COB_PAYLOAD_BYTES,
        });
    }
    if op.parent_op_ids.len() > MAX_COB_PARENTS {
        return Err(CollabError::Transport(format!(
            "cob parent count {} exceeds {MAX_COB_PARENTS}",
            op.parent_op_ids.len()
        )));
    }
    if op.parent_op_ids.contains(&op.op_id) {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
    let unique_parents: BTreeSet<[u8; 32]> = op.parent_op_ids.iter().copied().collect();
    if unique_parents.len() != op.parent_op_ids.len() {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
    peers.check_active(&op.author_pubkey)?;
    let actual_digest = ContentDigest::compute(&op.payload_cbor);
    if !bool::from(actual_digest.0.ct_eq(&op.payload_digest.0)) {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
    let vk =
        VerifyingKey::from_bytes(&op.author_pubkey).map_err(|_| CollabError::SignatureInvalid {
            op_id_hex: op_hex.clone(),
        })?;
    if vk.is_weak() {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
    let sig_bytes = decode_sshsig_armor(&op.sshsig_armor, &op_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&canonical_cob_bytes(op), &sig)
        .map_err(|_| CollabError::SignatureInvalid { op_id_hex: op_hex })
}

/// Thread-safe signed COB store enforcing single-writer per-peer chains and review badges.
pub struct SignedCobStore {
    peers: PeerRegistry,
    ops: Mutex<BTreeMap<(String, String), Vec<CobOp>>>,
    review_badges: Mutex<BTreeMap<[u8; 16], Vec<VerificationEnvelope>>>,
}

impl SignedCobStore {
    pub fn new(peers: PeerRegistry) -> Self {
        Self {
            peers,
            ops: Mutex::new(BTreeMap::new()),
            review_badges: Mutex::new(BTreeMap::new()),
        }
    }

    /// Updates the peer registry (for example after causal revocation).
    pub fn with_peers(peers: PeerRegistry) -> Self {
        Self::new(peers)
    }

    /// Returns all verification badges attached to `change_id`.
    pub fn review_badges(
        &self,
        change_id: ChangeId,
    ) -> Result<Vec<VerificationEnvelope>, CollabError> {
        let guard = self
            .review_badges
            .lock()
            .map_err(|_| CollabError::Storage("review_badges mutex poisoned".to_owned()))?;
        Ok(guard.get(&change_id.0).cloned().unwrap_or_default())
    }
}

impl CobStore for SignedCobStore {
    fn append_signed(&self, op: &CobOp) -> Result<(), CollabError> {
        verify_cob_op(op, &self.peers)?;
        let key = (op.kind.as_str().to_owned(), op.object_id.clone());
        let mut guard = self
            .ops
            .lock()
            .map_err(|_| CollabError::Storage("cob ops mutex poisoned".to_owned()))?;
        if !guard.contains_key(&key) && guard.len() >= MAX_COB_OBJECTS {
            return Err(CollabError::Transport(format!(
                "cob object count exceeds {MAX_COB_OBJECTS}"
            )));
        }
        let chain = guard.entry(key).or_default();
        if let Some(existing) = chain.iter().find(|existing| existing.op_id == op.op_id) {
            if existing != op {
                return Err(CollabError::SignatureInvalid {
                    op_id_hex: hex_encode(&op.op_id),
                });
            }
            return Ok(());
        }
        if chain.len() >= MAX_COB_OPS_PER_OBJECT {
            return Err(CollabError::Transport(format!(
                "cob ops for object exceed {MAX_COB_OPS_PER_OBJECT}"
            )));
        }
        chain.push(op.clone());
        Ok(())
    }

    fn list_ops(&self, kind: CobKind, object_id: &str) -> Result<Vec<CobOp>, CollabError> {
        let key = (kind.as_str().to_owned(), object_id.to_owned());
        let guard = self
            .ops
            .lock()
            .map_err(|_| CollabError::Storage("cob ops mutex poisoned".to_owned()))?;
        Ok(guard.get(&key).cloned().unwrap_or_default())
    }

    fn verify_chain(&self, kind: CobKind, object_id: &str) -> Result<(), CollabError> {
        let ops = self.list_ops(kind, object_id)?;
        let mut seen = BTreeSet::new();
        for op in &ops {
            verify_cob_op(op, &self.peers)?;
            for parent in &op.parent_op_ids {
                if !seen.contains(parent) {
                    return Err(CollabError::SignatureInvalid {
                        op_id_hex: hex_encode(&op.op_id),
                    });
                }
            }
            seen.insert(op.op_id);
        }
        Ok(())
    }

    fn attach_review_badge(
        &self,
        change_id: ChangeId,
        envelope: &VerificationEnvelope,
    ) -> Result<(), CollabError> {
        if change_id == ChangeId([0u8; 16])
            || envelope.envelope_id == [0u8; 16]
            || envelope.change_id != change_id
        {
            return Err(CollabError::SignatureInvalid {
                op_id_hex: hex_encode(&envelope.envelope_id),
            });
        }
        let mut guard = self
            .review_badges
            .lock()
            .map_err(|_| CollabError::Storage("review_badges mutex poisoned".to_owned()))?;
        if !guard.contains_key(&change_id.0) && guard.len() >= MAX_REVIEW_CHANGES {
            return Err(CollabError::Transport(format!(
                "review change count exceeds {MAX_REVIEW_CHANGES}"
            )));
        }
        let badges = guard.entry(change_id.0).or_default();
        if let Some(existing) = badges
            .iter()
            .find(|b| b.envelope_id == envelope.envelope_id)
        {
            if existing != envelope {
                return Err(CollabError::SignatureInvalid {
                    op_id_hex: hex_encode(&envelope.envelope_id),
                });
            }
            return Ok(());
        }
        if badges.len() >= MAX_REVIEW_BADGES_PER_CHANGE {
            return Err(CollabError::Transport(format!(
                "review badges for change exceed {MAX_REVIEW_BADGES_PER_CHANGE}"
            )));
        }
        badges.push(envelope.clone());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cob_rejects_zero_op_id_zero_parent_zero_change_id_and_untrimmed_object_id() {
        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let mut peers = PeerRegistry::new();
        peers.register(PeerIdentity {
            node_id: sk.verifying_key().to_bytes(),
            device_label: "dev".to_owned(),
            surface: crate::CollabSurfaceKind::DesktopGui,
            revoked: false,
        });
        assert!(peers.check_active(&[0u8; 32]).is_err());

        let zero_op = sign_cob_op(
            &sk,
            CobKind::Plan,
            "plan-1",
            [0u8; 32],
            Vec::new(),
            None,
            b"ok".to_vec(),
            1,
        );
        assert!(verify_cob_op(&zero_op, &peers).is_err());

        let zero_parent = sign_cob_op(
            &sk,
            CobKind::Plan,
            "plan-1",
            [0x01; 32],
            vec![[0u8; 32]],
            None,
            b"ok".to_vec(),
            1,
        );
        assert!(verify_cob_op(&zero_parent, &peers).is_err());

        let zero_change = sign_cob_op(
            &sk,
            CobKind::Plan,
            "plan-1",
            [0x02; 32],
            Vec::new(),
            Some(ChangeId([0u8; 16])),
            b"ok".to_vec(),
            1,
        );
        assert!(verify_cob_op(&zero_change, &peers).is_err());

        let padded_obj = sign_cob_op(
            &sk,
            CobKind::Plan,
            " plan-1 ",
            [0x03; 32],
            Vec::new(),
            None,
            b"ok".to_vec(),
            1,
        );
        assert!(verify_cob_op(&padded_obj, &peers).is_err());
    }
}
