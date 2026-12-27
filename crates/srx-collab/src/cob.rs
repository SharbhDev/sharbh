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
    if bool::from(op.op_id.ct_eq(&[0u8; 32])) {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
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
    if op.sshsig_armor.len() > 512 {
        return Err(CollabError::SignatureInvalid { op_id_hex: op_hex });
    }
    let sig_bytes = decode_sshsig_armor(&op.sshsig_armor, &op_hex)?;
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify_strict(&canonical_cob_bytes(op), &sig)
        .map_err(|_| CollabError::SignatureInvalid { op_id_hex: op_hex })
}

/// Checks that every parent of every op in `ops` is present and that parent links form no cycle.
///
/// The check does not depend on `Vec` order, because mesh and mailbox delivery reorder ops.
/// An absent parent returns `CollabError::Transport`; the chain is incomplete, not tampered.
/// A parent cycle returns `CollabError::CycleConflict` with the sorted hex `op_id` of each op in or
/// below the cycle.
fn verify_parent_dag(ops: &[CobOp]) -> Result<(), CollabError> {
    let index: BTreeMap<[u8; 32], usize> = ops
        .iter()
        .enumerate()
        .map(|(idx, op)| (op.op_id, idx))
        .collect();
    let mut unresolved = vec![0usize; ops.len()];
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); ops.len()];
    for (idx, op) in ops.iter().enumerate() {
        for parent in &op.parent_op_ids {
            let Some(&parent_idx) = index.get(parent) else {
                return Err(CollabError::Transport(format!(
                    "cob op {} references absent parent {}",
                    hex_encode(&op.op_id),
                    hex_encode(parent)
                )));
            };
            unresolved[idx] += 1;
            children[parent_idx].push(idx);
        }
    }
    let mut ready: Vec<usize> = (0..ops.len()).filter(|&idx| unresolved[idx] == 0).collect();
    let mut resolved = 0usize;
    while let Some(idx) = ready.pop() {
        resolved += 1;
        for &child in &children[idx] {
            unresolved[child] = unresolved[child].saturating_sub(1);
            if unresolved[child] == 0 {
                ready.push(child);
            }
        }
    }
    if resolved == ops.len() {
        return Ok(());
    }
    let mut nodes: Vec<String> = ops
        .iter()
        .enumerate()
        .filter(|(idx, _)| unresolved[*idx] > 0)
        .map(|(_, op)| hex_encode(&op.op_id))
        .collect();
    nodes.sort_unstable();
    Err(CollabError::CycleConflict { nodes })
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
        for op in &ops {
            verify_cob_op(op, &self.peers)?;
        }
        verify_parent_dag(&ops)
    }

    fn attach_review_badge(
        &self,
        change_id: ChangeId,
        envelope: &VerificationEnvelope,
    ) -> Result<(), CollabError> {
        if envelope.change_id != change_id {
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
