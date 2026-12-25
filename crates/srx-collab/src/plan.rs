//! Sharded `plan/` CRDT index with pinned `PeerID(0)` genesis, hot-shard LRU cap (`<= 8`),
//! full Tarjan SCC cycle quarantine, and `export_materialize` (`FF-131`, `CLB-03`).

use crate::cob::PeerRegistry;
use crate::{CollabError, decode_sshsig_armor, encode_sshsig_armor, hex_encode};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Component;

/// Maximum concurrent hot `LoroText`-style prose shards kept resident (`FF-131`).
pub const MAX_HOT_PROSE_SHARDS: usize = 8;
/// Maximum permitted body size for one signed plan prose shard (`512 KiB`).
pub const MAX_PLAN_SHARD_BYTES: usize = 512 * 1024;
/// Maximum total shards (hot + cold) held in one [`PlanShardIndex`].
pub const MAX_TOTAL_PLAN_SHARDS: usize = 512;
const MAX_SHARD_ID_BYTES: usize = 128;
const SHARD_SIGN_DOMAIN: &[u8] = b"SRX-PLAN-SHARD-V1\0";

/// Directed dependency edge inside `plan-index:<genesis_oid_hex>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCrEdge {
    pub from_id: String,
    pub to_id: String,
    pub lamport: u64,
    pub peer_id: [u8; 32],
    pub cycle_conflict: bool,
}

impl PlanCrEdge {
    /// Display-only deterministic tie-breaker (`(lamport, peer_id, from_id, to_id)`).
    pub fn display_key(&self) -> (u64, [u8; 32], &str, &str) {
        (
            self.lamport,
            self.peer_id,
            self.from_id.as_str(),
            self.to_id.as_str(),
        )
    }
}

/// Task/epic node tracked inside `plan-index:<genesis_oid_hex>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanCrNode {
    pub id: String,
    pub title: String,
    pub prose_shard: String,
    pub cycle_conflict: bool,
}

#[derive(Clone, Debug)]
struct SignedProseShard {
    rel_path: String,
    body: String,
    author_pubkey: [u8; 32],
    sshsig_armor: String,
}

fn shard_signing_bytes(rel_path: &str, body: &str, author: &[u8; 32]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64 + rel_path.len() + body.len());
    buf.extend_from_slice(SHARD_SIGN_DOMAIN);
    buf.extend_from_slice(author);
    buf.extend_from_slice(&(rel_path.len() as u64).to_le_bytes());
    buf.extend_from_slice(rel_path.as_bytes());
    buf.extend_from_slice(&(body.len() as u64).to_le_bytes());
    buf.extend_from_slice(body.as_bytes());
    buf
}

const MAX_PLAN_PATH_BYTES: usize = 512;

fn is_windows_reserved_stem(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn strip_ansi_and_invisibles(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek().copied() == Some('\\') {
                            chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => continue,
            }
        }
        if !crate::is_invisible_format(ch) {
            out.push(ch);
        }
    }
    out
}

fn validate_rel_plan_path(rel_path: &str) -> Result<(), CollabError> {
    if rel_path
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
        || rel_path.trim().is_empty()
        || rel_path.trim() != rel_path
        || rel_path.len() > MAX_PLAN_PATH_BYTES
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
    {
        return Err(CollabError::Transport("invalid plan shard path".to_owned()));
    }
    if rel_path.starts_with('/') {
        return Err(CollabError::Transport(
            "plan shard path must be relative".to_owned(),
        ));
    }
    if rel_path.split('/').any(|seg| {
        let lower = seg.to_ascii_lowercase();
        seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_stem(seg)
            || matches!(
                lower.as_str(),
                ".git"
                    | ".gitmodules"
                    | ".srx"
                    | ".ssh"
                    | ".aws"
                    | ".gnupg"
                    | ".gemini"
                    | ".kube"
                    | ".docker"
                    | ".azure"
                    | ".netrc"
                    | ".npmrc"
                    | ".pypirc"
                    | ".env"
            )
            || lower.starts_with(".env.")
    }) {
        return Err(CollabError::Transport(format!(
            "unsafe plan shard path rejected: '{rel_path}'"
        )));
    }
    let path = std::path::Path::new(rel_path);
    if path.components().any(|c| {
        matches!(
            c,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    }) {
        return Err(CollabError::Transport(format!(
            "plan shard path traversal rejected: '{rel_path}'"
        )));
    }
    Ok(())
}

/// Sharded `plan/` CRDT index enforcing pinned genesis, LRU hot-shard cap, and Tarjan SCC quarantine.
#[derive(Debug)]
pub struct PlanShardIndex {
    genesis_commit_oid: [u8; 32],
    index_doc_id: String,
    nodes: BTreeMap<String, PlanCrNode>,
    edges: Vec<PlanCrEdge>,
    hot_order: VecDeque<String>,
    hot_shards: BTreeMap<String, SignedProseShard>,
    cold_shards: BTreeMap<String, SignedProseShard>,
}

impl PlanShardIndex {
    /// Creates a pinned `plan-index:<genesis_oid_hex>` doc. Refuses bootstrap unless
    /// `genesis_commit_oid` exists in `available_commits`.
    pub fn new_pinned(
        genesis_commit_oid: [u8; 32],
        available_commits: &BTreeSet<[u8; 32]>,
    ) -> Result<Self, CollabError> {
        let hex = hex_encode(&genesis_commit_oid);
        if genesis_commit_oid == [0u8; 32] || !available_commits.contains(&genesis_commit_oid) {
            return Err(CollabError::GenesisMismatch { expected_hex: hex });
        }
        Ok(Self {
            genesis_commit_oid,
            index_doc_id: format!("plan-index:{hex}"),
            nodes: BTreeMap::new(),
            edges: Vec::new(),
            hot_order: VecDeque::new(),
            hot_shards: BTreeMap::new(),
            cold_shards: BTreeMap::new(),
        })
    }

    pub fn index_doc_id(&self) -> &str {
        &self.index_doc_id
    }

    pub fn genesis_commit_oid(&self) -> [u8; 32] {
        self.genesis_commit_oid
    }

    pub fn hot_shard_count(&self) -> usize {
        self.hot_shards.len()
    }

    pub fn cold_shard_count(&self) -> usize {
        self.cold_shards.len()
    }

    pub fn upsert_node(&mut self, node: PlanCrNode) {
        self.nodes.insert(node.id.clone(), node);
    }

    pub fn add_edge(&mut self, edge: PlanCrEdge) {
        self.edges.push(edge);
    }

    /// Inserts a signed prose shard into the hot LRU cache (`<= 8` hot docs), evicting LRU to cold.
    pub fn write_signed_shard(
        &mut self,
        signing_key: &SigningKey,
        shard_id: &str,
        rel_path: &str,
        body: &str,
    ) -> Result<(), CollabError> {
        if shard_id
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
            || shard_id.trim().is_empty()
            || shard_id.trim() != shard_id
            || shard_id.starts_with('-')
            || shard_id.len() > MAX_SHARD_ID_BYTES
        {
            return Err(CollabError::Transport("invalid shard_id".to_owned()));
        }
        if body.len() > MAX_PLAN_SHARD_BYTES {
            return Err(CollabError::CrdtRssBudgetExceeded {
                rss_bytes: body.len(),
                limit_bytes: MAX_PLAN_SHARD_BYTES,
            });
        }
        validate_rel_plan_path(rel_path)?;
        let is_new =
            !self.hot_shards.contains_key(shard_id) && !self.cold_shards.contains_key(shard_id);
        if is_new && self.hot_shards.len() + self.cold_shards.len() >= MAX_TOTAL_PLAN_SHARDS {
            return Err(CollabError::ShardLimitExceeded {
                max_shards: MAX_TOTAL_PLAN_SHARDS,
            });
        }
        let author = signing_key.verifying_key().to_bytes();
        let sig = signing_key.sign(&shard_signing_bytes(rel_path, body, &author));
        let shard = SignedProseShard {
            rel_path: rel_path.to_owned(),
            body: body.to_owned(),
            author_pubkey: author,
            sshsig_armor: encode_sshsig_armor(&sig.to_bytes()),
        };
        self.cold_shards.remove(shard_id);
        self.hot_order.retain(|id| id != shard_id);
        while self.hot_shards.len() >= MAX_HOT_PROSE_SHARDS {
            if let Some(evicted_id) = self.hot_order.pop_front()
                && let Some(evicted) = self.hot_shards.remove(&evicted_id)
            {
                self.cold_shards.insert(evicted_id, evicted);
            }
        }
        self.hot_order.push_back(shard_id.to_owned());
        self.hot_shards.insert(shard_id.to_owned(), shard);
        Ok(())
    }

    /// Computes full Tarjan SCCs independently of DFS order and quarantines every cycle node
    /// and intra-SCC edge with `cycle_conflict = true` (`CLB-03`, `FF-131`).
    pub fn quarantine_cycles(&mut self) -> Vec<Vec<String>> {
        // Clear previous marks before full recompute.
        for node in self.nodes.values_mut() {
            node.cycle_conflict = false;
        }
        for edge in &mut self.edges {
            edge.cycle_conflict = false;
        }

        let mut node_ids: BTreeSet<String> = self.nodes.keys().cloned().collect();
        let mut adj: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for edge in &self.edges {
            node_ids.insert(edge.from_id.clone());
            node_ids.insert(edge.to_id.clone());
            adj.entry(edge.from_id.clone())
                .or_default()
                .insert(edge.to_id.clone());
        }

        struct TarjanState<'a> {
            adj: &'a BTreeMap<String, BTreeSet<String>>,
            index: usize,
            indices: BTreeMap<String, usize>,
            lowlink: BTreeMap<String, usize>,
            stack: Vec<String>,
            on_stack: BTreeSet<String>,
            sccs: Vec<Vec<String>>,
        }

        fn strongconnect(v: &str, st: &mut TarjanState<'_>) {
            let v_idx = st.index;
            st.index += 1;
            st.indices.insert(v.to_owned(), v_idx);
            st.lowlink.insert(v.to_owned(), v_idx);
            st.stack.push(v.to_owned());
            st.on_stack.insert(v.to_owned());

            if let Some(neighbors) = st.adj.get(v) {
                for w in neighbors {
                    if !st.indices.contains_key(w) {
                        strongconnect(w, st);
                        let w_low = st.lowlink.get(w).copied().unwrap_or(v_idx);
                        if let Some(v_low) = st.lowlink.get_mut(v) {
                            *v_low = (*v_low).min(w_low);
                        }
                    } else if st.on_stack.contains(w) {
                        let w_idx = st.indices.get(w).copied().unwrap_or(v_idx);
                        if let Some(v_low) = st.lowlink.get_mut(v) {
                            *v_low = (*v_low).min(w_idx);
                        }
                    }
                }
            }

            let v_low = st.lowlink.get(v).copied().unwrap_or(v_idx);
            if v_low == v_idx {
                let mut scc = Vec::new();
                while let Some(w) = st.stack.pop() {
                    st.on_stack.remove(&w);
                    let done = w == v;
                    scc.push(w);
                    if done {
                        break;
                    }
                }
                scc.sort();
                st.sccs.push(scc);
            }
        }

        let mut st = TarjanState {
            adj: &adj,
            index: 0,
            indices: BTreeMap::new(),
            lowlink: BTreeMap::new(),
            stack: Vec::new(),
            on_stack: BTreeSet::new(),
            sccs: Vec::new(),
        };
        for id in &node_ids {
            if !st.indices.contains_key(id) {
                strongconnect(id, &mut st);
            }
        }

        let mut quarantined_sccs = Vec::new();
        let mut quarantined_nodes = BTreeSet::new();
        for scc in st.sccs {
            let is_self_loop = scc.len() == 1
                && adj
                    .get(&scc[0])
                    .is_some_and(|targets| targets.contains(&scc[0]));
            if scc.len() >= 2 || is_self_loop {
                for n in &scc {
                    quarantined_nodes.insert(n.clone());
                }
                quarantined_sccs.push(scc);
            }
        }
        quarantined_sccs.sort();

        for node in self.nodes.values_mut() {
            if quarantined_nodes.contains(&node.id) {
                node.cycle_conflict = true;
            }
        }
        for edge in &mut self.edges {
            if quarantined_nodes.contains(&edge.from_id) && quarantined_nodes.contains(&edge.to_id)
            {
                edge.cycle_conflict = true;
            }
        }
        quarantined_sccs
    }

    /// Returns `true` if `node_id` is quarantined in a cycle SCC.
    pub fn is_dispatch_blocked(&self, node_id: &str) -> bool {
        self.nodes.get(node_id).is_some_and(|n| n.cycle_conflict)
    }

    /// Verifies every shard's `SSHSIG` and revocation status (`CLB-03`), checks `K-INV-12`
    /// secrets and `K-INV-13` paths, and returns deterministic sorted materialized output.
    pub fn export_materialize(
        &self,
        peers: &PeerRegistry,
        matcher: &LinearSecretMatcher,
    ) -> Result<BTreeMap<String, String>, CollabError> {
        let mut out = BTreeMap::new();
        let mut seen_lower = BTreeSet::new();
        let all_shards = self.hot_shards.iter().chain(self.cold_shards.iter());
        for (shard_id, shard) in all_shards {
            validate_rel_plan_path(&shard.rel_path)?;
            peers.check_active(&shard.author_pubkey)?;
            let vk = VerifyingKey::from_bytes(&shard.author_pubkey).map_err(|_| {
                CollabError::SignatureInvalid {
                    op_id_hex: shard_id.clone(),
                }
            })?;
            if vk.is_weak() {
                return Err(CollabError::SignatureInvalid {
                    op_id_hex: shard_id.clone(),
                });
            }
            let sig_bytes = decode_sshsig_armor(&shard.sshsig_armor, shard_id)?;
            let sig = Signature::from_bytes(&sig_bytes);
            vk.verify_strict(
                &shard_signing_bytes(&shard.rel_path, &shard.body, &shard.author_pubkey),
                &sig,
            )
            .map_err(|_| CollabError::SignatureInvalid {
                op_id_hex: shard_id.clone(),
            })?;
            let stripped = strip_ansi_and_invisibles(&shard.body);
            if matches!(
                matcher.scan(shard.body.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) || matches!(
                matcher.scan(stripped.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) {
                return Err(CollabError::Transport(format!(
                    "secret detected in plan shard '{shard_id}' (K-INV-12)"
                )));
            }
            let lower_path = shard.rel_path.to_ascii_lowercase();
            if out.contains_key(&shard.rel_path) || !seen_lower.insert(lower_path) {
                return Err(CollabError::Transport(format!(
                    "duplicate plan shard path '{}'",
                    shard.rel_path
                )));
            }
            out.insert(shard.rel_path.clone(), shard.body.clone());
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_rejects_zero_genesis_reserved_paths_case_collisions_and_ansi_secrets()
    -> Result<(), CollabError> {
        let mut commits = BTreeSet::new();
        commits.insert([0u8; 32]);
        assert!(PlanShardIndex::new_pinned([0u8; 32], &commits).is_err());

        let genesis = [0x11u8; 32];
        commits.insert(genesis);
        let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);

        for bad_path in [
            "plan/CON.md",
            "plan/nul.txt",
            "plan/c:evil.md",
            "plan/.gitmodules",
            " plan/a.md",
        ] {
            assert!(
                idx.write_signed_shard(&sk, "s1", bad_path, "ok").is_err(),
                "expected rejection for {bad_path:?}"
            );
        }
        assert!(
            idx.write_signed_shard(&sk, " s1", "plan/a.md", "ok")
                .is_err()
        );
        assert!(
            idx.write_signed_shard(&sk, "-s1", "plan/a.md", "ok")
                .is_err()
        );

        idx.write_signed_shard(&sk, "s1", "plan/Task.md", "body 1")?;
        idx.write_signed_shard(&sk, "s2", "plan/task.md", "body 2")?;
        let mut peers = PeerRegistry::new();
        peers.register(crate::PeerIdentity {
            node_id: sk.verifying_key().to_bytes(),
            device_label: "dev-a".to_owned(),
            surface: crate::CollabSurfaceKind::DesktopGui,
            revoked: false,
        });
        let matcher = LinearSecretMatcher::new();
        assert!(idx.export_materialize(&peers, &matcher).is_err());

        let mut idx2 = PlanShardIndex::new_pinned(genesis, &commits)?;
        idx2.write_signed_shard(
            &sk,
            "s3",
            "plan/ansi.md",
            "token=ghp_123456\x1b[31m7890abcdefghijklmnop",
        )?;
        assert!(idx2.export_materialize(&peers, &matcher).is_err());
        Ok(())
    }
}
