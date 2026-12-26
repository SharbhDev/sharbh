//! Deterministic bounded soak driver for `srx-collab` (`t-v10-soak-rss-harness`).

use crate::{
    ChangeId, CobKind, CobStore, CollabDb, CollabError, CollabSurfaceKind, CrdtDeltaFrame, CrdtOp,
    CrdtStore, IDLE_RSS_COMPACT_BYTES, LocalCrdtStore, PeerIdentity, PeerRegistry, SignedCobStore,
    sign_cob_op, verify_cob_op,
};
use ed25519_dalek::SigningKey;
use srx_kernel::{AuditCategory, AuditLedger, AuditOutboxEntry, BreakerConfig, OutboxSeq};
use srx_store::AuditStore;
use std::path::{Component, Path};
use uuid::Uuid;

/// Maximum synthetic cycles permitted in one `srx-collab` soak invocation.
pub const MAX_COLLAB_SOAK_CYCLES: u32 = 10_000;
const MAX_SOAK_PATH_BYTES: usize = 4_096;

/// Summary metrics emitted by [`run_collab_soak_cycles`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CollabSoakStats {
    pub cycles: u32,
    pub crdt_ops_applied: u64,
    pub cob_ops_verified: u64,
    pub compacted_snapshots: u64,
    pub audit_rows_verified: u64,
}

fn is_disallowed_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_soak_work_dir(work_dir: &Path) -> Result<(), CollabError> {
    let raw = work_dir.to_string_lossy();
    if raw.is_empty()
        || raw.len() > MAX_SOAK_PATH_BYTES
        || raw.chars().any(is_disallowed_path_char)
        || work_dir
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CollabError::Storage(
            "soak work_dir contains invalid characters or parent traversal".to_owned(),
        ));
    }
    for ancestor in work_dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if let Ok(meta) = std::fs::symlink_metadata(ancestor)
            && meta.file_type().is_symlink()
        {
            return Err(CollabError::Storage(format!(
                "soak work_dir ancestor '{}' must not be a symlink",
                ancestor.display()
            )));
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(work_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(CollabError::Storage(format!(
            "soak work_dir '{}' must be a real directory",
            work_dir.display()
        )));
    }
    Ok(())
}

fn reject_symlink_db_file(path: &Path) -> Result<(), CollabError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(CollabError::Storage(format!(
            "soak database path '{}' must not be a symlink or directory",
            path.display()
        )));
    }
    Ok(())
}

fn op_id_for(tag: u8, cycle: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = tag;
    out[1..5].copy_from_slice(&cycle.to_le_bytes());
    out
}

/// Runs `cycles` bounded CRDT, signed-COB, SQLite, and `srx-audit.db` hash-chain soak cycles.
pub fn run_collab_soak_cycles(
    cycles: u32,
    work_dir: &Path,
) -> Result<CollabSoakStats, CollabError> {
    if cycles == 0 || cycles > MAX_COLLAB_SOAK_CYCLES {
        return Err(CollabError::Transport(format!(
            "soak cycles must be in 1..={MAX_COLLAB_SOAK_CYCLES}"
        )));
    }
    validate_soak_work_dir(work_dir)?;
    std::fs::create_dir_all(work_dir)
        .map_err(|e| CollabError::Storage(format!("mkdir soak work_dir: {e}")))?;

    let collab_path = work_dir.join("srx-collab.db");
    let audit_path = work_dir.join("srx-audit.db");
    reject_symlink_db_file(&collab_path)?;
    reject_symlink_db_file(&audit_path)?;

    let collab_db = CollabDb::open(&collab_path)?;
    let audit_db = AuditStore::open(&audit_path, BreakerConfig::default())
        .map_err(|e| CollabError::Storage(format!("open soak audit db: {e}")))?;

    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let peer_pubkey = signing_key.verifying_key().to_bytes();
    let mut peers = PeerRegistry::new();
    peers.register(PeerIdentity {
        node_id: peer_pubkey,
        device_label: "soak-peer".to_owned(),
        surface: CollabSurfaceKind::CliTui,
        revoked: false,
    });
    collab_db.upsert_peer(&peer_pubkey, "soak-peer", "CliTui", false, 1)?;

    let crdt_a = LocalCrdtStore::new();
    let crdt_b = LocalCrdtStore::new();
    let doc_id = "soak:doc:v1";
    crdt_a.doc_open(doc_id)?;
    crdt_b.doc_open(doc_id)?;

    let (head_seq, _) = audit_db
        .head_hash()
        .map_err(|e| CollabError::Storage(format!("read soak audit head: {e}")))?;
    let mut next_outbox = head_seq.saturating_add(1);
    let mut crdt_ops_applied = 0u64;
    let mut cob_ops_verified = 0u64;
    let mut compacted_snapshots = 0u64;
    let mut audit_rows_verified = 0u64;

    let mut last_cob_id: Option<[u8; 32]> = None;
    let cob_store = SignedCobStore::new(peers.clone());
    let base_ns = 1_700_000_000_000_000_000i64;

    for cycle in 0..cycles {
        let lamport = u64::from(cycle).saturating_add(1);
        let op_id = op_id_for(0xC1, cycle);
        let frame = CrdtDeltaFrame {
            version: 1,
            declared_uncompressed_bytes: 64,
            ops: vec![CrdtOp {
                op_id,
                lamport,
                peer_id: peer_pubkey,
                key: format!("slot-{}", cycle % 8),
                value: Some(format!("v{cycle}")),
                inverse_of: None,
                deleted: false,
            }],
        };
        let encoded = serde_json::to_vec(&frame)
            .map_err(|e| CollabError::Transport(format!("encode soak delta: {e}")))?;
        crdt_a.apply_delta(doc_id, &encoded)?;
        crdt_b.apply_delta(doc_id, &encoded)?;
        crdt_ops_applied += 2;

        if crdt_a.snapshot_map(doc_id)? != crdt_b.snapshot_map(doc_id)? {
            return Err(CollabError::Transport(format!(
                "CRDT divergence detected at soak cycle {cycle}"
            )));
        }

        let _ = crdt_a.compact(doc_id, IDLE_RSS_COMPACT_BYTES)?;
        let _ = crdt_b.compact(doc_id, IDLE_RSS_COMPACT_BYTES)?;
        let snap = crdt_a.export_shallow_snapshot(
            doc_id,
            ChangeId(
                op_id_for(0xD0, cycle)[..16]
                    .try_into()
                    .unwrap_or([0xD0; 16]),
            ),
        )?;
        collab_db.save_snapshot(doc_id, &snap, base_ns.saturating_add(i64::from(cycle)))?;
        compacted_snapshots += 1;

        let cob_id = op_id_for(0xE2, cycle);
        let parents = last_cob_id.into_iter().collect();
        let cob = sign_cob_op(
            &signing_key,
            CobKind::Plan,
            "t-soak-live",
            cob_id,
            parents,
            Some(ChangeId(
                op_id_for(0xD0, cycle)[..16]
                    .try_into()
                    .unwrap_or([0xD0; 16]),
            )),
            format!("cycle={cycle}").into_bytes(),
            base_ns.saturating_add(i64::from(cycle)),
        );
        verify_cob_op(&cob, &peers)?;
        cob_store.append_signed(&cob)?;
        last_cob_id = Some(cob_id);
        cob_ops_verified += 1;

        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(next_outbox),
            event_id: Uuid::now_v7(),
            category: AuditCategory::PolicyDecision,
            actor: "srx-collab:soak".to_owned(),
            payload_jcs: format!("{{\"cycle\":{cycle},\"op\":\"collab_soak\"}}"),
            created_ns: base_ns.saturating_add(i64::from(cycle)),
        };
        next_outbox = next_outbox.saturating_add(1);
        audit_db
            .append_event_with_ext(&entry, "{}")
            .map_err(|e| CollabError::Storage(format!("append soak audit event: {e}")))?;
        audit_rows_verified = audit_db
            .verify_chain(1, None)
            .map_err(|e| CollabError::Storage(format!("verify soak audit chain: {e}")))?;
    }

    Ok(CollabSoakStats {
        cycles,
        crdt_ops_applied,
        cob_ops_verified,
        compacted_snapshots,
        audit_rows_verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_and_invisible_soak_work_dirs() {
        for bad in [
            Path::new(""),
            Path::new("../escape"),
            Path::new("tmp/dir\u{202E}evil"),
            Path::new("tmp/dir\u{E0041}"),
            Path::new("tmp/dir\x07"),
        ] {
            assert!(
                matches!(run_collab_soak_cycles(1, bad), Err(CollabError::Storage(_))),
                "expected Storage error for {bad:?}"
            );
        }
    }
}
