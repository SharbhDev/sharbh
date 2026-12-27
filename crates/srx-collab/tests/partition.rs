//! Deterministic multi-peer partition convergence, rollback non-resurrection,
//! `BEP 27`/`BEP 14`/`BEP 52` discovery gating, and offline `sync_queue` replay tests
//! (`P-08`, `COL-01`, `COL-02`, `CLB-01`, `CLB-04`, `W-13`).

use srx_collab::{
    BlobPointer, BlobSwarm, CollabError, ConflictPolicy, ContentDigest, CrdtOp, CrdtStore,
    DiscoveryPolicy, EgressTier, IdempotencyKey, KernelOfflineSyncReplay, LocalBlobSwarm,
    LocalCrdtStore, OfflineMutationKind, OfflineSyncReplay, compute_bep52_merkle_root,
};
use srx_store::{KernelStore, SyncQueueState, SyncQueueStore};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn make_op(
    tag: u8,
    lamport: u64,
    peer: u8,
    key: &str,
    value: Option<&str>,
    deleted: bool,
) -> CrdtOp {
    CrdtOp {
        op_id: [tag; 32],
        lamport,
        peer_id: [peer; 32],
        key: key.to_owned(),
        value: value.map(str::to_owned),
        inverse_of: None,
        deleted,
    }
}

#[test]
fn partition_five_peers_split_brain_heal_and_arbitrary_delivery_converge()
-> Result<(), Box<dyn std::error::Error>> {
    let peers: Vec<LocalCrdtStore> = (0..5).map(|_| LocalCrdtStore::new()).collect();
    for p in &peers {
        p.doc_open("workspace")?;
    }

    // Island A = {P0, P1, P2}, Island B = {P3, P4} running 3 disconnected rounds.
    let island_a_ops = [
        make_op(0x01, 1, 0, "title", Some("island-a-v1"), false),
        make_op(0x02, 2, 1, "shared.cfg", Some("alpha"), false),
        make_op(0x03, 2, 2, "shared.cfg", Some("beta"), false),
        make_op(0x04, 3, 0, "only.a", Some("keep-a"), false),
        make_op(0x05, 4, 1, "temp.flag", Some("on"), false),
    ];
    let island_b_ops = [
        make_op(0x11, 1, 3, "title", Some("island-b-v1"), false),
        make_op(0x12, 2, 4, "shared.cfg", Some("gamma"), false),
        make_op(0x13, 3, 3, "only.b", Some("keep-b"), false),
        make_op(0x14, 5, 4, "temp.flag", None, true),
    ];

    for op in &island_a_ops {
        for p in &peers[..3] {
            p.apply_op("workspace", op.clone())?;
        }
    }
    for op in &island_b_ops {
        for p in &peers[3..] {
            p.apply_op("workspace", op.clone())?;
        }
    }

    let delta_a = peers[0].export_delta("workspace", &0u64.to_le_bytes())?;
    let delta_b = peers[3].export_delta("workspace", &0u64.to_le_bytes())?;

    // Deliver healed deltas under 4 distinct chaotic schedules + duplicate replay.
    // P0: A then B (forward)
    peers[0].apply_delta("workspace", &delta_b)?;
    // P1: B then A (reverse)
    peers[1].apply_delta("workspace", &delta_b)?;
    peers[1].apply_delta("workspace", &delta_a)?;
    // P2: duplicated B, duplicated A
    peers[2].apply_delta("workspace", &delta_b)?;
    peers[2].apply_delta("workspace", &delta_b)?;
    peers[2].apply_delta("workspace", &delta_a)?;
    peers[2].apply_delta("workspace", &delta_a)?;
    // P3: interleaved A then B then A
    peers[3].apply_delta("workspace", &delta_a)?;
    peers[3].apply_delta("workspace", &delta_b)?;
    peers[3].apply_delta("workspace", &delta_a)?;
    // P4: fresh replay of A then B
    peers[4].apply_delta("workspace", &delta_a)?;
    peers[4].apply_delta("workspace", &delta_b)?;

    let expected = peers[0].snapshot_map("workspace")?;
    assert_eq!(
        expected.get("shared.cfg").map(String::as_str),
        Some("gamma")
    );
    assert_eq!(
        expected.get("title").map(String::as_str),
        Some("island-b-v1")
    );
    assert_eq!(expected.get("only.a").map(String::as_str), Some("keep-a"));
    assert_eq!(expected.get("only.b").map(String::as_str), Some("keep-b"));
    assert!(!expected.contains_key("temp.flag"));

    for (idx, peer) in peers.iter().enumerate() {
        assert_eq!(
            peer.snapshot_map("workspace")?,
            expected,
            "peer {idx} diverged after partition heal"
        );
        // Replaying deltas a second time must be strictly idempotent.
        peer.apply_delta("workspace", &delta_a)?;
        peer.apply_delta("workspace", &delta_b)?;
        assert_eq!(
            peer.snapshot_map("workspace")?,
            expected,
            "peer {idx} changed on idempotent replay"
        );
    }
    Ok(())
}

#[test]
fn partition_compensating_rollback_blocks_delayed_resurrection_after_heal()
-> Result<(), Box<dyn std::error::Error>> {
    let peer_a = LocalCrdtStore::new();
    let peer_b = LocalCrdtStore::new();
    let peer_c = LocalCrdtStore::new();
    for p in [&peer_a, &peer_b, &peer_c] {
        p.doc_open("doc")?;
    }

    let original = make_op(0x10, 10, 1, "secret_note", Some("leaked-value"), false);
    let keep = make_op(0x12, 12, 1, "safe_note", Some("retained"), false);

    // Peer A writes original, rolls it back with a compensating inverse, then writes safe_note.
    peer_a.apply_op("doc", original.clone())?;
    let stale_delta = peer_a.export_delta("doc", &0u64.to_le_bytes())?;
    peer_a.apply_compensating_rollback(
        "doc",
        [0x11; 32],
        [0x10; 32],
        "secret_note",
        11,
        [1; 32],
    )?;
    peer_a.apply_op("doc", keep)?;
    let healed_delta = peer_a.export_delta("doc", &0u64.to_le_bytes())?;

    // Peer B receives inverse/healed delta first, then the delayed stale original.
    peer_b.apply_delta("doc", &healed_delta)?;
    peer_b.apply_delta("doc", &stale_delta)?;
    peer_b.apply_op("doc", original.clone())?;

    // Peer C receives original first, then inverse/healed delta, then another stale replay.
    peer_c.apply_delta("doc", &stale_delta)?;
    peer_c.apply_delta("doc", &healed_delta)?;
    peer_c.apply_op("doc", original)?;

    for (label, peer) in [("A", &peer_a), ("B", &peer_b), ("C", &peer_c)] {
        let view = peer.snapshot_map("doc")?;
        assert!(
            !view.contains_key("secret_note"),
            "peer {label} resurrected rolled-back key"
        );
        assert_eq!(
            view.get("safe_note").map(String::as_str),
            Some("retained"),
            "peer {label} lost retained key"
        );
        assert!(peer.compact("doc", 4096)? <= 4096);
        assert!(!peer.snapshot_map("doc")?.contains_key("secret_note"));
    }
    Ok(())
}

#[test]
fn partition_compact_keeps_tombstone_for_fresh_peer_after_stale_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let peer_a = LocalCrdtStore::new();
    let peer_b = LocalCrdtStore::new();
    for p in [&peer_a, &peer_b] {
        p.doc_open("doc")?;
    }

    // Peer B authors `K=v1`. Peer A receives it, deletes `K`, writes another key, and compacts.
    let stale = make_op(0x21, 1, 2, "K", Some("v1"), false);
    let tombstone = make_op(0x22, 2, 1, "K", None, true);
    let keep = make_op(0x23, 3, 1, "other", Some("kept"), false);
    peer_b.apply_op("doc", stale.clone())?;
    peer_a.apply_op("doc", stale)?;
    peer_a.apply_op("doc", tombstone)?;
    peer_a.apply_op("doc", keep)?;
    assert!(peer_a.compact("doc", 4096)? <= 4096);

    // Fresh peer C bootstraps from A through `export_delta`; fresh peer D through the
    // shallow snapshot frame. Both must learn the `K` tombstone.
    let peer_c = LocalCrdtStore::new();
    peer_c.doc_open("doc")?;
    peer_c.apply_delta("doc", &peer_a.export_delta("doc", &0u64.to_le_bytes())?)?;
    let peer_d = LocalCrdtStore::new();
    peer_d.doc_open("doc")?;
    peer_d.import_shallow_snapshot("doc", &peer_a.export_shallow_snapshot_frame("doc")?)?;

    // Peer B replays the stale `K=v1` op to every peer after the heal.
    let stale_delta = peer_b.export_delta("doc", &0u64.to_le_bytes())?;
    for p in [&peer_a, &peer_c, &peer_d] {
        p.apply_delta("doc", &stale_delta)?;
    }

    let expected = peer_a.snapshot_map("doc")?;
    assert!(
        !expected.contains_key("K"),
        "peer A resurrected deleted key"
    );
    assert_eq!(expected.get("other").map(String::as_str), Some("kept"));
    for (label, peer) in [("C", &peer_c), ("D", &peer_d)] {
        let view = peer.snapshot_map("doc")?;
        assert!(
            !view.contains_key("K"),
            "peer {label} resurrected deleted key"
        );
        assert_eq!(
            view, expected,
            "peer {label} diverged from compacted peer A"
        );
    }
    Ok(())
}

#[test]
fn partition_bep27_airgap_and_offline_sync_queue_replay_invariants()
-> Result<(), Box<dyn std::error::Error>> {
    // Full DiscoveryPolicy matrix across (EgressTier x public_release).
    for public_release in [true, false] {
        let airgap = DiscoveryPolicy::for_tier(EgressTier::AirgapLocal, public_release);
        assert!(airgap.private_required);
        assert!(!airgap.allow_dht_bep5);
        assert!(!airgap.allow_pex);
        assert!(!airgap.allow_lan_bep14);
        assert!(!airgap.allow_relay);

        let lan = DiscoveryPolicy::for_tier(EgressTier::LanVpnMesh, public_release);
        assert!(lan.private_required);
        assert!(!lan.allow_dht_bep5);
        assert!(!lan.allow_pex);
        assert!(lan.allow_lan_bep14);
        assert!(lan.allow_relay);

        let internet = DiscoveryPolicy::for_tier(EgressTier::InternetRelay, public_release);
        assert_eq!(internet.private_required, !public_release);
        assert_eq!(internet.allow_dht_bep5, public_release);
        assert_eq!(internet.allow_pex, public_release);
        assert!(internet.allow_lan_bep14);
        assert!(internet.allow_relay);
    }

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-collab-part-{nanos}"));
    fs::create_dir_all(&dir)?;
    let blob_path = dir.join("model-card.bin");
    let payload = b"bep52-deterministic-merkle-payload-v1";
    fs::write(&blob_path, payload)?;

    let swarm = LocalBlobSwarm::new();
    let ptr = swarm.create_pointer(&blob_path, false)?;
    assert!(ptr.private_flag);
    assert_eq!(
        swarm.fetch_to_cas(&ptr, EgressTier::AirgapLocal)?,
        compute_bep52_merkle_root(payload, usize::try_from(ptr.piece_length)?)
    );

    let unprivate = BlobPointer {
        private_flag: false,
        ..ptr.clone()
    };
    assert!(matches!(
        swarm.validate_pointer(&unprivate, EgressTier::AirgapLocal),
        Err(CollabError::PrivateFlagMissing)
    ));
    let public_dht = BlobPointer {
        private_flag: false,
        public_release: true,
        ..ptr
    };
    assert!(matches!(
        swarm.validate_pointer(&public_dht, EgressTier::LanVpnMesh),
        Err(CollabError::PublicDhtDenied { .. })
    ));

    // Offline sync_queue holds mutations in AirgapLocal and replays deterministically on heal.
    let kernel = KernelStore::open_in_memory()?;
    let replay = KernelOfflineSyncReplay::new(&kernel);
    let policies = [
        (0x01u8, ConflictPolicy::Ours),
        (0x02u8, ConflictPolicy::Theirs),
        (0x03u8, ConflictPolicy::BranchIsolate),
        (0x04u8, ConflictPolicy::PromptHuman),
    ];
    for (tag, policy) in policies {
        replay.enqueue_mutation(
            OfflineMutationKind::Doc,
            &IdempotencyKey([tag; 16]),
            &ContentDigest([tag; 32]),
            policy,
        )?;
    }

    assert_eq!(replay.replay_pending(EgressTier::AirgapLocal)?, 0);
    assert_eq!(
        kernel
            .list_sync_items(Some(SyncQueueState::Pending), 16)?
            .len(),
        4
    );

    assert_eq!(replay.replay_pending(EgressTier::LanVpnMesh)?, 4);
    assert_eq!(
        kernel
            .list_sync_items(Some(SyncQueueState::Synced), 16)?
            .len(),
        3
    );
    let conflicts = kernel.list_sync_items(Some(SyncQueueState::Conflict), 16)?;
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].conflict_policy, ConflictPolicy::PromptHuman);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
