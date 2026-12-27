#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Integration tests for `srx-collab` (`FF-105`, `FF-131`, `COL-01..02`, `CLB-01..04`,
//! `CLB-07..08`, `CLB-10`, `W-13`).

use ed25519_dalek::SigningKey;
use srx_collab::{
    AvRoomTransport, BlobPointer, BlobSwarm, ChangeId, CobKind, CobStore, CollabDb, CollabError,
    CollabSurfaceKind, ConflictPolicy, ContentDigest, CrdtDeltaFrame, CrdtOp, CrdtStore,
    DEFAULT_TRANSFER_TTL_NS, DiscoveryPolicy, EgressTier, IdempotencyKey, KernelOfflineSyncReplay,
    LocalAvRoomTransport, LocalBlobSwarm, LocalCrdtStore, LocalMeshTransport,
    MAX_DELTA_FRAME_BYTES, MAX_DELTA_OPS, MAX_HOT_PROSE_SHARDS, MAX_TORRENT_POINTER_BYTES,
    MAX_WAN_FRAME_BYTES, MailboxEntry, MeshTransport, OfflineMutationKind, OfflineSyncReplay,
    PeerIdentity, PeerRegistry, PlanCrEdge, PlanCrNode, PlanShardIndex, SdpGlareRole, SessionId,
    SignedCobStore, TransferDirection, TransferManifest, TransportPath, WAN_FRAME_MAGIC,
    WAN_PROTO_MAJOR, WanFrame, compute_bep52_merkle_root, resolve_sdp_glare, sign_cob_op,
    sign_sdp_offer, sign_transfer_manifest, validate_proxy_url, verify_sdp_offer,
    verify_transfer_manifest,
};
use srx_policy::LinearSecretMatcher;
use srx_proto::{
    Bucket, EvidenceTier, Oid, ProtoVersion, RepoHashAlgo, Sha384Digest, Verdict,
    VerificationEnvelope, VerificationStatus,
};
use srx_store::{KernelStore, SyncQueueState, SyncQueueStore};
use std::collections::BTreeSet;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn peer_from_key(sk: &SigningKey, label: &str, revoked: bool) -> PeerIdentity {
    PeerIdentity {
        node_id: sk.verifying_key().to_bytes(),
        device_label: label.to_owned(),
        surface: CollabSurfaceKind::DesktopGui,
        revoked,
    }
}

#[test]
fn col_01_four_peer_crdt_convergence_and_pins_movable_list()
-> Result<(), Box<dyn std::error::Error>> {
    let peers = [[1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32]];
    let ops = vec![
        CrdtOp {
            op_id: [10; 32],
            lamport: 1,
            peer_id: peers[0],
            key: "doc.title".to_owned(),
            value: Some("draft".to_owned()),
            inverse_of: None,
            deleted: false,
        },
        CrdtOp {
            op_id: [20; 32],
            lamport: 2,
            peer_id: peers[1],
            key: "doc.title".to_owned(),
            value: Some("review-a".to_owned()),
            inverse_of: None,
            deleted: false,
        },
        CrdtOp {
            op_id: [30; 32],
            lamport: 2,
            peer_id: peers[2],
            key: "doc.title".to_owned(),
            value: Some("review-b".to_owned()),
            inverse_of: None,
            deleted: false,
        },
        CrdtOp {
            op_id: [40; 32],
            lamport: 3,
            peer_id: peers[3],
            key: "task.status".to_owned(),
            value: Some("done".to_owned()),
            inverse_of: None,
            deleted: false,
        },
    ];

    let forward = LocalCrdtStore::new();
    forward.doc_open("main-doc")?;
    for op in &ops {
        forward.apply_op("main-doc", op.clone())?;
    }

    let reversed = LocalCrdtStore::new();
    reversed.doc_open("main-doc")?;
    for op in ops.iter().rev() {
        reversed.apply_op("main-doc", op.clone())?;
    }

    assert_eq!(
        forward.snapshot_map("main-doc")?,
        reversed.snapshot_map("main-doc")?
    );
    assert_eq!(
        forward
            .snapshot_map("main-doc")?
            .get("doc.title")
            .map(String::as_str),
        Some("review-b")
    );

    // Export delta and interop JSON cleanly.
    let delta = forward.export_delta("main-doc", &2u64.to_le_bytes())?;
    let replica = LocalCrdtStore::new();
    replica.apply_delta("main-doc", &delta)?;
    let interop = replica.export_interop_json("main-doc")?;
    assert!(String::from_utf8_lossy(&interop).contains("review-b"));

    let shallow = forward.export_shallow_snapshot("main-doc", ChangeId([0xaa; 16]))?;
    assert!(String::from_utf8_lossy(&shallow).contains("main-doc"));

    // Ordered pins movable list (srx:pins:v1).
    forward.move_pin("thread-a", 0)?;
    forward.move_pin("thread-b", 1)?;
    forward.move_pin("thread-c", 2)?;
    assert_eq!(
        forward.move_pin("thread-c", 0)?,
        vec!["thread-c", "thread-a", "thread-b"]
    );
    assert_eq!(forward.list_pins()?.len(), 3);
    Ok(())
}

#[test]
fn clb_01_undo_barrier_and_compensating_op_prevent_resurrection()
-> Result<(), Box<dyn std::error::Error>> {
    let store = LocalCrdtStore::new();
    let bad_op = CrdtOp {
        op_id: [0xbb; 32],
        lamport: 5,
        peer_id: [1; 32],
        key: "note".to_owned(),
        value: Some("reverted".to_owned()),
        inverse_of: None,
        deleted: false,
    };
    store.apply_op("doc-1", bad_op.clone())?;
    store.apply_compensating_rollback("doc-1", [0xcc; 32], [0xbb; 32], "note", 6, [1; 32])?;
    store.record_undo_barrier("doc-1", 6)?;

    // Delayed replay of rolled-back op and older lamport op must NOT resurrect.
    store.apply_op("doc-1", bad_op)?;
    store.apply_op(
        "doc-1",
        CrdtOp {
            op_id: [0xdd; 32],
            lamport: 4,
            peer_id: [2; 32],
            key: "note".to_owned(),
            value: Some("stale".to_owned()),
            inverse_of: None,
            deleted: false,
        },
    )?;
    assert!(store.snapshot_map("doc-1")?.is_empty());

    let compacted = store.compact("doc-1", 1024)?;
    assert!(compacted <= 1024);
    assert_eq!(store.compactions_count(), 1);
    Ok(())
}

#[test]
fn clb_10_crdt_anti_bomb_and_wan_frame_codec_bounds() -> Result<(), Box<dyn std::error::Error>> {
    let store = LocalCrdtStore::new();

    // Oversized delta frame rejected.
    let huge = vec![b' '; MAX_DELTA_FRAME_BYTES + 1];
    assert!(matches!(
        store.apply_delta("d", &huge),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    // Expansion ratio > 16:1 rejected.
    let bomb = CrdtDeltaFrame {
        version: 1,
        declared_uncompressed_bytes: 100_000,
        ops: Vec::new(),
    };
    let bomb_bytes = serde_json::to_vec(&bomb)?;
    assert!(matches!(
        store.apply_delta("d", &bomb_bytes),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    // Op count > 10,000 rejected via validate().
    let too_many_ops = CrdtDeltaFrame {
        version: 1,
        declared_uncompressed_bytes: 1,
        ops: vec![
            CrdtOp {
                op_id: [0; 32],
                lamport: 1,
                peer_id: [0; 32],
                key: "k".to_owned(),
                value: None,
                inverse_of: None,
                deleted: true,
            };
            MAX_DELTA_OPS + 1
        ],
    };
    assert!(too_many_ops.validate(MAX_DELTA_FRAME_BYTES).is_err());

    // WAN 12-byte frame round trip + malformed safety.
    let frame = WanFrame {
        channel: 7,
        flags: 3,
        payload: b"hello-wan".to_vec(),
    };
    let encoded = frame.encode()?;
    assert_eq!(WanFrame::decode(&encoded)?, frame);

    assert!(WanFrame::decode(&[0u8; 4]).is_err());
    let mut bad_magic = encoded.clone();
    bad_magic[0] = 0x00;
    assert!(WanFrame::decode(&bad_magic).is_err());
    let mut bad_major = encoded.clone();
    bad_major[2] = WAN_PROTO_MAJOR + 1;
    assert!(WanFrame::decode(&bad_major).is_err());
    let mut bad_len = vec![0u8; 12];
    bad_len[0..2].copy_from_slice(&WAN_FRAME_MAGIC.to_le_bytes());
    bad_len[2] = WAN_PROTO_MAJOR;
    bad_len[8..12].copy_from_slice(&((MAX_WAN_FRAME_BYTES as u32) + 1).to_le_bytes());
    assert!(matches!(
        WanFrame::decode(&bad_len),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));
    Ok(())
}

#[test]
fn ff_131_sharded_plan_genesis_tarjan_scc_and_materialize() -> Result<(), Box<dyn std::error::Error>>
{
    let genesis = [0x12; 32];
    let mut commits = BTreeSet::new();
    assert!(matches!(
        PlanShardIndex::new_pinned(genesis, &commits),
        Err(CollabError::GenesisMismatch { .. })
    ));
    commits.insert(genesis);

    let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
    assert!(idx.index_doc_id().starts_with("plan-index:"));

    let sk = SigningKey::from_bytes(&[0x44; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "maintainer", false));

    // LRU cap keeps <= 8 hot prose shards and spills older ones to cold.
    for i in 0..(MAX_HOT_PROSE_SHARDS + 3) {
        idx.write_signed_shard(
            &sk,
            &format!("shard-{i}"),
            &format!("plan/tasks/t-{i}.md"),
            &format!("# Task {i}\nClean prose.\n"),
        )?;
    }
    assert_eq!(idx.hot_shard_count(), MAX_HOT_PROSE_SHARDS);
    assert_eq!(idx.cold_shard_count(), 3);

    // Reject path traversal (K-INV-13).
    assert!(
        idx.write_signed_shard(&sk, "bad", "../escape.md", "nope")
            .is_err()
    );

    // Tarjan SCC quarantines full cycle (A <-> B) and leaves acyclic node C unblocked.
    for id in ["A", "B", "C"] {
        idx.upsert_node(PlanCrNode {
            id: id.to_owned(),
            title: id.to_owned(),
            prose_shard: format!("shard-{id}"),
            cycle_conflict: false,
        });
    }
    idx.add_edge(PlanCrEdge {
        from_id: "A".to_owned(),
        to_id: "B".to_owned(),
        lamport: 1,
        peer_id: [1; 32],
        cycle_conflict: false,
    });
    idx.add_edge(PlanCrEdge {
        from_id: "B".to_owned(),
        to_id: "A".to_owned(),
        lamport: 99,
        peer_id: [2; 32],
        cycle_conflict: false,
    });
    idx.add_edge(PlanCrEdge {
        from_id: "C".to_owned(),
        to_id: "A".to_owned(),
        lamport: 2,
        peer_id: [1; 32],
        cycle_conflict: false,
    });

    let sccs = idx.quarantine_cycles();
    assert_eq!(sccs, vec![vec!["A".to_owned(), "B".to_owned()]]);
    assert!(idx.is_dispatch_blocked("A"));
    assert!(idx.is_dispatch_blocked("B"));
    assert!(!idx.is_dispatch_blocked("C"));

    let matcher = LinearSecretMatcher::new();
    let files = idx.export_materialize(&peers, &matcher)?;
    assert_eq!(files.len(), MAX_HOT_PROSE_SHARDS + 3);

    // K-INV-12 secret rejected on export_materialize.
    idx.write_signed_shard(
        &sk,
        "leaky",
        "plan/tasks/leaky.md",
        "token=ghp_1234567890abcdefghijklmnop",
    )?;
    assert!(idx.export_materialize(&peers, &matcher).is_err());

    // Revoked peer fails closed on export_materialize (CLB-03).
    peers.revoke_peer(sk.verifying_key().to_bytes());
    assert!(matches!(
        idx.export_materialize(&peers, &matcher),
        Err(CollabError::PeerRevoked { .. })
    ));
    Ok(())
}

#[test]
fn clb_02_03_signed_cob_store_revocation_and_review_badge() -> Result<(), Box<dyn std::error::Error>>
{
    let sk_ok = SigningKey::from_bytes(&[0x51; 32]);
    let sk_bad = SigningKey::from_bytes(&[0x52; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk_ok, "ok-peer", false));
    peers.register(peer_from_key(&sk_bad, "revoked-peer", true));

    let store = SignedCobStore::new(peers);
    let cid = ChangeId([0x77; 16]);
    let op1 = sign_cob_op(
        &sk_ok,
        CobKind::Review,
        "rev-1",
        [0x01; 32],
        Vec::new(),
        Some(cid),
        b"comment-1".to_vec(),
        10,
    );
    store.append_signed(&op1)?;

    let mut tampered = sign_cob_op(
        &sk_ok,
        CobKind::Review,
        "rev-1",
        [0x02; 32],
        vec![[0x01; 32]],
        Some(cid),
        b"comment-2".to_vec(),
        20,
    );
    tampered.payload_cbor = b"forged".to_vec();
    assert!(matches!(
        store.append_signed(&tampered),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let revoked_op = sign_cob_op(
        &sk_bad,
        CobKind::Review,
        "rev-1",
        [0x03; 32],
        vec![[0x01; 32]],
        Some(cid),
        b"rogue".to_vec(),
        30,
    );
    assert!(matches!(
        store.append_signed(&revoked_op),
        Err(CollabError::PeerRevoked { .. })
    ));

    store.verify_chain(CobKind::Review, "rev-1")?;
    assert_eq!(store.list_ops(CobKind::Review, "rev-1")?.len(), 1);

    let env = VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: [0x99; 16],
        change_id: cid,
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: [0xaa; 32],
        },
        pre_tree_sha384: Sha384Digest([0x11; 48]),
        post_tree_sha384: Sha384Digest([0x11; 48]),
        bucket: Bucket::Deterministic,
        tier: EvidenceTier::DynamicTest,
        status: VerificationStatus::Verified,
        verdict: Verdict::Pass,
        verifier_id: "srx-verify".to_owned(),
        tool_version: "0.0.1".to_owned(),
        eval_utc: "2026-12-21T00:00:00Z".to_owned(),
        duration_ms: 12,
        evidence_digest: ContentDigest([0x22; 32]),
        read_only_verified: true,
        summary: "all checks green".to_owned(),
    };
    store.attach_review_badge(cid, &env)?;
    assert_eq!(store.review_badges(cid)?.len(), 1);
    Ok(())
}

#[test]
fn col_05_cob_verify_chain_independent_of_append_order() -> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x53; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "order-peer", false));
    let store = SignedCobStore::new(peers);
    let cid = ChangeId([0x78; 16]);
    let sign = |object_id: &str, op_id: u8, parents: Vec<[u8; 32]>, payload: &[u8]| {
        sign_cob_op(
            &sk,
            CobKind::Review,
            object_id,
            [op_id; 32],
            parents,
            Some(cid),
            payload.to_vec(),
            i64::from(op_id),
        )
    };

    // Reversed delivery: child B lands before parent A. Both are valid and signed.
    let op_a = sign("rev-order", 0x0a, Vec::new(), b"root");
    let op_b = sign("rev-order", 0x0b, vec![[0x0a; 32]], b"child");
    store.append_signed(&op_b)?;
    store.append_signed(&op_a)?;
    let stored: Vec<u8> = store
        .list_ops(CobKind::Review, "rev-order")?
        .iter()
        .map(|op| op.op_id[0])
        .collect();
    assert_eq!(stored, vec![0x0b, 0x0a]);
    store.verify_chain(CobKind::Review, "rev-order")?;

    // A parent that never arrived: the chain is incomplete, not tampered.
    let orphan = sign("rev-absent", 0x0c, vec![[0x0d; 32]], b"orphan");
    store.append_signed(&orphan)?;
    match store.verify_chain(CobKind::Review, "rev-absent") {
        Err(CollabError::Transport(msg)) => assert!(msg.contains("absent parent"), "{msg}"),
        other => panic!("expected Transport for an absent parent, got {other:?}"),
    }

    // Two validly signed ops that name each other as parent form a cycle.
    let cyc_a = sign("rev-cycle", 0x0e, vec![[0x0f; 32]], b"cycle-a");
    let cyc_b = sign("rev-cycle", 0x0f, vec![[0x0e; 32]], b"cycle-b");
    store.append_signed(&cyc_a)?;
    store.append_signed(&cyc_b)?;
    match store.verify_chain(CobKind::Review, "rev-cycle") {
        Err(CollabError::CycleConflict { nodes }) => {
            assert_eq!(nodes, vec!["0e".repeat(32), "0f".repeat(32)]);
        }
        other => panic!("expected CycleConflict for a parent cycle, got {other:?}"),
    }

    // One flipped armor nibble stays SignatureInvalid and never enters the chain.
    let mut tampered = sign("rev-order", 0x10, vec![[0x0b; 32]], b"comment-3");
    let armor = tampered.sshsig_armor.clone();
    let pos = armor
        .find("ed25519:")
        .map(|p| p + "ed25519:".len())
        .unwrap_or_else(|| panic!("armor body missing in {armor}"));
    let nibble = if &armor[pos..pos + 1] == "0" {
        "1"
    } else {
        "0"
    };
    tampered.sshsig_armor = format!("{}{}{}", &armor[..pos], nibble, &armor[pos + 1..]);
    assert!(matches!(
        store.append_signed(&tampered),
        Err(CollabError::SignatureInvalid { .. })
    ));
    store.verify_chain(CobKind::Review, "rev-order")?;
    assert_eq!(store.list_ops(CobKind::Review, "rev-order")?.len(), 2);
    Ok(())
}

#[test]
fn col_02_clb_04_bep52_pointers_private_lock_and_byzantine_block()
-> Result<(), Box<dyn std::error::Error>> {
    let airgap = DiscoveryPolicy::for_tier(EgressTier::AirgapLocal, true);
    assert!(airgap.private_required);
    assert!(!airgap.allow_dht_bep5);
    assert!(!airgap.allow_pex);
    assert!(!airgap.allow_lan_bep14);
    assert!(!airgap.allow_relay);

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-collab-swarm-{nanos}"));
    fs::create_dir_all(&dir)?;
    let blob_path = dir.join("artifact.bin");
    fs::write(&blob_path, b"deterministic-merkle-payload-data")?;

    let swarm = LocalBlobSwarm::new();
    let ptr = swarm.create_pointer(&blob_path, false)?;
    assert!(ptr.private_flag);
    assert!(ptr.torrent_bytes.len() <= MAX_TORRENT_POINTER_BYTES);
    assert_eq!(
        swarm.fetch_to_cas(&ptr, EgressTier::AirgapLocal)?,
        ptr.pieces_root_sha256
    );
    swarm.seed_from_cas(&ptr, EgressTier::LanVpnMesh)?;

    // Reject missing private flag (BEP 27).
    let mut no_priv = ptr.clone();
    no_priv.private_flag = false;
    assert!(matches!(
        swarm.validate_pointer(&no_priv, EgressTier::AirgapLocal),
        Err(CollabError::PrivateFlagMissing)
    ));

    // Reject oversized pointer > 2048 B.
    let mut too_big = ptr.clone();
    too_big.torrent_bytes = vec![b'x'; MAX_TORRENT_POINTER_BYTES + 1];
    assert!(matches!(
        swarm.validate_pointer(&too_big, EgressTier::AirgapLocal),
        Err(CollabError::PointerTooLarge { .. })
    ));

    // Reject public DHT release outside InternetRelay.
    let pub_ptr = BlobPointer {
        private_flag: false,
        public_release: true,
        ..ptr.clone()
    };
    assert!(matches!(
        swarm.validate_pointer(&pub_ptr, EgressTier::LanVpnMesh),
        Err(CollabError::PublicDhtDenied { .. })
    ));

    // Byzantine bit-rot block fails Merkle check.
    let corrupted_root = compute_bep52_merkle_root(b"clean", 16);
    swarm.put_raw_block(corrupted_root, b"corrupted!".to_vec())?;
    let corrupt_ptr = BlobPointer {
        pieces_root_sha256: corrupted_root,
        ..ptr
    };
    assert!(matches!(
        swarm.fetch_to_cas(&corrupt_ptr, EgressTier::LanVpnMesh),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn clb_07_08_mesh_mailboxes_teleport_and_sdp_glare() -> Result<(), Box<dyn std::error::Error>> {
    assert!(validate_proxy_url("http://proxy:8080").is_ok());
    assert!(validate_proxy_url("https://proxy:443").is_ok());
    assert!(validate_proxy_url("socks5://127.0.0.1:1080").is_ok());
    assert!(matches!(
        validate_proxy_url("ftp://bad"),
        Err(CollabError::ProxySchemeRejected { .. })
    ));

    let sk_a = SigningKey::from_bytes(&[0x01; 32]);
    let sk_b = SigningKey::from_bytes(&[0x02; 32]);
    let peer_a = peer_from_key(&sk_a, "laptop", false);
    let peer_b = peer_from_key(&sk_b, "phone", false);

    let mesh = LocalMeshTransport::new();
    assert_eq!(
        mesh.connect(&peer_a, EgressTier::AirgapLocal)?,
        TransportPath::QueuedOffline
    );
    assert_eq!(
        mesh.connect(&peer_a, EgressTier::LanVpnMesh)?,
        TransportPath::DirectQuic
    );
    mesh.send_frame(&peer_a, 1, b"ping")?;
    assert_eq!(mesh.sent_frame_count()?, 1);

    // Mailbox denied in AirgapLocal; idempotent dedup + TTL prune otherwise.
    let entry = MailboxEntry {
        recipient_node_id: peer_b.node_id,
        sender_node_id: peer_a.node_id,
        epoch: 1,
        seq: 1,
        mls_ciphertext: vec![9; 16],
        expires_ns: 1_000,
    };
    assert!(matches!(
        mesh.enqueue_mailbox(&entry, EgressTier::AirgapLocal),
        Err(CollabError::RelayDeniedByEgress { .. })
    ));
    mesh.enqueue_mailbox(&entry, EgressTier::LanVpnMesh)?;
    mesh.enqueue_mailbox(&entry, EgressTier::LanVpnMesh)?;
    assert_eq!(mesh.drain_mailbox(&peer_b.node_id)?.len(), 1);

    mesh.enqueue_mailbox(
        &MailboxEntry {
            seq: 2,
            expires_ns: 500,
            ..entry
        },
        EgressTier::LanVpnMesh,
    )?;
    assert_eq!(mesh.prune_expired_mailboxes(600)?, 1);

    // TransferManifest SSHSIG + 60s expiry.
    let manifest = sign_transfer_manifest(
        &sk_a,
        TransferManifest {
            session_id: SessionId([0xaa; 16]),
            source_surface: CollabSurfaceKind::DesktopGui,
            target_surface: CollabSurfaceKind::MobilePhone,
            change_id: ChangeId([0xbb; 16]),
            crdt_version_hex: "01".to_owned(),
            pty_last_seq_id: 42,
            active_doc_id: Some("doc-1".to_owned()),
            call_room_id: None,
            direction: TransferDirection::Teleport,
            issued_ns: 10_000,
            expires_ns: 10_000 + DEFAULT_TRANSFER_TTL_NS,
            sshsig_armor: String::new(),
        },
    );
    verify_transfer_manifest(&manifest, &peer_a, 10_000 + 1_000)?;
    assert!(matches!(
        verify_transfer_manifest(&manifest, &peer_a, 10_000 + DEFAULT_TRANSFER_TTL_NS + 1),
        Err(CollabError::ManifestExpired)
    ));
    mesh.execute_transfer(&manifest)?;

    // WebRTC glare role and signed srx-sdp-v1 fingerprint binding.
    let role_a = resolve_sdp_glare(&peer_a.node_id, &peer_b.node_id);
    let role_b = resolve_sdp_glare(&peer_b.node_id, &peer_a.node_id);
    assert_ne!(role_a, role_b);
    assert!(matches!(
        role_a,
        SdpGlareRole::Polite | SdpGlareRole::Impolite
    ));

    let fp = [0xee; 32];
    let offer = sign_sdp_offer(&sk_a, "room-1", fp, "v=0");
    verify_sdp_offer(&offer, &fp)?;
    assert!(matches!(
        verify_sdp_offer(&offer, &[0xff; 32]),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let av = LocalAvRoomTransport::new();
    av.join_room("room-1", &peer_a)?;
    av.send_data_channel("room-1", "ctrl", b"hi")?;
    assert_eq!(av.data_messages()?.len(), 1);
    av.leave_room("room-1")?;
    Ok(())
}

#[test]
fn w_13_collab_db_and_kernel_offline_sync_replay() -> Result<(), Box<dyn std::error::Error>> {
    let db = CollabDb::open_in_memory()?;
    assert_eq!(db.table_count()?, 5);
    db.save_snapshot("doc-a", b"snap-v1", 100)?;
    assert_eq!(db.load_snapshot("doc-a")?, Some(b"snap-v1".to_vec()));
    db.upsert_peer(&[0x01; 32], "macbook", "DesktopGui", false, 100)?;

    let kernel = KernelStore::open_in_memory()?;
    let replay = KernelOfflineSyncReplay::new(&kernel);
    replay.enqueue_mutation(
        OfflineMutationKind::Issue,
        &IdempotencyKey([0x11; 16]),
        &ContentDigest([0x22; 32]),
        ConflictPolicy::Ours,
    )?;
    replay.enqueue_mutation(
        OfflineMutationKind::Doc,
        &IdempotencyKey([0x33; 16]),
        &ContentDigest([0x44; 32]),
        ConflictPolicy::PromptHuman,
    )?;

    // AirgapLocal keeps rows queued (zero egress).
    assert_eq!(replay.replay_pending(EgressTier::AirgapLocal)?, 0);
    assert_eq!(
        kernel
            .list_sync_items(Some(SyncQueueState::Pending), 10)?
            .len(),
        2
    );

    // Reconnect replays deterministically by ConflictPolicy.
    assert_eq!(replay.replay_pending(EgressTier::LanVpnMesh)?, 2);
    assert_eq!(
        kernel
            .list_sync_items(Some(SyncQueueState::Synced), 10)?
            .len(),
        1
    );
    let conflicts = kernel.list_sync_items(Some(SyncQueueState::Conflict), 10)?;
    assert_eq!(conflicts.len(), 1);

    let mut op_id = [0u8; 32];
    op_id[..16].copy_from_slice(conflicts[0].queue_id.as_bytes());
    replay.resolve_conflict(&op_id, ConflictPolicy::Theirs)?;
    assert_eq!(
        kernel
            .list_sync_items(Some(SyncQueueState::Synced), 10)?
            .len(),
        2
    );
    Ok(())
}
