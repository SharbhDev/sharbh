#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Security and operational hardening integration tests for `srx-collab`.

use ed25519_dalek::SigningKey;
use srx_collab::{
    AvRoomTransport, BlobPointer, BlobSwarm, ChangeId, CobKind, CobStore, CollabDb, CollabError,
    CollabSurfaceKind, ContentDigest, CrdtDeltaFrame, CrdtOp, CrdtStore, DEFAULT_TRANSFER_TTL_NS,
    EgressTier, LocalAvRoomTransport, LocalBlobSwarm, LocalCrdtStore, LocalMeshTransport,
    MAX_COB_PAYLOAD_BYTES, MAX_COLLAB_SNAPSHOT_BYTES, MAX_PINS, MAX_PLAN_EDGES, MAX_PLAN_NODES,
    MAX_PLAN_SHARD_BYTES, MAX_SWARM_CAS_ENTRIES, MAX_TRANSFER_TTL_NS, MAX_WAN_FRAME_BYTES,
    MailboxEntry, MeshTransport, PeerIdentity, PeerRegistry, PlanCrEdge, PlanCrNode,
    PlanShardIndex, SessionId, SignedCobStore, TransferDirection, TransferManifest,
    compute_bep52_merkle_root, crdt::MAX_CRDT_DOCS, mesh::MAX_AV_ROOMS, mesh::MAX_SDP_BYTES,
    sign_cob_op, sign_sdp_offer, sign_transfer_manifest, validate_proxy_url, verify_cob_op,
    verify_sdp_offer, verify_transfer_manifest,
};
use srx_policy::LinearSecretMatcher;
use srx_proto::{
    Bucket, EvidenceTier, Oid, ProtoVersion, RepoHashAlgo, Sha384Digest, Verdict,
    VerificationEnvelope, VerificationStatus,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

fn peer_from_key(sk: &SigningKey, label: &str, revoked: bool) -> PeerIdentity {
    PeerIdentity {
        node_id: sk.verifying_key().to_bytes(),
        device_label: label.to_owned(),
        surface: CollabSurfaceKind::DesktopGui,
        revoked,
    }
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("srx-collab-harden-{label}-{}", Uuid::now_v7()));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir temp failed: {e}"));
    dir
}

fn sample_envelope(change_id: ChangeId, tag: u8, summary: &str) -> VerificationEnvelope {
    VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: [tag; 16],
        change_id,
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
        duration_ms: 5,
        evidence_digest: ContentDigest([0x22; 32]),
        read_only_verified: true,
        summary: summary.to_owned(),
    }
}

#[test]
fn cob_rejects_self_parent_equivocation_oversize_and_keeps_monotonic_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x31; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "laptop", false));
    peers.revoke_peer(sk.verifying_key().to_bytes());
    // Stale re-registration with revoked=false must NOT resurrect peer.
    peers.register(peer_from_key(&sk, "laptop-stale", false));
    assert!(matches!(
        peers.check_active(&sk.verifying_key().to_bytes()),
        Err(CollabError::PeerRevoked { .. })
    ));

    let sk_ok = SigningKey::from_bytes(&[0x32; 32]);
    let mut active = PeerRegistry::new();
    active.register(peer_from_key(&sk_ok, "workstation", false));
    let store = SignedCobStore::new(active);
    let cid = ChangeId([0x44; 16]);

    // Self-parenting op rejected.
    let self_parent = sign_cob_op(
        &sk_ok,
        CobKind::Review,
        "rev-1",
        [0x01; 32],
        vec![[0x01; 32]],
        Some(cid),
        b"bad".to_vec(),
        1,
    );
    assert!(matches!(
        store.append_signed(&self_parent),
        Err(CollabError::SignatureInvalid { .. })
    ));

    // Oversized payload rejected.
    let huge = sign_cob_op(
        &sk_ok,
        CobKind::Doc,
        "doc-1",
        [0x02; 32],
        Vec::new(),
        None,
        vec![b'a'; MAX_COB_PAYLOAD_BYTES + 1],
        2,
    );
    assert!(matches!(
        store.append_signed(&huge),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    // Idempotent duplicate passes; equivocating duplicate with same op_id fails.
    let op_a = sign_cob_op(
        &sk_ok,
        CobKind::Plan,
        "plan-1",
        [0x03; 32],
        Vec::new(),
        Some(cid),
        b"first".to_vec(),
        3,
    );
    store.append_signed(&op_a)?;
    store.append_signed(&op_a)?;
    let op_equiv = sign_cob_op(
        &sk_ok,
        CobKind::Plan,
        "plan-1",
        [0x03; 32],
        Vec::new(),
        Some(cid),
        b"second".to_vec(),
        3,
    );
    assert!(matches!(
        store.append_signed(&op_equiv),
        Err(CollabError::SignatureInvalid { .. })
    ));

    // Review badge equivocation rejected; identical replay allowed; cap enforced.
    let b1 = sample_envelope(cid, 0x01, "ok");
    let b1_mut = sample_envelope(cid, 0x01, "tampered");
    store.attach_review_badge(cid, &b1)?;
    store.attach_review_badge(cid, &b1)?;
    assert!(matches!(
        store.attach_review_badge(cid, &b1_mut),
        Err(CollabError::SignatureInvalid { .. })
    ));
    for i in 2..=64u8 {
        store.attach_review_badge(cid, &sample_envelope(cid, i, "ok"))?;
    }
    assert!(
        store
            .attach_review_badge(cid, &sample_envelope(cid, 99, "overflow"))
            .is_err()
    );
    Ok(())
}

#[test]
fn crdt_rejects_self_inverse_declared_size_lie_and_pin_overflow()
-> Result<(), Box<dyn std::error::Error>> {
    let store = LocalCrdtStore::new();
    let self_inv = CrdtOp {
        op_id: [0x11; 32],
        lamport: 1,
        peer_id: [1; 32],
        key: "k".to_owned(),
        value: Some("v".to_owned()),
        inverse_of: Some([0x11; 32]),
        deleted: false,
    };
    assert!(store.apply_op("doc", self_inv.clone()).is_err());

    let self_inv_frame = serde_json::to_vec(&CrdtDeltaFrame {
        version: 1,
        declared_uncompressed_bytes: 128,
        ops: vec![self_inv],
    })?;
    assert!(store.apply_delta("doc", &self_inv_frame).is_err());

    // Declared uncompressed size lie cannot bypass expansion limit.
    let mut ops = Vec::new();
    for i in 0..400u16 {
        let mut id = [0u8; 32];
        id[0..2].copy_from_slice(&i.to_le_bytes());
        ops.push(CrdtOp {
            op_id: id,
            lamport: u64::from(i),
            peer_id: [1; 32],
            key: "k".to_owned(),
            value: None,
            inverse_of: None,
            deleted: false,
        });
    }
    let lying_frame = CrdtDeltaFrame {
        version: 1,
        declared_uncompressed_bytes: 1,
        ops,
    };
    // Test directly against a small wire_len so 400 * 97 = 38800 > 100 * 16 = 1600.
    assert!(matches!(
        lying_frame.validate(100),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    // Invalid doc_id rejected across entrypoints.
    assert!(store.doc_open(&"a".repeat(300)).is_err());
    assert!(store.record_undo_barrier("", 1).is_err());
    assert!(store.export_delta("bad\nid", &[]).is_err());
    assert!(store.export_interop_json(" ").is_err());

    // Pin list bounded to MAX_PINS.
    for i in 0..MAX_PINS {
        let _ = store.move_pin(&format!("pin-{i}"), i)?;
    }
    assert!(store.move_pin("pin-overflow", 0).is_err());
    Ok(())
}

#[test]
fn mesh_signs_active_doc_and_call_room_validates_proxy_and_bounds_mailboxes()
-> Result<(), Box<dyn std::error::Error>> {
    // Proxy URL hardening.
    assert!(validate_proxy_url("socks5://[::1]:1080").is_ok());
    assert!(validate_proxy_url("https://proxy.example:443").is_ok());
    for bad in [
        "http://user:pass@proxy:8080",
        "http:///path",
        "http://:8080",
        "http://proxy:0",
        "http://proxy:99999",
        "http://proxy host:8080",
        "socks5://[::1]extra",
    ] {
        assert!(
            validate_proxy_url(bad).is_err(),
            "expected proxy URL rejected: {bad}"
        );
    }

    let sk = SigningKey::from_bytes(&[0x71; 32]);
    let peer = peer_from_key(&sk, "tablet", false);
    let manifest = sign_transfer_manifest(
        &sk,
        TransferManifest {
            session_id: SessionId([0xaa; 16]),
            source_surface: CollabSurfaceKind::DesktopGui,
            target_surface: CollabSurfaceKind::Tablet,
            change_id: ChangeId([0xbb; 16]),
            crdt_version_hex: "0102".to_owned(),
            pty_last_seq_id: 7,
            active_doc_id: Some("doc-orig".to_owned()),
            call_room_id: Some("room-orig".to_owned()),
            direction: TransferDirection::Handoff,
            issued_ns: 1_000,
            expires_ns: 1_000 + DEFAULT_TRANSFER_TTL_NS,
            sshsig_armor: String::new(),
        },
    );
    verify_transfer_manifest(&manifest, &peer, 2_000)?;

    let mut tamper_doc = manifest.clone();
    tamper_doc.active_doc_id = Some("doc-evil".to_owned());
    assert!(matches!(
        verify_transfer_manifest(&tamper_doc, &peer, 2_000),
        Err(CollabError::SignatureInvalid { .. })
    ));
    let mut tamper_room = manifest.clone();
    tamper_room.call_room_id = Some("room-evil".to_owned());
    assert!(matches!(
        verify_transfer_manifest(&tamper_room, &peer, 2_000),
        Err(CollabError::SignatureInvalid { .. })
    ));

    // Excessive TTL rejected even when validly signed.
    let long_ttl = sign_transfer_manifest(
        &sk,
        TransferManifest {
            expires_ns: 1_000 + MAX_TRANSFER_TTL_NS + 1,
            ..manifest.clone()
        },
    );
    assert!(matches!(
        verify_transfer_manifest(&long_ttl, &peer, 2_000),
        Err(CollabError::ManifestExpired)
    ));

    let mesh = LocalMeshTransport::new();
    let bad_armor = TransferManifest {
        sshsig_armor: "not-valid-armor".to_owned(),
        ..manifest
    };
    assert!(mesh.execute_transfer(&bad_armor).is_err());

    // Mailbox payload & expiry checks.
    let empty_mb = MailboxEntry {
        recipient_node_id: [2; 32],
        sender_node_id: [1; 32],
        epoch: 1,
        seq: 1,
        mls_ciphertext: Vec::new(),
        expires_ns: 5_000,
    };
    assert!(
        mesh.enqueue_mailbox(&empty_mb, EgressTier::LanVpnMesh)
            .is_err()
    );
    let huge_mb = MailboxEntry {
        mls_ciphertext: vec![1u8; MAX_WAN_FRAME_BYTES + 1],
        ..empty_mb.clone()
    };
    assert!(matches!(
        mesh.enqueue_mailbox(&huge_mb, EgressTier::LanVpnMesh),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));
    let expired_mb = MailboxEntry {
        mls_ciphertext: vec![1u8; 8],
        expires_ns: 0,
        ..empty_mb
    };
    assert!(matches!(
        mesh.enqueue_mailbox(&expired_mb, EgressTier::LanVpnMesh),
        Err(CollabError::ManifestExpired)
    ));
    Ok(())
}

#[test]
fn plan_rejects_backslash_traversal_oversize_shard_and_duplicate_rel_path()
-> Result<(), Box<dyn std::error::Error>> {
    let genesis = [0x99; 32];
    let mut commits = BTreeSet::new();
    commits.insert(genesis);
    let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
    let sk = SigningKey::from_bytes(&[0x61; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "maintainer", false));

    assert!(
        idx.write_signed_shard(&sk, "s1", "foo\\..\\bar.md", "escape")
            .is_err()
    );
    assert!(matches!(
        idx.write_signed_shard(
            &sk,
            "big",
            "plan/big.md",
            &"x".repeat(MAX_PLAN_SHARD_BYTES + 1)
        ),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    idx.write_signed_shard(&sk, "shard-a", "plan/tasks/dup.md", "body a")?;
    idx.write_signed_shard(&sk, "shard-b", "plan/tasks/dup.md", "body b")?;
    let matcher = LinearSecretMatcher::new();
    assert!(idx.export_materialize(&peers, &matcher).is_err());
    Ok(())
}

#[test]
fn store_enforces_monotonic_revocation_snapshot_cap_and_unix_0600_no_symlink_wal()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("store");
    let db_path = dir.join("srx-collab.db");
    let db = CollabDb::open(&db_path)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::symlink_metadata(&db_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let node = [0x42; 32];
    db.upsert_peer(&node, "dev-1", "DesktopGui", false, 10)?;
    assert_eq!(db.is_peer_revoked(&node)?, Some(false));
    db.upsert_peer(&node, "dev-1", "DesktopGui", true, 20)?;
    assert_eq!(db.is_peer_revoked(&node)?, Some(true));
    // Attempt to clear revocation must fail silently via SQL MAX().
    db.upsert_peer(&node, "dev-1", "DesktopGui", false, 30)?;
    assert_eq!(db.is_peer_revoked(&node)?, Some(true));

    assert!(db.save_snapshot("", b"ok", 1).is_err());
    assert!(matches!(
        db.save_snapshot("doc-big", &vec![0u8; MAX_COLLAB_SNAPSHOT_BYTES + 1], 1),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));
    drop(db);

    #[cfg(unix)]
    {
        let wal_db = dir.join("wal-victim.db");
        let outside = dir.join("outside.txt");
        fs::write(&outside, b"victim")?;
        std::os::unix::fs::symlink(&outside, format!("{}-wal", wal_db.display()))?;
        assert!(CollabDb::open(&wal_db).is_err());
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn swarm_guards_piece_length_bencode_consistency_total_bytes_and_name_traversal()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("swarm");
    let blob_path = dir.join("data.bin");
    fs::write(&blob_path, b"bep52-payload-integrity")?;

    let swarm = LocalBlobSwarm::new();
    let ptr = swarm.create_pointer(&blob_path, false)?;
    assert_eq!(
        swarm.fetch_to_cas(&ptr, EgressTier::AirgapLocal)?,
        ptr.pieces_root_sha256
    );

    // Invalid piece lengths rejected (0, 1, non-power-of-two).
    for bad_len in [0u32, 1u32, 20_000u32] {
        let bad = BlobPointer {
            piece_length: bad_len,
            ..ptr.clone()
        };
        assert!(
            swarm
                .validate_pointer(&bad, EgressTier::AirgapLocal)
                .is_err()
        );
    }

    // Traversal blob name rejected.
    let bad_name = BlobPointer {
        name: "../evil".to_owned(),
        ..ptr.clone()
    };
    assert!(
        swarm
            .validate_pointer(&bad_name, EgressTier::AirgapLocal)
            .is_err()
    );

    // Bencode spoofing rejected as SignatureInvalid.
    let spoof = BlobPointer {
        torrent_bytes: b"d4:infod6:lengthi1eee".to_vec(),
        ..ptr.clone()
    };
    assert!(matches!(
        swarm.validate_pointer(&spoof, EgressTier::AirgapLocal),
        Err(CollabError::SignatureInvalid { .. })
    ));

    // Total bytes mismatch against stored CAS block rejected.
    let fake_bytes = b"different-length-payload";
    let root = compute_bep52_merkle_root(fake_bytes, ptr.piece_length as usize);
    swarm.put_raw_block(root, b"short".to_vec())?;
    let root_hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
    let len_mismatch = BlobPointer {
        name: "data.bin".to_owned(),
        pieces_root_sha256: root,
        total_bytes: fake_bytes.len() as u64,
        piece_length: ptr.piece_length,
        private_flag: true,
        public_release: false,
        torrent_bytes: format!(
            "d4:infod6:lengthi{}e12:meta versioni2e4:name8:data.bin12:piece lengthi{}e11:pieces root64:{root_hex}7:privatei1eee",
            fake_bytes.len(),
            ptr.piece_length
        )
        .into_bytes(),
    };
    assert!(matches!(
        swarm.fetch_to_cas(&len_mismatch, EgressTier::AirgapLocal),
        Err(CollabError::SignatureInvalid { .. })
    ));

    // CAS entry cap enforced.
    let capped = LocalBlobSwarm::new();
    for i in 0..MAX_SWARM_CAS_ENTRIES {
        let mut key = [0u8; 32];
        key[0..8].copy_from_slice(&(i as u64).to_le_bytes());
        capped.put_raw_block(key, vec![1])?;
    }
    assert!(matches!(
        capped.put_raw_block([0xff; 32], vec![1]),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn collab_db_rejects_traversal_bidi_journal_symlink_and_fifo()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("db-deep");
    assert!(CollabDb::open(&dir.join("..").join("escape.db")).is_err());
    assert!(CollabDb::open(&dir.join("bad\u{202E}.db")).is_err());
    assert!(CollabDb::open(&dir.join("bad\u{200B}.db")).is_err());

    let db = CollabDb::open(&dir.join("ok.db"))?;
    assert!(db.save_snapshot("doc\u{202E}", b"ok", 1).is_err());
    assert!(db.save_snapshot("doc\u{2028}", b"ok", 1).is_err());
    assert!(
        db.upsert_peer(&[1; 32], "dev\u{202E}", "DesktopGui", false, 1)
            .is_err()
    );
    assert!(
        db.upsert_peer(&[1; 32], &"d".repeat(257), "DesktopGui", false, 1)
            .is_err()
    );
    assert!(
        db.upsert_peer(&[1; 32], "dev", "DesktopGui\u{200B}", false, 1)
            .is_err()
    );
    assert!(
        db.upsert_peer(&[1; 32], "dev", &"s".repeat(65), false, 1)
            .is_err()
    );
    drop(db);

    #[cfg(unix)]
    {
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"keep")?;
        let jrn_db = dir.join("jrn.db");
        std::os::unix::fs::symlink(&victim, format!("{}-journal", jrn_db.display()))?;
        assert!(CollabDb::open(&jrn_db).is_err());

        let fifo_db = dir.join("fifo.db");
        let st = std::process::Command::new("mkfifo").arg(&fifo_db).status();
        if matches!(st, Ok(s) if s.success()) {
            assert!(CollabDb::open(&fifo_db).is_err());
        }
        let wal_fifo_db = dir.join("wal-fifo.db");
        let wal_fifo = dir.join("wal-fifo.db-wal");
        let st_wal = std::process::Command::new("mkfifo").arg(&wal_fifo).status();
        if matches!(st_wal, Ok(s) if s.success()) {
            assert!(CollabDb::open(&wal_fifo_db).is_err());
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn swarm_pointer_rejects_traversal_bidi_trailing_dot_and_fifo()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("swarm-deep");
    let swarm = LocalBlobSwarm::new();
    let ok_path = dir.join("ok.bin");
    fs::write(&ok_path, b"payload")?;
    let ptr = swarm.create_pointer(&ok_path, false)?;

    assert!(
        swarm
            .create_pointer(&dir.join("..").join("ok.bin"), false)
            .is_err()
    );
    assert!(
        swarm
            .create_pointer(&dir.join("bad\u{202E}.bin"), false)
            .is_err()
    );

    for bad_name in [
        "file.bin.",
        "file.bin ",
        "bad\u{202E}.bin",
        "bad\u{200B}.bin",
    ] {
        let bad = BlobPointer {
            name: bad_name.to_owned(),
            ..ptr.clone()
        };
        assert!(
            swarm
                .validate_pointer(&bad, EgressTier::AirgapLocal)
                .is_err(),
            "expected validate_pointer to reject {bad_name:?}"
        );
    }

    #[cfg(unix)]
    {
        let fifo = dir.join("fifo.bin");
        let st = std::process::Command::new("mkfifo").arg(&fifo).status();
        if matches!(st, Ok(s) if s.success()) {
            assert!(swarm.create_pointer(&fifo, false).is_err());
        }
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn cob_rejects_bidi_duplicate_parents_weak_key_and_padded_armor() {
    let sk = SigningKey::from_bytes(&[0x55; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "dev", false));

    let bidi_op = sign_cob_op(
        &sk,
        CobKind::Doc,
        "obj\u{202E}",
        [0x10; 32],
        Vec::new(),
        None,
        b"hi".to_vec(),
        1,
    );
    assert!(verify_cob_op(&bidi_op, &peers).is_err());

    let dup_parent_op = sign_cob_op(
        &sk,
        CobKind::Doc,
        "obj",
        [0x11; 32],
        vec![[0xaa; 32], [0xaa; 32]],
        None,
        b"hi".to_vec(),
        1,
    );
    assert!(matches!(
        verify_cob_op(&dup_parent_op, &peers),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let mut padded_op = sign_cob_op(
        &sk,
        CobKind::Doc,
        "obj",
        [0x12; 32],
        Vec::new(),
        None,
        b"hi".to_vec(),
        1,
    );
    padded_op.sshsig_armor = padded_op.sshsig_armor.replace("ed25519:", "ed25519: ");
    assert!(matches!(
        verify_cob_op(&padded_op, &peers),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let mut identity_pt = [0u8; 32];
    identity_pt[0] = 1;
    let mut weak_peers = PeerRegistry::new();
    weak_peers.register(PeerIdentity {
        node_id: identity_pt,
        device_label: "weak".to_owned(),
        surface: CollabSurfaceKind::CliTui,
        revoked: false,
    });
    let mut weak_op = padded_op;
    weak_op.author_pubkey = identity_pt;
    assert!(matches!(
        verify_cob_op(&weak_op, &weak_peers),
        Err(CollabError::SignatureInvalid { .. })
    ));
}

#[test]
fn crdt_rejects_bidi_doc_id_and_enforces_doc_cap() -> Result<(), Box<dyn std::error::Error>> {
    let store = LocalCrdtStore::new();
    assert!(store.doc_open("doc\u{202E}").is_err());
    assert!(store.doc_open("doc\u{2028}").is_err());
    assert!(store.compact("doc\u{200B}", 1024).is_err());

    for i in 0..MAX_CRDT_DOCS {
        store.doc_open(&format!("doc-{i}"))?;
    }
    assert!(store.doc_open("doc-overflow").is_err());
    Ok(())
}

#[test]
fn mesh_guards_proxy_weak_keys_manifest_sdp_and_av_room_caps()
-> Result<(), Box<dyn std::error::Error>> {
    for bad_proxy in [
        "http://proxy\u{202E}:8080",
        "http://proxy:8080?x=1",
        "http://proxy:8080#frag",
        "http://proxy\\evil:8080",
        "http://bad host:8080",
    ] {
        assert!(
            validate_proxy_url(bad_proxy).is_err(),
            "expected validate_proxy_url to reject {bad_proxy:?}"
        );
    }
    let long_proxy = format!("http://example.com/{}", "a".repeat(2_048));
    assert!(validate_proxy_url(&long_proxy).is_err());

    let sk = SigningKey::from_bytes(&[0x66; 32]);
    let peer = peer_from_key(&sk, "dev", false);
    let bidi_manifest = sign_transfer_manifest(
        &sk,
        TransferManifest {
            session_id: SessionId([1; 16]),
            source_surface: CollabSurfaceKind::CliTui,
            target_surface: CollabSurfaceKind::DesktopGui,
            change_id: ChangeId([2; 16]),
            crdt_version_hex: "00".to_owned(),
            pty_last_seq_id: 1,
            active_doc_id: Some("doc\u{202E}".to_owned()),
            call_room_id: None,
            direction: TransferDirection::Teleport,
            issued_ns: 100,
            expires_ns: 200,
            sshsig_armor: String::new(),
        },
    );
    assert!(verify_transfer_manifest(&bidi_manifest, &peer, 150).is_err());

    let mut identity_pt = [0u8; 32];
    identity_pt[0] = 1;
    let weak_peer = PeerIdentity {
        node_id: identity_pt,
        device_label: "weak".to_owned(),
        surface: CollabSurfaceKind::CliTui,
        revoked: false,
    };
    let clean_manifest = TransferManifest {
        active_doc_id: Some("doc-ok".to_owned()),
        ..bidi_manifest
    };
    assert!(matches!(
        verify_transfer_manifest(&clean_manifest, &weak_peer, 150),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let fp = [0x33; 32];
    let mut offer = sign_sdp_offer(&sk, "room-1", fp, "v=0");
    offer.signature_hex = format!(" {} ", offer.signature_hex);
    assert!(matches!(
        verify_sdp_offer(&offer, &fp),
        Err(CollabError::SignatureInvalid { .. })
    ));
    let huge_offer = sign_sdp_offer(&sk, "room-1", fp, &"x".repeat(MAX_SDP_BYTES + 1));
    assert!(matches!(
        verify_sdp_offer(&huge_offer, &fp),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));

    let av = LocalAvRoomTransport::new();
    assert!(av.join_room("room\u{202E}", &peer).is_err());
    assert!(
        av.send_data_channel("room-1", "lbl\u{200B}", b"hi")
            .is_err()
    );
    for i in 0..MAX_AV_ROOMS {
        av.join_room(&format!("r-{i}"), &peer)?;
    }
    assert!(av.join_room("r-overflow", &peer).is_err());
    Ok(())
}

#[test]
fn plan_shards_block_bidi_sensitive_paths_and_zwsp_split_secrets()
-> Result<(), Box<dyn std::error::Error>> {
    let sk = SigningKey::from_bytes(&[0x77; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "planner", false));
    let matcher = LinearSecretMatcher::new();
    let genesis = [0x88; 32];
    let mut commits = BTreeSet::new();
    commits.insert(genesis);

    let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
    assert!(
        idx.write_signed_shard(&sk, "s\u{202E}", "plan/a.md", "ok")
            .is_err()
    );
    for bad_path in [
        "plan/a\u{202E}.md",
        ".env/secret.md",
        ".ssh/config",
        ".gemini/oauth.json",
        ".kube/config",
        "plan/bad./a.md",
    ] {
        assert!(
            idx.write_signed_shard(&sk, "s1", bad_path, "ok").is_err(),
            "expected write_signed_shard to reject {bad_path}"
        );
    }

    idx.write_signed_shard(
        &sk,
        "s-secret",
        "plan/leaked.md",
        "token ghp_\u{200B}abcdefghijklmnopqrstuvwxyz1234567890",
    )?;
    assert!(idx.export_materialize(&peers, &matcher).is_err());
    Ok(())
}

#[test]
fn crdt_enforces_key_value_ops_cap_atomicity_and_since_version()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_collab::{MAX_CRDT_KEY_BYTES, MAX_CRDT_VALUE_BYTES, MAX_OPS_PER_DOC};

    let store = LocalCrdtStore::new();

    // move_pin rejects BiDi / invisible chars.
    assert!(store.move_pin("pin\u{202E}1", 0).is_err());

    // apply_op rejects empty, control, BiDi, oversized keys, and oversized values.
    for bad_key in [
        "".to_owned(),
        "   ".to_owned(),
        "a\nb".to_owned(),
        "a\u{202E}b".to_owned(),
        "k".repeat(MAX_CRDT_KEY_BYTES + 1),
    ] {
        assert!(
            store
                .apply_op(
                    "d1",
                    CrdtOp {
                        op_id: [1u8; 32],
                        lamport: 1,
                        peer_id: [1u8; 32],
                        key: bad_key,
                        value: Some("ok".to_owned()),
                        inverse_of: None,
                        deleted: false,
                    },
                )
                .is_err()
        );
    }
    assert!(
        store
            .apply_op(
                "d1",
                CrdtOp {
                    op_id: [2u8; 32],
                    lamport: 1,
                    peer_id: [1u8; 32],
                    key: "k".to_owned(),
                    value: Some("v".repeat(MAX_CRDT_VALUE_BYTES + 1)),
                    inverse_of: None,
                    deleted: false,
                },
            )
            .is_err()
    );

    // apply_delta is atomic when a later op in the frame is invalid.
    let mixed_frame = serde_json::to_vec(&CrdtDeltaFrame {
        version: 1,
        declared_uncompressed_bytes: 256,
        ops: vec![
            CrdtOp {
                op_id: [10u8; 32],
                lamport: 1,
                peer_id: [1u8; 32],
                key: "good".to_owned(),
                value: Some("val".to_owned()),
                inverse_of: None,
                deleted: false,
            },
            CrdtOp {
                op_id: [11u8; 32],
                lamport: 2,
                peer_id: [1u8; 32],
                key: "bad\u{202E}key".to_owned(),
                value: Some("val".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        ],
    })?;
    assert!(store.apply_delta("atomic-doc", &mixed_frame).is_err());
    assert!(store.snapshot_map("atomic-doc")?.is_empty());

    // import_shallow_snapshot rejects unknown fields and BiDi keys atomically.
    let unknown_field = serde_json::to_vec(&serde_json::json!({
        "doc_id": "snap-doc",
        "change_id": "00",
        "entries": { "theme": "dark" },
        "extra": true,
    }))?;
    assert!(
        store
            .import_shallow_snapshot("snap-doc", &unknown_field)
            .is_err()
    );
    let bidi_snap = serde_json::to_vec(&serde_json::json!({
        "doc_id": "snap-doc",
        "change_id": "00",
        "entries": { "a_good": "1", "b\u{202E}bad": "2" },
    }))?;
    assert!(
        store
            .import_shallow_snapshot("snap-doc", &bidi_snap)
            .is_err()
    );
    assert!(store.snapshot_map("snap-doc")?.is_empty());

    // export_delta rejects malformed non-empty since_version.
    assert!(store.export_delta("d1", &[1, 2, 3]).is_err());

    // record_undo_barrier enforces MAX_CRDT_DOCS.
    let capped = LocalCrdtStore::new();
    for i in 0..MAX_CRDT_DOCS {
        capped.record_undo_barrier(&format!("barrier-{i}"), 1)?;
    }
    assert!(capped.record_undo_barrier("barrier-overflow", 1).is_err());

    // MAX_OPS_PER_DOC enforced cleanly.
    let op_capped = LocalCrdtStore::new();
    for i in 0..MAX_OPS_PER_DOC {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        op_capped.apply_op(
            "full",
            CrdtOp {
                op_id: id,
                lamport: i as u64,
                peer_id: [1u8; 32],
                key: "k".to_owned(),
                value: Some("v".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        )?;
    }
    let mut overflow_id = [0u8; 32];
    overflow_id[..8].copy_from_slice(&(MAX_OPS_PER_DOC as u64).to_le_bytes());
    assert!(matches!(
        op_capped.apply_op(
            "full",
            CrdtOp {
                op_id: overflow_id,
                lamport: MAX_OPS_PER_DOC as u64,
                peer_id: [1u8; 32],
                key: "k".to_owned(),
                value: Some("v".to_owned()),
                inverse_of: None,
                deleted: false,
            },
        ),
        Err(CollabError::CrdtRssBudgetExceeded { .. })
    ));
    Ok(())
}

#[test]
fn collab_pass2_invisibles_cob_armor_and_store_hardening() -> Result<(), Box<dyn std::error::Error>>
{
    let sk = SigningKey::from_bytes(&[0x47; 32]);
    let mut peers = PeerRegistry::new();
    peers.register(peer_from_key(&sk, "desk", false));

    for ch in ['\u{3164}', '\u{FFF9}'] {
        let bad_obj = sign_cob_op(
            &sk,
            CobKind::Doc,
            &format!("doc{ch}1"),
            [0x21; 32],
            Vec::new(),
            None,
            b"ok".to_vec(),
            1,
        );
        assert!(verify_cob_op(&bad_obj, &peers).is_err());
    }

    for bad_obj_id in [" doc", "doc "] {
        let op = sign_cob_op(
            &sk,
            CobKind::Doc,
            bad_obj_id,
            [0x22; 32],
            Vec::new(),
            None,
            b"ok".to_vec(),
            1,
        );
        assert!(verify_cob_op(&op, &peers).is_err());
    }

    let zero_op = sign_cob_op(
        &sk,
        CobKind::Doc,
        "doc-zero",
        [0u8; 32],
        Vec::new(),
        None,
        b"ok".to_vec(),
        1,
    );
    assert!(matches!(
        verify_cob_op(&zero_op, &peers),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let mut huge_armor = sign_cob_op(
        &sk,
        CobKind::Doc,
        "doc-armor",
        [0x23; 32],
        Vec::new(),
        None,
        b"ok".to_vec(),
        1,
    );
    huge_armor.sshsig_armor = "A".repeat(513);
    assert!(matches!(
        verify_cob_op(&huge_armor, &peers),
        Err(CollabError::SignatureInvalid { .. })
    ));

    let db = CollabDb::open_in_memory()?;
    for ch in ['\u{3164}', '\u{FFF9}'] {
        assert!(db.save_snapshot(&format!("doc{ch}"), b"x", 1).is_err());
        assert!(
            db.upsert_peer(&[1u8; 32], &format!("dev{ch}"), "DesktopGui", false, 1)
                .is_err()
        );
        assert!(
            db.upsert_peer(&[1u8; 32], "dev", &format!("Cli{ch}"), false, 1)
                .is_err()
        );
    }
    for bad_doc in [" doc", "doc "] {
        assert!(db.save_snapshot(bad_doc, b"x", 1).is_err());
    }
    for bad_label in [" dev", "dev "] {
        assert!(
            db.upsert_peer(&[2u8; 32], bad_label, "DesktopGui", false, 1)
                .is_err()
        );
    }
    for bad_surface in [" DesktopGui", "DesktopGui "] {
        assert!(
            db.upsert_peer(&[2u8; 32], "dev", bad_surface, false, 1)
                .is_err()
        );
    }
    let bad_row = srx_collab::BlobManifestFileRow {
        manifest_root: [0x11; 32],
        file_idx: 0,
        rel_path: "weights.safetensors".to_owned(),
        byte_len: 128,
        cas_digest: [0x22; 32],
        torrent_meta_blake3: Some([0u8; 32]),
    };
    assert!(db.put_blob_manifest_files(&[bad_row]).is_err());
    Ok(())
}

fn plan_node(id: &str) -> PlanCrNode {
    PlanCrNode {
        id: id.to_owned(),
        title: id.to_owned(),
        prose_shard: String::new(),
        cycle_conflict: false,
    }
}

fn plan_edge(from: &str, to: &str) -> PlanCrEdge {
    PlanCrEdge {
        from_id: from.to_owned(),
        to_id: to.to_owned(),
        lamport: 1,
        peer_id: [0x07; 32],
        cycle_conflict: false,
    }
}

/// Chain probe result: acyclic SCCs, acyclic block flag, cyclic SCC sizes, cyclic block flag.
type ChainProbe = (Vec<Vec<String>>, bool, Vec<usize>, bool);

#[test]
fn plan_scc_deep_chain_small_stack_and_graph_caps() -> Result<(), Box<dyn std::error::Error>> {
    // COL-4: a 20,000-edge chain must not overflow a 2 MiB thread stack (tokio worker default).
    const CHAIN_EDGES: usize = 20_000;
    let worker = std::thread::Builder::new()
        .name("plan-scc-2mib".to_owned())
        .stack_size(2 * 1024 * 1024)
        .spawn(|| -> Result<ChainProbe, CollabError> {
            let genesis = [0x77; 32];
            let mut commits = BTreeSet::new();
            commits.insert(genesis);
            let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
            let tail = format!("n{CHAIN_EDGES}");
            for i in 0..=CHAIN_EDGES {
                idx.upsert_node(plan_node(&format!("n{i}")))?;
            }
            for i in 0..CHAIN_EDGES {
                idx.add_edge(plan_edge(&format!("n{i}"), &format!("n{}", i + 1)))?;
            }
            let acyclic = idx.quarantine_cycles();
            let acyclic_blocked = idx.is_dispatch_blocked("n0") || idx.is_dispatch_blocked(&tail);
            // One back edge turns the whole chain into a single deep SCC.
            idx.add_edge(plan_edge(&tail, "n0"))?;
            let cyclic: Vec<usize> = idx.quarantine_cycles().iter().map(Vec::len).collect();
            let cyclic_blocked = idx.is_dispatch_blocked("n0") && idx.is_dispatch_blocked(&tail);
            Ok((acyclic, acyclic_blocked, cyclic, cyclic_blocked))
        })
        .unwrap_or_else(|e| panic!("spawn plan scc thread failed: {e}"));
    let (acyclic, acyclic_blocked, cyclic, cyclic_blocked) = worker
        .join()
        .unwrap_or_else(|_| panic!("plan scc thread panicked"))?;
    assert!(
        acyclic.is_empty(),
        "acyclic chain produced sccs: {acyclic:?}"
    );
    assert!(!acyclic_blocked);
    assert_eq!(cyclic, vec![CHAIN_EDGES + 1]);
    assert!(cyclic_blocked);

    // Cycle detection still quarantines the 3-cycle and the self-loop, not the acyclic node.
    let genesis = [0x78; 32];
    let mut commits = BTreeSet::new();
    commits.insert(genesis);
    let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
    for id in ["a", "b", "c", "d", "e"] {
        idx.upsert_node(plan_node(id))?;
    }
    for (from, to) in [("a", "b"), ("b", "c"), ("c", "a"), ("d", "d"), ("e", "a")] {
        idx.add_edge(plan_edge(from, to))?;
    }
    let sccs = idx.quarantine_cycles();
    assert_eq!(
        sccs,
        vec![
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
            vec!["d".to_owned()]
        ]
    );
    for id in ["a", "b", "c", "d"] {
        assert!(idx.is_dispatch_blocked(id), "{id} must be quarantined");
    }
    assert!(!idx.is_dispatch_blocked("e"));

    // Node and edge caps fail closed; an upsert of a stored id at the cap still succeeds.
    let mut idx = PlanShardIndex::new_pinned(genesis, &commits)?;
    for i in 0..MAX_PLAN_NODES {
        idx.upsert_node(plan_node(&format!("n{i}")))?;
    }
    assert!(matches!(
        idx.upsert_node(plan_node("overflow")),
        Err(CollabError::Transport(_))
    ));
    idx.upsert_node(plan_node("n0"))?;
    for _ in 0..MAX_PLAN_EDGES {
        idx.add_edge(plan_edge("n0", "n1"))?;
    }
    assert!(matches!(
        idx.add_edge(plan_edge("n0", "n1")),
        Err(CollabError::Transport(_))
    ));
    Ok(())
}
