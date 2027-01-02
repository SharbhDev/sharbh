use proptest::prelude::*;
use srx_proto::*;

fn sample_envelope(kind: u16, body: Vec<u8>, ext: Vec<u8>) -> RpcEnvelope {
    RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes: body,
        ext_bytes: ext,
    }
}

fn sample_verification_envelope(
    bucket: Bucket,
    tier: EvidenceTier,
    verdict: Verdict,
) -> VerificationEnvelope {
    let oid = match Oid::from_slice(RepoHashAlgo::Sha256, &[0xAA; 32]) {
        Some(o) => o,
        None => panic!("valid sha256 oid"),
    };
    VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: [1u8; 16],
        change_id: ChangeId([2u8; 16]),
        tree_oid: oid,
        pre_tree_sha384: Sha384Digest([3u8; 48]),
        post_tree_sha384: Sha384Digest([3u8; 48]),
        bucket,
        tier,
        status: VerificationStatus::Verified,
        verdict,
        verifier_id: "srx-verify".into(),
        tool_version: "0.0.1".into(),
        eval_utc: "2026-12-20T00:00:00Z".into(),
        duration_ms: 42,
        evidence_digest: ContentDigest([5u8; 32]),
        read_only_verified: true,
        summary: "ok".into(),
    }
}

#[test]
fn packed_cell_is_exactly_16_bytes() {
    assert_eq!(std::mem::size_of::<PackedCell>(), 16);
}

#[test]
fn packed_viewport_frame_v1_size_is_48_bytes() {
    assert_eq!(std::mem::size_of::<PackedViewportFrameV1>(), 48);
    assert_eq!(std::mem::align_of::<PackedViewportFrameV1>(), 8);
}

fn crc32c_bitwise_oracle(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc: u32 = !0;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[test]
fn crc32c_pure_matches_rfc3720_vectors_and_bitwise_oracle() {
    let asc_32: Vec<u8> = (0u8..32).collect();
    let desc_32: Vec<u8> = (0u8..32).rev().collect();
    let zeros_32 = [0u8; 32];
    let ones_32 = [0xFFu8; 32];

    let vectors: [(&[u8], u32); 6] = [
        (b"", 0x0000_0000),
        (b"123456789", 0xE306_9283),
        (&zeros_32, 0x8A91_36AA),
        (&ones_32, 0x62A8_AB43),
        (&asc_32, 0x46DD_794E),
        (&desc_32, 0x113F_DB5C),
    ];
    for (input, expected) in vectors {
        assert_eq!(crc32c_pure(input), expected);
    }

    let samples: [&[u8]; 4] = [
        b"",
        b"123456789",
        b"SRX\x01frame-payload-checksum-test",
        &[0xFF; 512],
    ];
    for sample in samples {
        assert_eq!(crc32c_pure(sample), crc32c_bitwise_oracle(sample));
    }
}

fn crc32_ieee_bitwise_oracle(data: &[u8]) -> u32 {
    const POLY: u32 = 0xEDB8_8320;
    let mut crc: u32 = !0;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[test]
fn crc32_ieee_pure_matches_ieee8023_vectors_and_bitwise_oracle() {
    let zeros_32 = [0u8; 32];
    let ones_32 = [0xFFu8; 32];

    let vectors: [(&[u8], u32); 4] = [
        (b"", 0x0000_0000),
        (b"123456789", 0xCBF4_3926),
        (&zeros_32, 0x190A_55AD),
        (&ones_32, 0xFF6C_AB0B),
    ];
    for (input, expected) in vectors {
        assert_eq!(crc32_ieee_pure(input), expected);
    }

    let samples: [&[u8]; 4] = [
        b"",
        b"123456789",
        b"SRX\x01frame-header-checksum-test",
        &[0xFF; 512],
    ];
    for sample in samples {
        assert_eq!(crc32_ieee_pure(sample), crc32_ieee_bitwise_oracle(sample));
    }
}

#[test]
fn frame_round_trip_and_every_header_bit_flip_fails() {
    let env = sample_envelope(rpc_kind::PLAN_GET, b"hello".to_vec(), Vec::new());
    let encoded = match encode_frame(SocketPlane::Client, FrameFlags::empty(), 0, &env, false) {
        Ok(bytes) => bytes,
        Err(e) => panic!("encode failed: {e}"),
    };

    let mut rx_seq = StreamSeqTracker::new();
    let (hdr, decoded) = match decode_frame(&encoded, false, &mut rx_seq) {
        Ok(res) => res,
        Err(e) => panic!("decode failed: {e}"),
    };
    assert_eq!(hdr.plane, SocketPlane::Client);
    assert_eq!(hdr.seq_id, 0);
    assert_eq!(decoded, env);

    // Every single bit-flip in bytes 0..28 must fail before payload decode.
    for byte_idx in 0..FRAME_HEADER_LEN {
        for bit in 0..8u8 {
            let mut mutated = encoded.clone();
            mutated[byte_idx] ^= 1 << bit;
            let res = decode_frame_header(&mutated, false);
            assert!(
                res.is_err(),
                "bit flip at byte {byte_idx} bit {bit} must fail"
            );
        }
    }

    // Payload flip must fail payload checksum check.
    let mut bad_payload = encoded.clone();
    bad_payload[FRAME_HEADER_LEN] ^= 0x01;
    let mut seq = StreamSeqTracker::new();
    assert_eq!(
        decode_frame(&bad_payload, false, &mut seq),
        Err(ProtoError::PayloadChecksumMismatch)
    );
}

#[test]
fn header_rejects_oversized_length_bomb_handshake_and_inline_caps() {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    hdr[0..4].copy_from_slice(&FRAME_MAGIC);
    hdr[4] = FRAME_HEADER_VERSION;
    hdr[5] = SocketPlane::Client as u8;
    hdr[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    let crc = crc32_ieee_pure(&hdr[..24]);
    hdr[24..28].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(
        decode_frame_header(&hdr, false),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // > 4 KiB handshake frame must fail before decode.
    let big_hs = sample_envelope(
        0x0001,
        vec![0x42; MAX_HANDSHAKE_FRAME_BYTES + 1],
        Vec::new(),
    );
    assert!(matches!(
        encode_frame(SocketPlane::Client, FrameFlags::empty(), 0, &big_hs, true),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    // > 64 KiB inline frame without SHM_REF must fail.
    let big_inline = sample_envelope(0x0701, vec![0x11; INLINE_PAYLOAD_CAP + 1], Vec::new());
    assert!(matches!(
        encode_frame(
            SocketPlane::Worker,
            FrameFlags::empty(),
            0,
            &big_inline,
            false
        ),
        Err(ProtoError::InlineCapExceeded { .. })
    ));
    assert!(
        encode_frame(
            SocketPlane::Worker,
            FrameFlags::SHM_REF,
            0,
            &big_inline,
            false
        )
        .is_ok()
    );
}

#[test]
fn sequence_tracker_rejects_duplicate_and_reordered_frames() {
    let mut seq = StreamSeqTracker::new();
    assert_eq!(seq.check_and_advance(0), Ok(()));
    assert_eq!(
        seq.check_and_advance(0),
        Err(ProtoError::SequenceViolation {
            expected: 1,
            actual: 0
        })
    );
    assert_eq!(
        seq.check_and_advance(2),
        Err(ProtoError::SequenceViolation {
            expected: 1,
            actual: 2
        })
    );
    assert_eq!(seq.check_and_advance(1), Ok(()));
}

#[test]
fn oid_rejects_non_canonical_sha1_padding() {
    let mut bytes = [0u8; 32];
    bytes[..20].fill(0x5A);
    bytes[25] = 0x01;
    let bad = Oid {
        algo: RepoHashAlgo::Sha1,
        bytes,
    };
    assert!(!bad.is_canonical());
    assert!(
        postcard::to_allocvec(&bad).is_err(),
        "non-canonical sha1 oid must fail postcard serialize"
    );
    assert!(
        serde_json::to_string(&bad).is_err(),
        "non-canonical sha1 oid must fail json serialize"
    );

    // Crafted wire bytes with non-zero SHA-1 padding must fail deserialize.
    let mut raw_postcard = vec![RepoHashAlgo::Sha1 as u8];
    raw_postcard.extend_from_slice(&bytes);
    let decoded: Result<Oid, _> = postcard::from_bytes(&raw_postcard);
    assert!(decoded.is_err(), "non-canonical sha1 oid must fail decode");

    let raw_json = format!(
        "{{\"algo\":{},\"bytes\":[{}]}}",
        RepoHashAlgo::Sha1 as u8,
        bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",")
    );
    let json_decoded: Result<Oid, _> = serde_json::from_str(&raw_json);
    assert!(json_decoded.is_err());
}

#[test]
fn decode_frame_rejects_trailing_payload_bytes() {
    let env = sample_envelope(rpc_kind::PLAN_GET, b"ok".to_vec(), Vec::new());
    let mut payload = match postcard::to_allocvec(&env) {
        Ok(b) => b,
        Err(e) => panic!("encode failed: {e}"),
    };
    payload.push(0xEE);
    let payload_crc = crc32c_pure(&payload);

    let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.push(FRAME_HEADER_VERSION);
    frame.push(SocketPlane::Client as u8);
    frame.extend_from_slice(&FrameFlags::empty().bits().to_le_bytes());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&0u64.to_le_bytes());
    frame.extend_from_slice(&payload_crc.to_le_bytes());
    let hdr_crc = crc32_ieee_pure(&frame[..24]);
    frame.extend_from_slice(&hdr_crc.to_le_bytes());
    frame.extend_from_slice(&payload);

    let mut seq = StreamSeqTracker::new();
    assert!(matches!(
        decode_frame(&frame, false, &mut seq),
        Err(ProtoError::Codec(_))
    ));
}

#[test]
fn version_skew_n1_and_n4_matrices() {
    let v1_0 = ProtoVersion { major: 1, minor: 0 };
    let v1_1 = ProtoVersion { major: 1, minor: 1 };
    let v1_2 = ProtoVersion { major: 1, minor: 2 };
    let v1_4 = ProtoVersion { major: 1, minor: 4 };
    let v1_5 = ProtoVersion { major: 1, minor: 5 };
    let v2_0 = ProtoVersion { major: 2, minor: 0 };

    assert_eq!(v1_0.negotiate_local_n1(v1_0, v1_1), Ok(v1_0));
    assert_eq!(v1_1.negotiate_local_n1(v1_0, v1_0), Ok(v1_0));
    assert!(v1_0.negotiate_local_n1(v1_2, v1_2).is_err());
    assert!(v1_2.negotiate_local_n1(v1_0, v1_0).is_err());
    assert!(v1_0.negotiate_local_n1(v2_0, v2_0).is_err());

    assert_eq!(v1_4.negotiate_compat_n4(v1_0, v1_0), Ok(v1_0));
    assert!(v1_5.negotiate_compat_n4(v1_0, v1_0).is_err());
}

#[test]
fn ext_tlv_skips_unknown_optional_and_rejects_must_understand() {
    let entries = vec![
        ExtTlvEntry {
            tag: 10,
            flags: 0,
            value: b"trace".to_vec(),
        },
        ExtTlvEntry {
            tag: 99,
            flags: 0,
            value: b"skip-me".to_vec(),
        },
    ];
    let raw = match encode_ext_tlv(&entries) {
        Ok(b) => b,
        Err(e) => panic!("tlv encode failed: {e}"),
    };
    let decoded = match decode_ext_tlv(&raw, &[10]) {
        Ok(d) => d,
        Err(e) => panic!("tlv decode failed: {e}"),
    };
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].tag, 10);

    let critical = vec![ExtTlvEntry {
        tag: 77,
        flags: EXT_TLV_MUST_UNDERSTAND,
        value: vec![1],
    }];
    let raw_crit = match encode_ext_tlv(&critical) {
        Ok(b) => b,
        Err(e) => panic!("tlv crit encode failed: {e}"),
    };
    assert_eq!(
        decode_ext_tlv(&raw_crit, &[10]),
        Err(ProtoError::UnsupportedExtension(77))
    );
}

#[test]
fn verification_envelope_override_and_verdict_mapping() {
    assert_eq!(VerificationStatus::Verified.to_verdict(), Verdict::Pass);
    assert_eq!(
        VerificationStatus::BoundedVerified {
            bound: 8,
            unwind_asserted: true
        }
        .to_verdict(),
        Verdict::Pass
    );
    assert_eq!(
        VerificationStatus::BoundedVerified {
            bound: 8,
            unwind_asserted: false
        }
        .to_verdict(),
        Verdict::Unknown {
            reason: UnknownReason::SolverInconclusive
        }
    );

    let det_fail = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        Verdict::Fail,
    );
    let heur_pass = sample_verification_envelope(
        Bucket::NonDeterministic,
        EvidenceTier::Heuristic,
        Verdict::Pass,
    );
    let weak_det_pass = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::DynamicTest,
        Verdict::Pass,
    );
    let strong_det_pass = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::FormalProof,
        Verdict::Pass,
    );

    assert!(!heur_pass.may_override(&det_fail));
    assert!(!weak_det_pass.may_override(&det_fail));
    assert!(strong_det_pass.may_override(&det_fail));
    assert!(strong_det_pass.is_pass());

    // Mutated tree or mismatched status must fail is_pass and cannot override Fail.
    let mut mutated_pass = strong_det_pass.clone();
    mutated_pass.post_tree_sha384 = Sha384Digest([9u8; 48]);
    assert!(!mutated_pass.is_pass());
    assert!(!mutated_pass.may_override(&det_fail));

    let mut mismatched_status = strong_det_pass;
    mismatched_status.status = VerificationStatus::Violated;
    assert!(!mismatched_status.is_pass());
    assert!(!mismatched_status.may_override(&det_fail));

    let det_unsupported = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        Verdict::Unsupported,
    );
    assert!(!heur_pass.may_override(&det_unsupported));
}

#[test]
fn secrets_and_fixed_bytes_and_serde_repr_wire_contracts() {
    let tok = CapabilityToken::from_bytes([0xAB; 32]);
    assert!(tok.ct_eq(&[0xAB; 32]));
    assert!(!tok.ct_eq(&[0xAC; 32]));

    let secret = ReconnectSecret::from_bytes([0x11; 32]);
    let mac_a = match secret.compute_challenge_mac(&[0x22; 32], &[0x33; 32]) {
        Ok(m) => m,
        Err(e) => panic!("mac failed: {e}"),
    };
    let mac_b = match secret.compute_challenge_mac(&[0x22; 32], &[0x34; 32]) {
        Ok(m) => m,
        Err(e) => panic!("mac failed: {e}"),
    };
    assert_ne!(mac_a, mac_b);

    // serde_repr encodes unit #[repr(u8)] enums as exact single discriminant bytes in postcard.
    let plane_bytes = match postcard::to_allocvec(&SocketPlane::Admin) {
        Ok(b) => b,
        Err(e) => panic!("encode failed: {e}"),
    };
    assert_eq!(plane_bytes, vec![3]);
    let mdm_bytes = match postcard::to_allocvec(&ConfigLayer::OrgMdm) {
        Ok(b) => b,
        Err(e) => panic!("encode failed: {e}"),
    };
    assert_eq!(mdm_bytes, vec![4]);
    let plan_field_bytes = match postcard::to_allocvec(&PlanScalarField::Labels) {
        Ok(b) => b,
        Err(e) => panic!("encode failed: {e}"),
    };
    assert_eq!(plan_field_bytes, vec![5]);

    // Fixed 48-byte and 64-byte helpers round-trip in both postcard and JSON.
    let receipt = DeclassificationReceipt {
        receipt_id: [1u8; 16],
        source_digest: ContentDigest([2u8; 32]),
        destination_scope: "plan/tasks/t-demo.md".into(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: "sarvex".into(),
        expires_ns: 99,
        signature: [0xCD; 64],
    };
    let pc = match postcard::to_allocvec(&receipt) {
        Ok(b) => b,
        Err(e) => panic!("postcard encode failed: {e}"),
    };
    let back_pc: DeclassificationReceipt = match postcard::from_bytes(&pc) {
        Ok(r) => r,
        Err(e) => panic!("postcard decode failed: {e}"),
    };
    assert_eq!(back_pc, receipt);

    let json = match serde_json::to_string(&receipt) {
        Ok(j) => j,
        Err(e) => panic!("json encode failed: {e}"),
    };
    assert!(json.contains(&"cd".repeat(64)));
    let back_json: DeclassificationReceipt = match serde_json::from_str(&json) {
        Ok(r) => r,
        Err(e) => panic!("json decode failed: {e}"),
    };
    assert_eq!(back_json, receipt);

    let d48 = Sha384Digest([0xEF; 48]);
    let j48 = match serde_json::to_string(&d48) {
        Ok(j) => j,
        Err(e) => panic!("json encode failed: {e}"),
    };
    let b48: Sha384Digest = match serde_json::from_str(&j48) {
        Ok(d) => d,
        Err(e) => panic!("json decode failed: {e}"),
    };
    assert_eq!(b48, d48);
}

#[test]
fn push_box_cap_and_plan_contracts() {
    let small_box = EncryptedPushBox {
        version: 1,
        box_id: [1u8; 16],
        device_id: [2u8; 16],
        sender_node_id: [3u8; 32],
        sender_ephemeral_x25519: [4u8; 32],
        nonce: [5u8; 12],
        expires_ns: 100,
        ciphertext: vec![0xAA; 128],
        ed25519_sig: [6u8; 64],
    };
    assert_eq!(small_box.encoded_len_within_cap(), Ok(true));

    let mut huge_box = small_box;
    huge_box.ciphertext = vec![0xAA; MAX_PUSH_BOX_BYTES];
    assert_eq!(huge_box.encoded_len_within_cap(), Ok(false));

    let summary = PlanItemSummary {
        schema_version: 1,
        id: PlanItemId([7u8; 16]),
        key: "t-7k3m9p".into(),
        kind: PlanKind::Task,
        title: "Sugiyama layout".into(),
        git_status: PlanStatus::Todo,
        priority: PlanPriority::P1,
        epic: Some("e-4c8x2q".into()),
        depends_on: vec!["t-2m9k4a".into()],
        labels: vec!["ui".into()],
        frontmatter_sha256: Sha256Digest([8u8; 32]),
        content_blake3: ContentDigest([9u8; 32]),
    };
    let encoded = match postcard::to_allocvec(&summary) {
        Ok(b) => b,
        Err(e) => panic!("encode failed: {e}"),
    };
    let decoded: PlanItemSummary = match postcard::from_bytes(&encoded) {
        Ok(s) => s,
        Err(e) => panic!("decode failed: {e}"),
    };
    assert_eq!(decoded, summary);
}

#[cfg(unix)]
#[test]
fn unix_uds_transport_round_trip_and_fd_limit() {
    use std::os::fd::OwnedFd;
    let (a, b) = match srx_proto_sys::socketpair_cloexec() {
        Ok(p) => p,
        Err(e) => panic!("socketpair failed: {e}"),
    };
    let (extra_a, _extra_b) = match srx_proto_sys::socketpair_cloexec() {
        Ok(p) => p,
        Err(e) => panic!("extra socketpair failed: {e}"),
    };
    let transport = UnixUdsTransport;
    let cred = match transport.query_peer_evidence(&a) {
        Ok(c) => c,
        Err(e) => panic!("peer cred failed: {e}"),
    };
    match cred {
        PeerEvidence::Linux { pid, .. } | PeerEvidence::MacOs { pid, .. } => {
            assert_eq!(pid, std::process::id());
        }
        PeerEvidence::Windows { .. } => panic!("unexpected windows peer evidence"),
    }

    let env = sample_envelope(rpc_kind::PLAN_SYNC, b"ok".to_vec(), Vec::new());
    let frame = match encode_frame(SocketPlane::Client, FrameFlags::HAS_FD, 0, &env, false) {
        Ok(f) => f,
        Err(e) => panic!("encode failed: {e}"),
    };
    let fd: OwnedFd = extra_a.into();
    if let Err(e) = transport.send_frame(&a, &frame, &[fd]) {
        panic!("send_frame failed: {e}");
    }
    let (raw, fds) = match transport.recv_frame(&b, 1024) {
        Ok(res) => res,
        Err(e) => panic!("recv_frame failed: {e}"),
    };
    assert_eq!(fds.len(), 1);
    let mut seq = StreamSeqTracker::new();
    let (_, decoded) = match decode_frame(&raw, false, &mut seq) {
        Ok(res) => res,
        Err(e) => panic!("decode failed: {e}"),
    };
    assert_eq!(decoded, env);
}

proptest! {
    #[test]
    fn prop_frame_codec_round_trip(
        kind in any::<u16>(),
        seq_id in 0u64..1_000_000u64,
        body in prop::collection::vec(any::<u8>(), 0..256),
        ext in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        let env = sample_envelope(kind, body, ext);
        let encoded = match encode_frame(SocketPlane::Client, FrameFlags::empty(), seq_id, &env, false) {
            Ok(b) => b,
            Err(e) => return Err(TestCaseError::fail(format!("encode failed: {e}"))),
        };
        let hdr = match decode_frame_header(&encoded, false) {
            Ok(h) => h,
            Err(e) => return Err(TestCaseError::fail(format!("header decode failed: {e}"))),
        };
        prop_assert_eq!(hdr.seq_id, seq_id);
        prop_assert_eq!(hdr.payload_len as usize, encoded.len() - FRAME_HEADER_LEN);
    }

    #[test]
    fn prop_byte_span_validity(a in any::<u64>(), b in any::<u64>(), rev in any::<u64>()) {
        let span = ByteSpan { start: ByteOffset(a), end: ByteOffset(b), rev: BufferRev(rev) };
        prop_assert_eq!(span.is_valid(), a <= b);
    }

    #[test]
    fn prop_decode_arbitrary_bytes_never_panics(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_frame_header(&raw, false);
        let _ = decode_frame_header(&raw, true);
        let mut seq = StreamSeqTracker::new();
        let _ = decode_frame(&raw, false, &mut seq);
    }

    #[test]
    fn prop_ext_tlv_arbitrary_bytes_never_panics(raw in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = decode_ext_tlv(&raw, &[1, 10, 42]);
    }
}

#[test]
fn report_wire_roundtrip_bounds_and_digest() {
    let draft = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title: "[bug]: sample parser mismatch".into(),
        rendered_body: "### Steps\n1. Run command\n".into(),
        crate_scope: Some("srx-proto".into()),
        labels: vec!["bug".into()],
    };
    assert_eq!(draft.validate_bounds(), Ok(()));

    let digest_a = draft.body_sha256();
    let digest_b = draft.body_sha256();
    assert_eq!(digest_a, digest_b);

    let encoded = match postcard::to_allocvec(&draft) {
        Ok(b) => b,
        Err(e) => panic!("postcard encode failed: {e}"),
    };
    let decoded: ReportDraft = match postcard::from_bytes(&encoded) {
        Ok(v) => v,
        Err(e) => panic!("postcard decode failed: {e}"),
    };
    assert_eq!(decoded, draft);

    let json = match serde_json::to_string(&draft) {
        Ok(s) => s,
        Err(e) => panic!("json encode failed: {e}"),
    };
    let from_json: ReportDraft = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => panic!("json decode failed: {e}"),
    };
    assert_eq!(from_json, draft);

    let validation = ReportValidationResult {
        scrub_status: ScrubStatus::Clean,
        body_sha256: digest_a,
        redaction_count: 1,
        warnings: Vec::new(),
    };
    let receipt = ReportReceipt {
        kind: ReportKind::Bug,
        confirmed_body_sha256: validation.body_sha256,
        issue_url: Some("https://github.com/Tantrh/sharbh/issues/1".into()),
        offline_bundle_path: None,
    };
    let receipt_bytes = match postcard::to_allocvec(&receipt) {
        Ok(b) => b,
        Err(e) => panic!("receipt encode failed: {e}"),
    };
    let receipt_dec: ReportReceipt = match postcard::from_bytes(&receipt_bytes) {
        Ok(v) => v,
        Err(e) => panic!("receipt decode failed: {e}"),
    };
    assert_eq!(receipt_dec, receipt);

    // Bounds validation rejections.
    let mut bad_empty = draft.clone();
    bad_empty.title = "   ".into();
    assert_eq!(
        bad_empty.validate_bounds(),
        Err(ReportBoundsError::EmptyTitle)
    );

    let mut bad_multi = draft.clone();
    bad_multi.title = "line1\nline2".into();
    assert_eq!(
        bad_multi.validate_bounds(),
        Err(ReportBoundsError::MultilineTitle)
    );

    let mut bad_len = draft.clone();
    bad_len.title = "x".repeat(REPORT_TITLE_MAX_CHARS + 1);
    assert_eq!(
        bad_len.validate_bounds(),
        Err(ReportBoundsError::TitleTooLong {
            len: REPORT_TITLE_MAX_CHARS + 1,
            cap: REPORT_TITLE_MAX_CHARS,
        })
    );

    let mut bad_body_empty = draft.clone();
    bad_body_empty.rendered_body = "".into();
    assert_eq!(
        bad_body_empty.validate_bounds(),
        Err(ReportBoundsError::EmptyBody)
    );

    let mut bad_body_len = draft.clone();
    bad_body_len.rendered_body = "b".repeat(REPORT_BODY_MAX_CHARS + 1);
    assert_eq!(
        bad_body_len.validate_bounds(),
        Err(ReportBoundsError::BodyTooLong {
            len: REPORT_BODY_MAX_CHARS + 1,
            cap: REPORT_BODY_MAX_CHARS,
        })
    );

    let mut bad_labels = draft.clone();
    bad_labels.labels = vec!["l".into(); REPORT_MAX_LABELS + 1];
    assert_eq!(
        bad_labels.validate_bounds(),
        Err(ReportBoundsError::TooManyLabels {
            len: REPORT_MAX_LABELS + 1,
            cap: REPORT_MAX_LABELS,
        })
    );

    let mut bug_no_symptom = draft.clone();
    bug_no_symptom.symptom_kind = None;
    assert_eq!(
        bug_no_symptom.validate_bounds(),
        Err(ReportBoundsError::MissingBugSymptom)
    );

    let mut feat_with_symptom = draft;
    feat_with_symptom.kind = ReportKind::Feature;
    assert_eq!(
        feat_with_symptom.validate_bounds(),
        Err(ReportBoundsError::UnexpectedFeatureSymptom)
    );
}

#[test]
fn plan_proposal_batch_and_swarm_trace_tlv_roundtrip() {
    let entry = PlanProposalEntry {
        expected_blake3: Some(ContentDigest([0x11; 32])),
        op: PlanOp::CreateTask {
            id: PlanItemId([0x22; 16]),
            key: "t-swarm-1".into(),
            kind: PlanKind::Task,
            title: "Add inv-9b".into(),
            priority: Some(PlanPriority::P1),
            epic: Some("e-swarm".into()),
            depends_on: vec!["t-swarm-0".into()],
            labels: vec!["security".into()],
            body_cas: Some(ContentDigest([0x33; 32])),
        },
    };
    let batch = PlanProposalBatch {
        entries: vec![entry],
        tainted_sources: vec![ContentDigest([0x44; 32])],
        bundle_blake3: ContentDigest([0x55; 32]),
    };
    let req = PlanProposalApplyRequest {
        batch: batch.clone(),
        declassification: None,
    };
    let pc = match postcard::to_allocvec(&req) {
        Ok(b) => b,
        Err(e) => panic!("postcard encode failed: {e}"),
    };
    assert!(pc.len() < INLINE_PAYLOAD_CAP);
    let back: PlanProposalApplyRequest = match postcard::from_bytes(&pc) {
        Ok(v) => v,
        Err(e) => panic!("postcard decode failed: {e}"),
    };
    assert_eq!(back, req);

    let json = match serde_json::to_string(&batch) {
        Ok(s) => s,
        Err(e) => panic!("json encode failed: {e}"),
    };
    let batch_back: PlanProposalBatch = match serde_json::from_str(&json) {
        Ok(v) => v,
        Err(e) => panic!("json decode failed: {e}"),
    };
    assert_eq!(batch_back, batch);

    let applied = PlanProposalApplyResponse::Applied {
        applied_count: 1,
        bundle_blake3: ContentDigest([0x55; 32]),
    };
    let conflict = PlanProposalApplyResponse::Conflict {
        conflicts: vec![PlanProposalConflict {
            entry_index: 0,
            key_or_path: "plan/tasks/t-swarm-1.md".into(),
            code: "DIGEST_MISMATCH".into(),
            message: "expected blake3 differs".into(),
        }],
    };
    for resp in [applied, conflict] {
        let enc = match postcard::to_allocvec(&resp) {
            Ok(b) => b,
            Err(e) => panic!("resp encode failed: {e}"),
        };
        let dec: PlanProposalApplyResponse = match postcard::from_bytes(&enc) {
            Ok(v) => v,
            Err(e) => panic!("resp decode failed: {e}"),
        };
        assert_eq!(dec, resp);
    }

    assert_eq!(rpc_kind::PLAN_PROPOSE, 0x0133);
    assert_eq!(rpc_kind::PLAN_PROPOSE_APPLY, 0x0137);
    assert!(CapFlags::PLAN_V1.contains(CapFlags::from_bits_truncate(1 << 15)));

    let trace = SwarmTraceExt {
        trace_id: Some([1u8; 16]),
        parent_span_id: Some([2u8; 8]),
        campaign_id: Some([3u8; 16]),
        run_id: Some([4u8; 16]),
    };
    let encoded_tlv = match encode_ext_tlv(&trace.to_tlv_entries()) {
        Ok(b) => b,
        Err(e) => panic!("tlv encode failed: {e}"),
    };
    let decoded_entries = match decode_ext_tlv(&encoded_tlv, SWARM_TRACE_KNOWN_TAGS) {
        Ok(v) => v,
        Err(e) => panic!("tlv decode failed: {e}"),
    };
    let trace_back = match SwarmTraceExt::from_tlv_entries(&decoded_entries) {
        Ok(v) => v,
        Err(e) => panic!("trace parse failed: {e}"),
    };
    assert_eq!(trace_back, trace);

    // Reject malformed TLV length.
    let bad = vec![ExtTlvEntry {
        tag: EXT_TAG_TRACE_ID,
        flags: 0,
        value: vec![0u8; 4],
    }];
    assert!(matches!(
        SwarmTraceExt::from_tlv_entries(&bad),
        Err(ProtoError::Codec(_))
    ));
}

#[test]
fn g17_5_pqc_envelope_tofu_pin_and_xof_commitment() {
    assert_eq!(CapFlags::PQC_ENVELOPE_V2.bits(), 1u64 << 17);

    let mut pin = PqcEnvelopeTofuPin::new_v1("peer-alpha");
    assert_eq!(pin.peer_id(), "peer-alpha");
    assert_eq!(pin.min_envelope_version(), 1);
    assert_eq!(pin.verify_and_ratchet(1, 0), Ok(1));
    assert_eq!(pin.min_envelope_version(), 1);

    // v2 without PQC_ENVELOPE_V2 cap fails closed and does not ratchet.
    assert!(matches!(
        pin.verify_and_ratchet(2, 0),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    assert_eq!(pin.min_envelope_version(), 1);

    // v2 with PQC_ENVELOPE_V2 cap ratchets permanently to min v2.
    assert_eq!(
        pin.verify_and_ratchet(2, CapFlags::PQC_ENVELOPE_V2.bits()),
        Ok(2)
    );
    assert_eq!(pin.min_envelope_version(), 2);

    // Downgrade replay to v1 fails closed.
    assert_eq!(
        pin.verify_and_ratchet(1, CapFlags::PQC_ENVELOPE_V2.bits()),
        Err(ProtoError::EnvelopeDowngradeRejected {
            pinned_min: 2,
            offered: 1,
        })
    );

    // Postcard persistence preserves floor and rejects v1.
    let encoded = match postcard::to_allocvec(&pin) {
        Ok(b) => b,
        Err(e) => panic!("pin encode failed: {e}"),
    };
    let mut restored: PqcEnvelopeTofuPin = match postcard::from_bytes(&encoded) {
        Ok(v) => v,
        Err(e) => panic!("pin decode failed: {e}"),
    };
    assert_eq!(restored.min_envelope_version(), 2);
    assert_eq!(
        restored.verify_and_ratchet(1, 0),
        Err(ProtoError::EnvelopeDowngradeRejected {
            pinned_min: 2,
            offered: 1,
        })
    );

    // Operator reset requires explicit confirmation.
    assert_eq!(
        restored.operator_reset_to_v1(false),
        Err(ProtoError::EnvelopeDowngradeRejected {
            pinned_min: 2,
            offered: 1,
        })
    );
    assert_eq!(restored.operator_reset_to_v1(true), Ok(()));
    assert_eq!(restored.min_envelope_version(), 1);
    assert_eq!(restored.verify_and_ratchet(1, 0), Ok(1));

    // Invalid persisted floor fails closed.
    assert!(matches!(
        PqcEnvelopeTofuPin::from_persisted("peer-bad", 0),
        Err(ProtoError::PeerAuthFailed { .. })
    ));

    // 48-byte Category 3+ BLAKE3 XOF commitments stay deterministic and domain-separated.
    let a1 = pqc_commitment_blake3_xof("srx.pairing.ticket.v2", b"payload-1");
    let a2 = pqc_commitment_blake3_xof("srx.pairing.ticket.v2", b"payload-1");
    let b = pqc_commitment_blake3_xof("srx.manifest.release.v2", b"payload-1");
    let c = pqc_commitment_blake3_xof("srx.pairing.ticket.v2", b"payload-2");
    assert_eq!(a1.len(), 48);
    assert_eq!(a1, a2);
    assert_ne!(a1, b);
    assert_ne!(a1, c);
}

#[cfg(unix)]
#[test]
fn uds_recv_frame_rejects_zero_and_oversized_cap() {
    let (stream, _peer) =
        std::os::unix::net::UnixStream::pair().unwrap_or_else(|e| panic!("socketpair failed: {e}"));
    let transport = UnixUdsTransport;
    assert!(matches!(
        transport.recv_frame(&stream, 0),
        Err(ProtoError::FrameTooLarge { len: 0, .. })
    ));
    let over = MAX_FRAME_BYTES + FRAME_HEADER_LEN + 1;
    assert!(matches!(
        transport.recv_frame(&stream, over),
        Err(ProtoError::FrameTooLarge { len, .. }) if len == over
    ));
}

#[test]
fn plan_propose_and_map_rpc_dtos_roundtrip() {
    let req = PlanProposeRequest {
        topic: "Implement token rotation".into(),
        epic: Some("e-auth".into()),
        budget_micro_usd: Some(500_000),
        max_rounds: Some(3),
        dry_run: true,
        council: false,
        batch: None,
    };
    let req_bytes = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("encode req: {e}"));
    let req_dec: PlanProposeRequest =
        postcard::from_bytes(&req_bytes).unwrap_or_else(|e| panic!("decode req: {e}"));
    assert_eq!(req_dec, req);

    let batch = PlanProposalBatch {
        entries: Vec::new(),
        tainted_sources: Vec::new(),
        bundle_blake3: ContentDigest([0xAB; 32]),
    };
    let resp = PlanProposeResponse {
        run_id: [0x11; 16],
        dry_run: true,
        availability_hold: true,
        valid: true,
        conflicts: Vec::new(),
        batch,
    };
    let resp_bytes = postcard::to_allocvec(&resp).unwrap_or_else(|e| panic!("encode resp: {e}"));
    let resp_dec: PlanProposeResponse =
        postcard::from_bytes(&resp_bytes).unwrap_or_else(|e| panic!("decode resp: {e}"));
    assert_eq!(resp_dec, resp);

    let map_req = MapRpcRequest {
        query: "auth".into(),
        max_depth: 3,
    };
    let map_req_bytes =
        postcard::to_allocvec(&map_req).unwrap_or_else(|e| panic!("encode map req: {e}"));
    let map_req_dec: MapRpcRequest =
        postcard::from_bytes(&map_req_bytes).unwrap_or_else(|e| panic!("decode map req: {e}"));
    assert_eq!(map_req_dec, map_req);

    let map_resp = MapRpcResponse {
        completeness: "Partial".into(),
        offline_capable: true,
        total_scanned: 4,
        nodes: vec![MapRpcNode {
            file_path: "src/auth.rs".into(),
            kind: "file".into(),
            line: 1,
        }],
    };
    let map_resp_bytes =
        postcard::to_allocvec(&map_resp).unwrap_or_else(|e| panic!("encode map resp: {e}"));
    let map_resp_dec: MapRpcResponse =
        postcard::from_bytes(&map_resp_bytes).unwrap_or_else(|e| panic!("decode map resp: {e}"));
    assert_eq!(map_resp_dec, map_resp);
}

#[test]
fn hyperplan_worker_handoff_dtos_roundtrip_and_deny_unknown() {
    let req = HyperplanWorkerRequest {
        topic: "Add offline map worker".into(),
        epic: Some("e-swarm".into()),
        egress_tier: EgressTier::AirgapLocal,
        dry_run: false,
        council: false,
        map_nodes: vec![MapRpcNode {
            file_path: "crates/srx-index/src/main.rs".into(),
            kind: "file".into(),
            line: 1,
        }],
        existing_keys: vec!["t-existing".into()],
    };
    let req_pc = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("encode req pc: {e}"));
    let req_pc_dec: HyperplanWorkerRequest =
        postcard::from_bytes(&req_pc).unwrap_or_else(|e| panic!("decode req pc: {e}"));
    assert_eq!(req_pc_dec, req);
    let req_json = serde_json::to_string(&req).unwrap_or_else(|e| panic!("encode req json: {e}"));
    let req_json_dec: HyperplanWorkerRequest =
        serde_json::from_str(&req_json).unwrap_or_else(|e| panic!("decode req json: {e}"));
    assert_eq!(req_json_dec, req);
    assert!(
        serde_json::from_str::<HyperplanWorkerRequest>(
            r#"{"topic":"x","egress_tier":0,"unknown":1}"#
        )
        .is_err()
    );

    let batch = PlanProposalBatch {
        entries: vec![PlanProposalEntry {
            expected_blake3: None,
            op: PlanOp::CreateTask {
                id: PlanItemId([0x42; 16]),
                key: "t-add-offline-map".into(),
                kind: PlanKind::Task,
                title: "Add offline map worker".into(),
                priority: Some(PlanPriority::P2),
                epic: Some("e-swarm".into()),
                depends_on: Vec::new(),
                labels: vec!["hyperplan".into()],
                body_cas: Some(ContentDigest([0xAA; 32])),
            },
        }],
        tainted_sources: Vec::new(),
        bundle_blake3: ContentDigest([0xBB; 32]),
    };
    let resp = HyperplanWorkerResponse {
        batch,
        stage1_raw_cas_digests: vec![ContentDigest([0x11; 32])],
        stage1b_brief_cas_digests: vec![ContentDigest([0xAA; 32])],
        verify_receipt_ext_jcs: r#"{"blind_firewall":true}"#.into(),
        availability_hold: true,
        systemic_fault_increment: false,
    };
    let resp_pc = postcard::to_allocvec(&resp).unwrap_or_else(|e| panic!("encode resp pc: {e}"));
    let resp_pc_dec: HyperplanWorkerResponse =
        postcard::from_bytes(&resp_pc).unwrap_or_else(|e| panic!("decode resp pc: {e}"));
    assert_eq!(resp_pc_dec, resp);
    let resp_json =
        serde_json::to_string(&resp).unwrap_or_else(|e| panic!("encode resp json: {e}"));
    let resp_json_dec: HyperplanWorkerResponse =
        serde_json::from_str(&resp_json).unwrap_or_else(|e| panic!("decode resp json: {e}"));
    assert_eq!(resp_json_dec, resp);
    assert!(
        serde_json::from_str::<HyperplanWorkerResponse>(
            r#"{"batch":{"entries":[],"tainted_sources":[],"bundle_blake3":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0]},"verify_receipt_ext_jcs":"{}","availability_hold":true,"systemic_fault_increment":false,"extra":true}"#
        )
        .is_err()
    );
}

#[test]
fn ff135_ff136_swarm_v1_cap_and_work_loop_dtos_roundtrip() {
    assert_eq!(CapFlags::SWARM_V1.bits(), 1u64 << 16);

    let manifest = WorkDispatchManifest {
        epic_key: "e-swarm".into(),
        tasks: vec![WorkTaskSpec {
            key: "t-core".into(),
            depends_on: Vec::new(),
            owned_globs: vec!["crates/srx-kernel/**".into()],
            verify_cmd: "cargo test -p srx-kernel".into(),
        }],
        max_concurrency: 2,
        budget_micro_usd: 1_000_000,
    };
    let m_pc = postcard::to_allocvec(&manifest).unwrap_or_else(|e| panic!("manifest pc: {e}"));
    let m_pc_dec: WorkDispatchManifest =
        postcard::from_bytes(&m_pc).unwrap_or_else(|e| panic!("manifest pc dec: {e}"));
    assert_eq!(m_pc_dec, manifest);
    let m_json = serde_json::to_string(&manifest).unwrap_or_else(|e| panic!("manifest json: {e}"));
    let m_json_dec: WorkDispatchManifest =
        serde_json::from_str(&m_json).unwrap_or_else(|e| panic!("manifest json dec: {e}"));
    assert_eq!(m_json_dec, manifest);
    assert!(
        serde_json::from_str::<WorkDispatchManifest>(
            r#"{"epic_key":"e-x","tasks":[],"max_concurrency":1,"budget_micro_usd":1,"extra":true}"#
        )
        .is_err()
    );

    let loop_cfg = LoopConfigDto {
        verify_cmd: "cargo test".into(),
        max_generations: 10,
        max_attempts_per_generation: 3,
        max_stalls: 3,
        task_usd_cap_micros: 500_000,
    };
    let l_pc = postcard::to_allocvec(&loop_cfg).unwrap_or_else(|e| panic!("loop pc: {e}"));
    let l_pc_dec: LoopConfigDto =
        postcard::from_bytes(&l_pc).unwrap_or_else(|e| panic!("loop pc dec: {e}"));
    assert_eq!(l_pc_dec, loop_cfg);
    let l_json = serde_json::to_string(&loop_cfg).unwrap_or_else(|e| panic!("loop json: {e}"));
    let l_json_dec: LoopConfigDto =
        serde_json::from_str(&l_json).unwrap_or_else(|e| panic!("loop json dec: {e}"));
    assert_eq!(l_json_dec, loop_cfg);
    assert!(
        serde_json::from_str::<LoopConfigDto>(
            r#"{"verify_cmd":"cargo test","max_generations":1,"max_attempts_per_generation":1,"max_stalls":1,"task_usd_cap_micros":1,"extra":1}"#
        )
        .is_err()
    );

    let handoff = FailureDigestHandoff {
        task_key: "t-core".into(),
        generation: 2,
        attempt: 3,
        exit_code: 101,
        error_hash: [0xAB; 32],
        summary: "assertion failed".into(),
        failing_paths: vec!["crates/srx-kernel/src/dag.rs".into()],
    };
    let h_pc = postcard::to_allocvec(&handoff).unwrap_or_else(|e| panic!("handoff pc: {e}"));
    let h_pc_dec: FailureDigestHandoff =
        postcard::from_bytes(&h_pc).unwrap_or_else(|e| panic!("handoff pc dec: {e}"));
    assert_eq!(h_pc_dec, handoff);
    let h_json = serde_json::to_string(&handoff).unwrap_or_else(|e| panic!("handoff json: {e}"));
    let h_json_dec: FailureDigestHandoff =
        serde_json::from_str(&h_json).unwrap_or_else(|e| panic!("handoff json dec: {e}"));
    assert_eq!(h_json_dec, handoff);
    assert!(
        serde_json::from_str::<FailureDigestHandoff>(
            r#"{"task_key":"t","generation":1,"attempt":1,"exit_code":1,"error_hash":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"summary":"x","extra":1}"#
        )
        .is_err()
    );

    assert_eq!(rpc_kind::SWARM_WORK_DISPATCH, 0x0138);
    assert_eq!(rpc_kind::SWARM_LOOP_START, 0x0139);
    assert_eq!(rpc_kind::SWARM_EVENT_SUBSCRIBE, 0x013A);
    assert_eq!(rpc_kind::SWARM_EVENT_PUSH, 0x013B);

    let wd_req = WorkDispatchRequest {
        manifest,
        dry_run: true,
        preset: Some("balanced".into()),
    };
    let wd_req_pc = postcard::to_allocvec(&wd_req).unwrap_or_else(|e| panic!("wd req pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<WorkDispatchRequest>(&wd_req_pc)
            .unwrap_or_else(|e| panic!("wd req dec: {e}")),
        wd_req
    );
    let wd_req_json = serde_json::to_string(&wd_req).unwrap_or_else(|e| panic!("wd req json: {e}"));
    assert_eq!(
        serde_json::from_str::<WorkDispatchRequest>(&wd_req_json)
            .unwrap_or_else(|e| panic!("wd req json dec: {e}")),
        wd_req
    );

    let wd_resp = WorkDispatchResponse {
        run_id: [0x12; 16],
        valid: true,
        dry_run: true,
        concurrency_cap: 2,
        low_memory_warning: false,
        waves: vec![vec!["t-core".into()]],
        task_results: vec![WorkTaskExecutionDto {
            task_key: "t-core".into(),
            wave_index: 0,
            passed: true,
            exit_code: 0,
            duration_ms: 12,
            summary: "ok".into(),
        }],
        error: None,
    };
    let wd_resp_pc = postcard::to_allocvec(&wd_resp).unwrap_or_else(|e| panic!("wd resp pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<WorkDispatchResponse>(&wd_resp_pc)
            .unwrap_or_else(|e| panic!("wd resp dec: {e}")),
        wd_resp
    );

    let ls_req = LoopStartRequest {
        task_key: "t-core".into(),
        config: loop_cfg.clone(),
        dry_run: false,
        preset: Some("local-airgap".into()),
    };
    let ls_req_pc = postcard::to_allocvec(&ls_req).unwrap_or_else(|e| panic!("ls req pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<LoopStartRequest>(&ls_req_pc)
            .unwrap_or_else(|e| panic!("ls req dec: {e}")),
        ls_req
    );

    let ls_resp = LoopStartResponse {
        run_id: [0x34; 16],
        session_id: [0x56; 16],
        task_key: "t-core".into(),
        generation: 1,
        max_generations: 10,
        max_attempts_per_generation: 3,
        dry_run: false,
        accepted: true,
        converged: true,
        ticks_executed: 1,
        final_exit_code: Some(0),
        status: "converged".into(),
        error: None,
    };
    let ls_resp_pc = postcard::to_allocvec(&ls_resp).unwrap_or_else(|e| panic!("ls resp pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<LoopStartResponse>(&ls_resp_pc)
            .unwrap_or_else(|e| panic!("ls resp dec: {e}")),
        ls_resp
    );
    assert!(
        serde_json::from_str::<WorkDispatchResponse>(
            r#"{"run_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"valid":true,"dry_run":false,"concurrency_cap":1,"low_memory_warning":false,"extra":1}"#
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<LoopStartResponse>(
            r#"{"run_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"session_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"task_key":"t-a","generation":1,"max_generations":10,"max_attempts_per_generation":3,"dry_run":false,"accepted":true,"extra":1}"#
        )
        .is_err()
    );

    let ww_req = WorkWaveWorkerRequest {
        run_id: [0x11; 16],
        epic_key: "e-core".into(),
        wave_index: 0,
        task: WorkTaskSpec {
            key: "t-core".into(),
            depends_on: Vec::new(),
            owned_globs: vec!["crates/a/**".into()],
            verify_cmd: "true".into(),
        },
        workspace_root: "/tmp/ws".into(),
        dry_run: false,
    };
    let ww_req_pc = postcard::to_allocvec(&ww_req).unwrap_or_else(|e| panic!("ww req pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<WorkWaveWorkerRequest>(&ww_req_pc)
            .unwrap_or_else(|e| panic!("ww req dec: {e}")),
        ww_req
    );
    let ww_req_json = serde_json::to_string(&ww_req).unwrap_or_else(|e| panic!("ww req json: {e}"));
    assert_eq!(
        serde_json::from_str::<WorkWaveWorkerRequest>(&ww_req_json)
            .unwrap_or_else(|e| panic!("ww req json dec: {e}")),
        ww_req
    );
    assert!(
        serde_json::from_str::<WorkWaveWorkerRequest>(
            r#"{"run_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"epic_key":"e","wave_index":0,"task":{"key":"t","verify_cmd":"true"},"workspace_root":"/tmp","extra":1}"#
        )
        .is_err()
    );

    let ww_resp = WorkWaveWorkerResponse {
        task_key: "t-core".into(),
        wave_index: 0,
        exit_code: 0,
        stdout_summary: "ok".into(),
        stderr_summary: String::new(),
        duration_ms: 5,
        passed: true,
        error: None,
    };
    let ww_resp_pc = postcard::to_allocvec(&ww_resp).unwrap_or_else(|e| panic!("ww resp pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<WorkWaveWorkerResponse>(&ww_resp_pc)
            .unwrap_or_else(|e| panic!("ww resp dec: {e}")),
        ww_resp
    );
    assert!(
        serde_json::from_str::<WorkWaveWorkerResponse>(
            r#"{"task_key":"t","wave_index":0,"exit_code":0,"duration_ms":1,"passed":true,"extra":1}"#
        )
        .is_err()
    );

    let lt_req = LoopTickWorkerRequest {
        run_id: [0x22; 16],
        session_id: [0x33; 16],
        task_key: "t-loop".into(),
        config: loop_cfg,
        workspace_root: "/tmp/ws".into(),
        dry_run: false,
    };
    let lt_req_pc = postcard::to_allocvec(&lt_req).unwrap_or_else(|e| panic!("lt req pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<LoopTickWorkerRequest>(&lt_req_pc)
            .unwrap_or_else(|e| panic!("lt req dec: {e}")),
        lt_req
    );
    assert!(
        serde_json::from_str::<LoopTickWorkerRequest>(
            r#"{"run_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"session_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"task_key":"t","config":{"verify_cmd":"true","max_generations":1,"max_attempts_per_generation":1,"max_stalls":1,"task_usd_cap_micros":1},"workspace_root":"/tmp","extra":1}"#
        )
        .is_err()
    );

    let lt_resp = LoopTickWorkerResponse {
        task_key: "t-loop".into(),
        final_generation: 1,
        final_attempt: 0,
        final_session_id: [0x33; 16],
        status: "converged".into(),
        exit_code: 0,
        converged: true,
        ticks_executed: 1,
        spent_micro_usd: 0,
        handoff: None,
        error: None,
    };
    let lt_resp_pc = postcard::to_allocvec(&lt_resp).unwrap_or_else(|e| panic!("lt resp pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<LoopTickWorkerResponse>(&lt_resp_pc)
            .unwrap_or_else(|e| panic!("lt resp dec: {e}")),
        lt_resp
    );
    assert!(
        serde_json::from_str::<LoopTickWorkerResponse>(
            r#"{"task_key":"t","final_generation":1,"final_attempt":0,"final_session_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"status":"ok","exit_code":0,"converged":true,"ticks_executed":1,"spent_micro_usd":0,"extra":1}"#
        )
        .is_err()
    );

    let sub_req = SwarmEventSubscribeRequest {
        run_id: Some([0x44; 16]),
        max_events: 8,
    };
    let sub_pc = postcard::to_allocvec(&sub_req).unwrap_or_else(|e| panic!("sub pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<SwarmEventSubscribeRequest>(&sub_pc)
            .unwrap_or_else(|e| panic!("sub dec: {e}")),
        sub_req
    );
    assert!(serde_json::from_str::<SwarmEventSubscribeRequest>(r#"{"extra":1}"#).is_err());

    let push_ev = SwarmPushEvent {
        seq: 7,
        run_id: [0x44; 16],
        kind: "work_task_done".into(),
        task_key: "t-core".into(),
        wave_index: 0,
        generation: 1,
        attempt: 0,
        status: "passed".into(),
        exit_code: Some(0),
        summary: "ok".into(),
        timestamp_ns: 1_700_000_000,
    };
    let push_pc = postcard::to_allocvec(&push_ev).unwrap_or_else(|e| panic!("push pc: {e}"));
    assert_eq!(
        postcard::from_bytes::<SwarmPushEvent>(&push_pc)
            .unwrap_or_else(|e| panic!("push dec: {e}")),
        push_ev
    );
    let push_json = serde_json::to_string(&push_ev).unwrap_or_else(|e| panic!("push json: {e}"));
    assert_eq!(
        serde_json::from_str::<SwarmPushEvent>(&push_json)
            .unwrap_or_else(|e| panic!("push json dec: {e}")),
        push_ev
    );
    assert!(
        serde_json::from_str::<SwarmPushEvent>(
            r#"{"seq":1,"run_id":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"kind":"x","task_key":"t","wave_index":0,"generation":1,"attempt":0,"status":"ok","timestamp_ns":1,"extra":1}"#
        )
        .is_err()
    );
}

#[test]
fn push_box_v1_v2_aad_clear_v2_and_ext_tlv_hardening() {
    let mut pb = EncryptedPushBox {
        version: 1,
        box_id: [1u8; 16],
        device_id: [2u8; 16],
        sender_node_id: [3u8; 32],
        sender_ephemeral_x25519: [0u8; 32],
        nonce: [4u8; 12],
        expires_ns: 9_000,
        ciphertext: vec![0xAA; 20],
        ed25519_sig: [0u8; 64],
    };
    let aad_v1 = push_box_aad(&pb);
    assert_eq!(aad_v1.len(), 73);

    pb.version = 2;
    pb.sender_ephemeral_x25519 = [5u8; 32];
    let aad_v2 = push_box_aad(&pb);
    assert_ne!(aad_v1, aad_v2);
    assert!(aad_v2.starts_with(PUSH_V2_AAD_DOMAIN));

    let mut pb_diff_ephem = pb.clone();
    pb_diff_ephem.sender_ephemeral_x25519 = [6u8; 32];
    assert_ne!(push_box_aad(&pb_diff_ephem), aad_v2);

    let mut pb_diff_nonce = pb.clone();
    pb_diff_nonce.nonce = [7u8; 12];
    assert_ne!(push_box_aad(&pb_diff_nonce), aad_v2);

    let sig_v2 = push_box_signing_bytes(&pb);
    assert!(sig_v2.starts_with(PUSH_V2_SIG_DOMAIN));
    assert_ne!(sig_v2, aad_v2);

    let c1 = clear_event_signing_bytes_v2(&[1u8; 16], &[2u8; 32], 100);
    let c2 = clear_event_signing_bytes_v2(&[1u8; 16], &[3u8; 32], 100);
    let c3 = clear_event_signing_bytes_v2(&[1u8; 16], &[2u8; 32], 101);
    assert_ne!(c1, c2);
    assert_ne!(c1, c3);

    // Unknown flag bit rejected.
    let bad_flag = encode_ext_tlv(&[ExtTlvEntry {
        tag: 1,
        flags: 0x02,
        value: vec![1],
    }])
    .unwrap_or_else(|e| panic!("encode bad flag: {e}"));
    assert!(decode_ext_tlv(&bad_flag, &[1]).is_err());

    // Duplicate tag rejected.
    let dup = encode_ext_tlv(&[
        ExtTlvEntry {
            tag: 5,
            flags: 0,
            value: vec![1],
        },
        ExtTlvEntry {
            tag: 5,
            flags: 0,
            value: vec![2],
        },
    ])
    .unwrap_or_else(|e| panic!("encode dup: {e}"));
    assert!(decode_ext_tlv(&dup, &[5]).is_err());

    // More than MAX_EXT_TLV_ENTRIES rejected.
    let many: Vec<ExtTlvEntry> = (0..=MAX_EXT_TLV_ENTRIES)
        .map(|i| ExtTlvEntry {
            tag: (i as u16) + 1,
            flags: 0,
            value: Vec::new(),
        })
        .collect();
    let many_raw = encode_ext_tlv(&many).unwrap_or_else(|e| panic!("encode many: {e}"));
    assert!(decode_ext_tlv(&many_raw, &[]).is_err());
}
