#![forbid(unsafe_code)]

use srx_proto::*;

fn sample_envelope(kind: u16, body: Vec<u8>) -> RpcEnvelope {
    RpcEnvelope {
        proto_version: ProtoVersion::CURRENT,
        kind,
        body_bytes: body,
        ext_bytes: Vec::new(),
    }
}

fn sample_verification_envelope(
    bucket: Bucket,
    tier: EvidenceTier,
    status: VerificationStatus,
    verdict: Verdict,
) -> VerificationEnvelope {
    let oid = Oid::from_slice(RepoHashAlgo::Sha256, &[0xAA; 32])
        .unwrap_or_else(|| panic!("valid sha256 oid"));
    VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: [1u8; 16],
        change_id: ChangeId([2u8; 16]),
        tree_oid: oid,
        pre_tree_sha384: Sha384Digest([3u8; 48]),
        post_tree_sha384: Sha384Digest([3u8; 48]),
        bucket,
        tier,
        status,
        verdict,
        verifier_id: "srx-verify".into(),
        tool_version: "0.0.1".into(),
        eval_utc: "2026-12-22T00:00:00Z".into(),
        duration_ms: 10,
        evidence_digest: ContentDigest([5u8; 32]),
        read_only_verified: true,
        summary: "ok".into(),
    }
}

#[test]
fn secrets_debug_redacted_and_verify_challenge_mac() {
    let tok = CapabilityToken::from_bytes([0xAB; 32]);
    assert_eq!(format!("{tok:?}"), "CapabilityToken([REDACTED])");

    let secret = ReconnectSecret::from_bytes([0x42; 32]);
    assert_eq!(format!("{secret:?}"), "ReconnectSecret([REDACTED])");

    let client_nonce = [0x11; 32];
    let daemon_nonce = [0x22; 32];
    let mac = secret
        .compute_challenge_mac(&client_nonce, &daemon_nonce)
        .unwrap_or_else(|e| panic!("compute_challenge_mac failed: {e}"));
    assert_eq!(
        secret.verify_challenge_mac(&client_nonce, &daemon_nonce, &mac),
        Ok(true)
    );
    let mut bad = mac;
    bad[0] ^= 0x01;
    assert_eq!(
        secret.verify_challenge_mac(&client_nonce, &daemon_nonce, &bad),
        Ok(false)
    );
}

#[test]
fn decode_handshake_msg_rejects_outer_trailing_bytes() {
    let hello = ServerHandshakeReply::Ok(ServerHello {
        negotiated: ProtoVersion::CURRENT,
        daemon_nonce: [7u8; 32],
        requires_reconnect_mac: false,
        session_caps: 0,
    });
    let mut encoded = encode_handshake_msg(&hello).unwrap_or_else(|e| panic!("encode: {e}"));
    encoded.push(0x00);
    assert!(matches!(
        decode_handshake_msg::<ServerHandshakeReply>(&encoded),
        Err(ProtoError::Codec(_))
    ));
}

#[test]
fn pqc_pin_peer_id_and_shm_ring_validation() {
    assert!(matches!(
        PqcEnvelopeTofuPin::from_persisted("", 1),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    assert!(matches!(
        PqcEnvelopeTofuPin::from_persisted("   ", 1),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    assert!(matches!(
        PqcEnvelopeTofuPin::from_persisted("peer\nalpha", 1),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    assert!(matches!(
        PqcEnvelopeTofuPin::from_persisted("peer\u{009B}alpha", 1),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    assert!(PqcEnvelopeTofuPin::from_persisted("peer-ok", 1).is_ok());

    let valid_viewport = ShmRingDesc {
        ring_id: 1,
        ring_kind: 1,
        byte_len: 4096,
        slot_count: 2,
        slot_bytes: 2048,
        sealed_flags: 0,
    };
    assert_eq!(valid_viewport.validate(), Ok(()));

    let bad_kind = ShmRingDesc {
        ring_kind: 3,
        ..valid_viewport
    };
    assert!(matches!(bad_kind.validate(), Err(ProtoError::Codec(_))));

    let zero_len = ShmRingDesc {
        byte_len: 0,
        slot_count: 0,
        slot_bytes: 0,
        ..valid_viewport
    };
    assert!(matches!(
        zero_len.validate(),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    let too_big = ShmRingDesc {
        byte_len: MAX_SHM_RING_BYTES + 1,
        ..valid_viewport
    };
    assert!(matches!(
        too_big.validate(),
        Err(ProtoError::FrameTooLarge { .. })
    ));

    let overflow_slots = ShmRingDesc {
        slot_count: u32::MAX,
        slot_bytes: u32::MAX,
        ..valid_viewport
    };
    assert!(matches!(
        overflow_slots.validate(),
        Err(ProtoError::Codec(_))
    ));

    let exceed_byte_len = ShmRingDesc {
        slot_count: 3,
        slot_bytes: 2048,
        ..valid_viewport
    };
    assert!(matches!(
        exceed_byte_len.validate(),
        Err(ProtoError::Codec(_))
    ));

    let single_slot_viewport = ShmRingDesc {
        slot_count: 1,
        slot_bytes: 2048,
        ..valid_viewport
    };
    assert!(matches!(
        single_slot_viewport.validate(),
        Err(ProtoError::Codec(_))
    ));
}

#[test]
fn seq_tracker_unchanged_on_corrupt_or_trailing_payload() {
    let env = sample_envelope(rpc_kind::PLAN_GET, b"ok".to_vec());
    let mut payload = postcard::to_allocvec(&env).unwrap_or_else(|e| panic!("encode: {e}"));
    payload.push(0xEE);
    let payload_crc = crc32c_pure(&payload);

    let build_frame = |plane: SocketPlane, body: &[u8], crc: u32| {
        let mut frame = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
        frame.extend_from_slice(&FRAME_MAGIC);
        frame.push(FRAME_HEADER_VERSION);
        frame.push(plane as u8);
        frame.extend_from_slice(&FrameFlags::empty().bits().to_le_bytes());
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&crc.to_le_bytes());
        let mut hdr_crc = crc32fast::Hasher::new();
        hdr_crc.update(&frame[..24]);
        frame.extend_from_slice(&hdr_crc.finalize().to_le_bytes());
        frame.extend_from_slice(body);
        frame
    };

    let bad_client = build_frame(SocketPlane::Client, &payload, payload_crc);
    let mut seq = StreamSeqTracker::new();
    assert!(matches!(
        decode_frame(&bad_client, false, &mut seq),
        Err(ProtoError::Codec(_))
    ));
    assert_eq!(seq.next_expected(), 0);

    let bad_worker = build_frame(SocketPlane::Worker, &payload, payload_crc);
    assert!(matches!(
        decode_worker_frame(&bad_worker, &mut seq),
        Err(ProtoError::Codec(_))
    ));
    assert_eq!(seq.next_expected(), 0);

    // Non-postcard garbage with valid CRC32C also leaves tracker at 0.
    let garbage = [0xFFu8; 4];
    let bad_postcard = build_frame(SocketPlane::Client, &garbage, crc32c_pure(&garbage));
    assert!(matches!(
        decode_frame(&bad_postcard, false, &mut seq),
        Err(ProtoError::Codec(_))
    ));
    assert_eq!(seq.next_expected(), 0);
}

#[test]
fn swarm_trace_ext_rejects_duplicate_tags() {
    let entries = vec![
        ExtTlvEntry {
            tag: EXT_TAG_TRACE_ID,
            flags: 0,
            value: vec![0x01; 16],
        },
        ExtTlvEntry {
            tag: EXT_TAG_TRACE_ID,
            flags: 0,
            value: vec![0x02; 16],
        },
    ];
    assert!(matches!(
        SwarmTraceExt::from_tlv_entries(&entries),
        Err(ProtoError::Codec(_))
    ));
}

#[test]
fn read_wire_frame_validates_header_before_alloc_and_length_match() {
    // 16 MiB outer length prefix + 28 invalid header bytes must fail on InvalidMagic
    // before trying to allocate or read 16 MiB of payload.
    let mut raw = Vec::new();
    let declared_total = (MAX_FRAME_BYTES + FRAME_HEADER_LEN) as u32;
    raw.extend_from_slice(&declared_total.to_le_bytes());
    raw.extend_from_slice(&[0xFFu8; FRAME_HEADER_LEN]);
    let mut cursor = std::io::Cursor::new(raw);
    let mut seq = StreamSeqTracker::new();
    assert_eq!(
        read_wire_frame(&mut cursor, false, &mut seq),
        Err(ProtoError::InvalidMagic)
    );

    // Outer length smaller than FRAME_HEADER_LEN returns TruncatedFrame.
    let mut tiny = Vec::new();
    tiny.extend_from_slice(&4u32.to_le_bytes());
    let mut tiny_cur = std::io::Cursor::new(tiny);
    assert_eq!(
        read_wire_frame(&mut tiny_cur, false, &mut seq),
        Err(ProtoError::TruncatedFrame {
            needed: FRAME_HEADER_LEN,
            available: 4,
        })
    );

    // Valid frame header with inflated outer length prefix fails with length mismatch.
    let env = sample_envelope(rpc_kind::PLAN_GET, b"hi".to_vec());
    let encoded = encode_frame(SocketPlane::Client, FrameFlags::empty(), 0, &env, false)
        .unwrap_or_else(|e| panic!("encode: {e}"));
    let mut mismatched = Vec::new();
    let wrong_len = (encoded.len() + 1) as u32;
    mismatched.extend_from_slice(&wrong_len.to_le_bytes());
    mismatched.extend_from_slice(&encoded);
    let mut mis_cur = std::io::Cursor::new(mismatched);
    assert!(matches!(
        read_wire_frame(&mut mis_cur, false, &mut seq),
        Err(ProtoError::Codec(_))
    ));
}

#[cfg(unix)]
#[test]
fn local_rpc_client_handshake_guards_and_send_seq() {
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-proto-hardening-{nanos}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create_dir_all: {e}"));

    // Regular file rejected.
    let reg = dir.join("not-a-sock");
    std::fs::write(&reg, b"x").unwrap_or_else(|e| panic!("write: {e}"));
    assert!(matches!(
        LocalRpcClient::connect(&reg, SocketPlane::Client),
        Err(ProtoError::PeerAuthFailed { .. })
    ));

    // Symlink to socket rejected.
    let real_sock = dir.join("real.sock");
    let _keep_listener = UnixListener::bind(&real_sock).unwrap_or_else(|e| panic!("bind: {e}"));
    let link_sock = dir.join("link.sock");
    std::os::unix::fs::symlink(&real_sock, &link_sock).unwrap_or_else(|e| panic!("symlink: {e}"));
    assert!(matches!(
        LocalRpcClient::connect(&link_sock, SocketPlane::Client),
        Err(ProtoError::PeerAuthFailed { .. })
    ));

    let spawn_mock = |name: &str, flags: FrameFlags, sh_bytes: Vec<u8>| {
        let path = dir.join(name);
        let listener = UnixListener::bind(&path).unwrap_or_else(|e| panic!("bind {name}: {e}"));
        let handle = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let mut rx = StreamSeqTracker::new();
            let Ok((_hdr, _hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
                return;
            };
            let sh_env = RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: KIND_SERVER_HELLO,
                body_bytes: sh_bytes,
                ext_bytes: Vec::new(),
            };
            let _ = write_wire_frame(&mut stream, SocketPlane::Client, flags, 0, &sh_env, true);
        });
        (path, handle)
    };

    let valid_sh = ServerHello {
        negotiated: ProtoVersion::CURRENT,
        daemon_nonce: [9u8; 32],
        requires_reconnect_mac: false,
        session_caps: 0,
    };

    // ERROR flag on ServerHello rejected.
    let (p_err, h_err) = spawn_mock(
        "err.sock",
        FrameFlags::ERROR,
        postcard::to_allocvec(&valid_sh).unwrap_or_else(|e| panic!("enc: {e}")),
    );
    assert!(matches!(
        LocalRpcClient::connect(&p_err, SocketPlane::Client),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    let _ = h_err.join();

    // Trailing bytes in ServerHello rejected.
    let mut trailing = postcard::to_allocvec(&valid_sh).unwrap_or_else(|e| panic!("enc: {e}"));
    trailing.push(0xAA);
    let (p_trail, h_trail) = spawn_mock("trail.sock", FrameFlags::empty(), trailing);
    assert!(matches!(
        LocalRpcClient::connect(&p_trail, SocketPlane::Client),
        Err(ProtoError::Codec(_))
    ));
    let _ = h_trail.join();

    // Version mismatch in ServerHello rejected.
    let bad_ver = ServerHello {
        negotiated: ProtoVersion { major: 1, minor: 9 },
        ..valid_sh.clone()
    };
    let (p_ver, h_ver) = spawn_mock(
        "ver.sock",
        FrameFlags::empty(),
        postcard::to_allocvec(&bad_ver).unwrap_or_else(|e| panic!("enc: {e}")),
    );
    assert!(matches!(
        LocalRpcClient::connect(&p_ver, SocketPlane::Client),
        Err(ProtoError::VersionMismatch { .. })
    ));
    let _ = h_ver.join();

    // requires_reconnect_mac rejected by OsPeerCredOnly client.
    let mac_sh = ServerHello {
        requires_reconnect_mac: true,
        ..valid_sh.clone()
    };
    let (p_mac, h_mac) = spawn_mock(
        "mac.sock",
        FrameFlags::empty(),
        postcard::to_allocvec(&mac_sh).unwrap_or_else(|e| panic!("enc: {e}")),
    );
    assert!(matches!(
        LocalRpcClient::connect(&p_mac, SocketPlane::Client),
        Err(ProtoError::PeerAuthFailed { .. })
    ));
    let _ = h_mac.join();

    // Pre-write failure in call_raw preserves send_seq so next valid call succeeds.
    let ok_path = dir.join("seq.sock");
    let ok_listener = UnixListener::bind(&ok_path).unwrap_or_else(|e| panic!("bind seq: {e}"));
    let ok_handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = ok_listener.accept() else {
            return;
        };
        let mut rx = StreamSeqTracker::new();
        let Ok((_h, _hello)) = read_wire_frame(&mut stream, true, &mut rx) else {
            return;
        };
        let sh_env = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: KIND_SERVER_HELLO,
            body_bytes: postcard::to_allocvec(&valid_sh).unwrap_or_default(),
            ext_bytes: Vec::new(),
        };
        if write_wire_frame(
            &mut stream,
            SocketPlane::Client,
            FrameFlags::empty(),
            0,
            &sh_env,
            true,
        )
        .is_err()
        {
            return;
        }
        let Ok((_h, _ready)) = read_wire_frame(&mut stream, true, &mut rx) else {
            return;
        };
        let Ok((hdr, req)) = read_wire_frame(&mut stream, false, &mut rx) else {
            return;
        };
        assert_eq!(hdr.seq_id, 2);
        let resp = RpcEnvelope {
            proto_version: ProtoVersion::CURRENT,
            kind: req.kind,
            body_bytes: b"pong".to_vec(),
            ext_bytes: Vec::new(),
        };
        let _ = write_wire_frame(
            &mut stream,
            SocketPlane::Client,
            FrameFlags::RESPONSE,
            1,
            &resp,
            false,
        );
    });
    let mut client = LocalRpcClient::connect(&ok_path, SocketPlane::Client)
        .unwrap_or_else(|e| panic!("connect ok: {e}"));
    assert!(matches!(
        client.call_raw(CMD_PING, vec![0u8; INLINE_PAYLOAD_CAP + 1]),
        Err(ProtoError::InlineCapExceeded { .. })
    ));
    let pong = client
        .call_raw(CMD_PING, Vec::new())
        .unwrap_or_else(|e| panic!("call_raw ping: {e}"));
    assert_eq!(pong, b"pong");
    let _ = ok_handle.join();

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn osc_rejects_c1_controls_and_unsafe_uris() {
    let rejected = [
        "\x1b]133;A\u{009B}\x07",
        "\x1b]133;A\u{202E}\x07",
        "\x1b]7501;idle;tag\u{009D}\x07",
        "\x1b]7577;key=val\u{0085}\x07",
        "\x1b]8;;file://attacker.com/share\x07",
        "\x1b]8;;file://%5c\\evil/share\x07",
        "\x1b]8;;file://localhost//evil/share\x07",
        "\x1b]8;;https://\x07",
        "\x1b]8;;https:///nohost\x07",
        "\x1b]8;;http://\x07",
        "\x1b]8;;sharbh://v1/\x07",
        "\x1b]8;;https://example.com/a b\x07",
    ];
    for case in rejected {
        assert!(
            parse_osc_sequence(case.as_bytes()).is_err(),
            "expected OSC rejection for {case:?}"
        );
    }

    assert!(parse_osc_sequence(b"\x1b]8;;file:///etc/passwd\x07").is_ok());
    assert!(parse_osc_sequence(b"\x1b]8;;file://localhost/tmp/a.rs\x07").is_ok());
}

#[test]
fn report_draft_validates_control_chars_labels_and_scope() {
    let base = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::Crash),
        title: "[bug]: crash on startup".into(),
        rendered_body: "Steps to reproduce.".into(),
        crate_scope: Some("srx-proto".into()),
        labels: vec!["bug".into()],
    };
    assert_eq!(base.validate_bounds(), Ok(()));

    let mut ctrl_title = base.clone();
    ctrl_title.title = "bad\u{009B}title".into();
    assert_eq!(
        ctrl_title.validate_bounds(),
        Err(ReportBoundsError::InvalidTitleControlChars)
    );

    let mut bidi_title = base.clone();
    bidi_title.title = "bad\u{202E}title".into();
    assert_eq!(
        bidi_title.validate_bounds(),
        Err(ReportBoundsError::InvalidTitleControlChars)
    );

    let mut empty_label = base.clone();
    empty_label.labels = vec!["   ".into()];
    assert_eq!(
        empty_label.validate_bounds(),
        Err(ReportBoundsError::InvalidLabel)
    );

    let mut long_label = base.clone();
    long_label.labels = vec!["a".repeat(REPORT_LABEL_MAX_CHARS + 1)];
    assert_eq!(
        long_label.validate_bounds(),
        Err(ReportBoundsError::InvalidLabel)
    );

    let mut ctrl_label = base.clone();
    ctrl_label.labels = vec!["bug\n".into()];
    assert_eq!(
        ctrl_label.validate_bounds(),
        Err(ReportBoundsError::InvalidLabel)
    );

    let mut empty_scope = base.clone();
    empty_scope.crate_scope = Some("".into());
    assert_eq!(
        empty_scope.validate_bounds(),
        Err(ReportBoundsError::InvalidCrateScope)
    );

    let mut long_scope = base.clone();
    long_scope.crate_scope = Some("s".repeat(REPORT_CRATE_SCOPE_MAX_CHARS + 1));
    assert_eq!(
        long_scope.validate_bounds(),
        Err(ReportBoundsError::InvalidCrateScope)
    );

    let mut ctrl_scope = base;
    ctrl_scope.crate_scope = Some("srx\u{202E}proto".into());
    assert_eq!(
        ctrl_scope.validate_bounds(),
        Err(ReportBoundsError::InvalidCrateScope)
    );
}

#[test]
fn verification_envelope_hardening_guards() {
    let mut non_canonical_bytes = [0u8; 32];
    non_canonical_bytes[..20].fill(0x5A);
    non_canonical_bytes[24] = 0x01;
    let bad_oid = Oid {
        algo: RepoHashAlgo::Sha1,
        bytes: non_canonical_bytes,
    };

    let mut bad_oid_pass = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::FormalProof,
        VerificationStatus::Verified,
        Verdict::Pass,
    );
    bad_oid_pass.tree_oid = bad_oid;
    assert!(!bad_oid_pass.is_pass());
    assert!(!bad_oid_pass.may_override(&bad_oid_pass));

    let prior_unknown = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        VerificationStatus::Unknown {
            reason: UnknownReason::TimedOut,
        },
        Verdict::Unknown {
            reason: UnknownReason::TimedOut,
        },
    );
    let prior_unsupported = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::BoundedProof,
        VerificationStatus::Unsupported {
            reason: "no tool".into(),
        },
        Verdict::Unsupported,
    );
    let prior_pass = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::FormalProof,
        VerificationStatus::Verified,
        Verdict::Pass,
    );

    let mut mutated_pass = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::FormalProof,
        VerificationStatus::Verified,
        Verdict::Pass,
    );
    mutated_pass.post_tree_sha384 = Sha384Digest([9u8; 48]);
    assert!(!mutated_pass.may_override(&prior_unknown));
    assert!(!mutated_pass.may_override(&prior_unsupported));
    assert!(!mutated_pass.may_override(&prior_pass));

    let inconsistent = sample_verification_envelope(
        Bucket::Deterministic,
        EvidenceTier::FormalProof,
        VerificationStatus::Violated,
        Verdict::Pass,
    );
    assert!(!inconsistent.may_override(&prior_pass));
}

#[test]
fn pty_cursor_v1_and_session_read_v2_roundtrip_and_compat() {
    assert_eq!(CapFlags::PTY_CURSOR_V1.bits(), 1u64 << 45);
    assert!(!CapFlags::PTY_CURSOR_V1.intersects(CapFlags::PROTOCOL_WAVE1_V1));
    assert!(!CapFlags::PTY_CURSOR_V1.intersects(CapFlags::PROTOCOL_WAVE2_V1));
    assert_eq!(CMD_SESSION_READ_V2, 0x0046);
    assert_eq!(rpc_kind::CMD_SESSION_READ_V2, 0x0046);
    assert_eq!(CMD_SESSION_READ, 0x0043);

    let req = SessionReadV2Req {
        session_id: "sess-42".into(),
        after_seq: 17,
        expected_generation: Some(99),
        max_bytes: Some(16_384),
    };
    let req_json = serde_json::to_vec(&req).unwrap_or_else(|e| panic!("req json enc: {e}"));
    let req_dec: SessionReadV2Req =
        serde_json::from_slice(&req_json).unwrap_or_else(|e| panic!("req json dec: {e}"));
    assert_eq!(req_dec, req);
    let req_pc = postcard::to_allocvec(&req).unwrap_or_else(|e| panic!("req postcard enc: {e}"));
    let req_pc_dec: SessionReadV2Req =
        postcard::from_bytes(&req_pc).unwrap_or_else(|e| panic!("req postcard dec: {e}"));
    assert_eq!(req_pc_dec, req);
    assert!(
        serde_json::from_str::<SessionReadV2Req>(
            r#"{"session_id":"s","after_seq":0,"expected_generation":null,"max_bytes":null,"extra":1}"#
        )
        .is_err()
    );

    let resp = SessionReadV2Resp {
        session_id: "sess-42".into(),
        generation: 99,
        next_seq: 19,
        oldest_available_seq: 4,
        truncated: false,
        data_utf8: "ok".into(),
        alive: true,
        exit_code: None,
    };
    let resp_json = serde_json::to_vec(&resp).unwrap_or_else(|e| panic!("resp json enc: {e}"));
    let resp_dec: SessionReadV2Resp =
        serde_json::from_slice(&resp_json).unwrap_or_else(|e| panic!("resp json dec: {e}"));
    assert_eq!(resp_dec, resp);
    let resp_pc = postcard::to_allocvec(&resp).unwrap_or_else(|e| panic!("resp postcard enc: {e}"));
    let resp_pc_dec: SessionReadV2Resp =
        postcard::from_bytes(&resp_pc).unwrap_or_else(|e| panic!("resp postcard dec: {e}"));
    assert_eq!(resp_pc_dec, resp);
    assert!(
        serde_json::from_str::<SessionReadV2Resp>(
            r#"{"session_id":"s","generation":1,"next_seq":1,"oldest_available_seq":0,"truncated":false,"data_utf8":"","alive":true,"exit_code":null,"extra":1}"#
        )
        .is_err()
    );

    // Legacy v1 SessionReadReq / SessionReadResp remain wire-compatible.
    let v1_req = SessionReadReq {
        session_id: "sess-42".into(),
        after_seq: 0,
        max_bytes: Some(4096),
    };
    let v1_resp = SessionReadResp {
        session_id: "sess-42".into(),
        next_seq: 1,
        data_utf8: "hi".into(),
        alive: true,
        exit_code: None,
    };
    let v1_req_json = serde_json::to_vec(&v1_req).unwrap_or_else(|e| panic!("v1 req enc: {e}"));
    let v1_resp_json = serde_json::to_vec(&v1_resp).unwrap_or_else(|e| panic!("v1 resp enc: {e}"));
    assert_eq!(
        serde_json::from_slice::<SessionReadReq>(&v1_req_json)
            .unwrap_or_else(|e| panic!("v1 req dec: {e}")),
        v1_req
    );
    assert_eq!(
        serde_json::from_slice::<SessionReadResp>(&v1_resp_json)
            .unwrap_or_else(|e| panic!("v1 resp dec: {e}")),
        v1_resp
    );
}

#[test]
fn canonical_plugin_id_enforces_namespace_bounds_and_reserved_names() {
    assert_eq!(validate_canonical_plugin_id("acme/plugin-1", false), Ok(()));
    assert_eq!(validate_canonical_plugin_id("a/b", false), Ok(()));
    assert!(validate_canonical_plugin_id("srx/core", false).is_err());
    assert_eq!(validate_canonical_plugin_id("srx/core", true), Ok(()));

    let seg64 = "a".repeat(MAX_PLUGIN_ID_SEGMENT_BYTES);
    let seg63 = "b".repeat(MAX_PLUGIN_ID_SEGMENT_BYTES - 1);
    assert_eq!(
        validate_canonical_plugin_id(&format!("{seg64}/{seg63}"), false),
        Ok(())
    );
    assert!(validate_canonical_plugin_id(&format!("{seg64}/{seg64}"), false).is_err());
    assert!(validate_canonical_plugin_id(&format!("{seg64}x/b"), false).is_err());

    for bad in [
        "",
        "no-slash",
        "a/b/c",
        "-ns/name",
        "ns/-name",
        "_ns/name",
        "ns/_name",
        "NS/name",
        "ns/name.ext",
        "ns:name/x",
        "ns\\name",
        "ns/na me",
        "ns/na\u{202E}me",
        "ns/na\u{200B}me",
        "con/lint",
        "acme/nul",
        "acme/com1",
        "lpt9/app",
    ] {
        assert!(
            validate_canonical_plugin_id(bad, true).is_err(),
            "expected invalid plugin id '{bad}'"
        );
    }
}
