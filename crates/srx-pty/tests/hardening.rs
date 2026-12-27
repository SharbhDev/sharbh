#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Hardening regression tests for `srx-pty` OSC guards, actor bounds, VT handover,
//! reconnect handshake validation, `PtyGroupState` IPC invariants, and CLI parsing.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use srx_proto::{ClientHello, HandshakeAuth, Ready, ReconnectSecret, RpcEnvelope, SocketPlane};
use srx_pty::{
    AgentState, AlacrittyBackendFactory, AttachSessionRequest, BoundedOscParser, ByteOffset,
    CMD_KILL_GROUP, CMD_LIST_MANIFESTS, ComposerGuard, DualChannelStatus, EscapeGuard,
    FencedWriteOutcome, FencedWriteRequest, GridSize, HibernationState, IdempotencyKey,
    MAX_HANDOVER_BLOB_BYTES, MAX_OSC_PAYLOAD_BYTES, MAX_VT_ADVANCE_BYTES, Osc8Verdict, Osc133Mark,
    OscEvent, ProtoVersion, PtyError, PtyGroupState, ReplayBuffer, ResizeSessionRequest, SeqId,
    SessionId, StdinWaitSource, VtActorHandle, VtBackend, VtBackendFactory, VtSnapshot,
    WorkspaceGroupId, build_stdin_wait_prompt, validate_osc8_link, verify_reconnect_handshake,
};
use std::process::Command;

#[test]
fn osc8_osc52_query_and_parser_hardening() -> Result<(), Box<dyn std::error::Error>> {
    // OSC 8: length cap on URI and visible label, local file:// allowed, Arabic letter mark blocked.
    let huge_label = "a".repeat(MAX_OSC_PAYLOAD_BYTES + 1);
    assert!(matches!(
        validate_osc8_link("https://example.com", &huge_label),
        Osc8Verdict::Blocked("uri_too_long")
    ));
    let huge_uri = format!("https://example.com/{}", "x".repeat(MAX_OSC_PAYLOAD_BYTES));
    assert!(matches!(
        validate_osc8_link(&huge_uri, "ok"),
        Osc8Verdict::Blocked("uri_too_long")
    ));
    assert_eq!(
        validate_osc8_link("file:///tmp/doc", "doc"),
        Osc8Verdict::Allow
    );
    assert_eq!(
        validate_osc8_link("file://localhost/tmp/doc", "doc"),
        Osc8Verdict::Allow
    );
    assert!(matches!(
        validate_osc8_link("https://example.com/\u{061C}x", "ok"),
        Osc8Verdict::Blocked("bidi_control_character")
    ));
    assert!(matches!(
        validate_osc8_link("https://evil.example/x", "https://good.example./"),
        Osc8Verdict::NeedsConfirmHostMismatch { .. }
    ));

    // OSC 52: strict target/base64/query/escape filtering.
    let guard = EscapeGuard::new(true);
    assert!(guard.allow_osc52("c;SGVsbG8="));
    assert!(guard.allow_osc52("c;"));
    assert!(!guard.allow_osc52("c;?=foo"));
    assert!(!guard.allow_osc52("c;?;extra"));
    assert!(!guard.allow_osc52("c;SGVs\x1b]0;pwn"));
    assert!(!guard.allow_osc52("x;SGVsbG8="));
    assert!(!guard.allow_osc52("no_semicolon"));

    // EscapeGuard query blocking extended to CSI 14/16/18/19t, OSC 13..19, and OSC 4 palette.
    assert!(EscapeGuard::is_blocked_query("\x1b[14t"));
    assert!(EscapeGuard::is_blocked_query("\x1b[16t"));
    assert!(EscapeGuard::is_blocked_query("\x1b[18t"));
    assert!(EscapeGuard::is_blocked_query("\x1b[19t"));
    assert!(EscapeGuard::is_blocked_query("\x1b]14;?"));
    assert!(EscapeGuard::is_blocked_query("4;0;?"));

    // All-zero cookie/key fail closed for OSC 7501 and OSC 7577.
    let mut zero_parser = BoundedOscParser::new([0u8; 16], [0u8; 32]);
    assert!(
        zero_parser
            .parse_osc(
                format!("7501;{};running", "00".repeat(16)).as_bytes(),
                SeqId(1),
                ByteOffset(0),
            )
            .is_none()
    );
    assert_eq!(zero_parser.dropped_unauth_7501, 1);

    let mut zero_mac = <Hmac<Sha256> as Mac>::new_from_slice(&[0u8; 32])?;
    zero_mac.update(b"sess-1");
    let zero_mac_hex: String = zero_mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        zero_parser
            .parse_osc(
                format!("7577;sess-1;{zero_mac_hex}").as_bytes(),
                SeqId(2),
                ByteOffset(0),
            )
            .is_none()
    );
    assert_eq!(zero_parser.dropped_unauth_7577, 1);

    // OSC 7577 rejects whitespace in resume_id.
    let mut parser = BoundedOscParser::new([0x11u8; 16], [0x22u8; 32]);
    assert!(
        parser
            .parse_osc(
                format!("7577;bad id;{}", "aa".repeat(32)).as_bytes(),
                SeqId(3),
                ByteOffset(0),
            )
            .is_none()
    );
    assert_eq!(parser.dropped_unauth_7577, 1);

    // OSC 7 allows file:/// and file://localhost/ and absolute paths, rejects traversal/remote/schemes.
    assert!(matches!(
        parser.parse_osc(b"7;file:///tmp/work", SeqId(4), ByteOffset(0)),
        Some(OscEvent::WorkingDir7 { .. })
    ));
    assert!(matches!(
        parser.parse_osc(b"7;file://localhost/tmp/work", SeqId(5), ByteOffset(0)),
        Some(OscEvent::WorkingDir7 { .. })
    ));
    assert!(matches!(
        parser.parse_osc(b"7;/tmp/work", SeqId(6), ByteOffset(0)),
        Some(OscEvent::WorkingDir7 { .. })
    ));
    assert!(
        parser
            .parse_osc(b"7;javascript:alert(1)", SeqId(7), ByteOffset(0))
            .is_none()
    );
    assert!(
        parser
            .parse_osc(b"7;file://evil.example/share", SeqId(8), ByteOffset(0))
            .is_none()
    );
    assert!(
        parser
            .parse_osc(b"7;file:///tmp/../etc", SeqId(9), ByteOffset(0))
            .is_none()
    );
    assert!(
        parser
            .parse_osc(b"7;/tmp/../etc", SeqId(10), ByteOffset(0))
            .is_none()
    );

    // Unterminated oversized OSC increments truncated_osc_count.
    let mut oversized_stream = b"\x1b]99;".to_vec();
    oversized_stream.extend(vec![b'A'; MAX_OSC_PAYLOAD_BYTES + 16]);
    let events = parser.scan_stream(&oversized_stream, SeqId(11), ByteOffset(0));
    assert!(events.is_empty());
    assert_eq!(parser.truncated_osc_count, 1);
    Ok(())
}

#[test]
fn actor_replay_hibernation_and_prompt_bounds() {
    // Negative clock skew cannot pin DualChannelStatus or bypass ComposerGuard.
    let mut status = DualChannelStatus::new();
    status.record_osc7501(AgentState::Idle);
    status.record_hook(AgentState::Running, 5_000);
    assert_eq!(status.effective(1_000), AgentState::Idle);

    let cg = ComposerGuard {
        last_human_keystroke_ns: 5_000_000_000,
        prompt_empty: true,
        copy_mode_active: false,
    };
    assert!(!cg.can_inject(1_000_000_000));

    // HibernationState retains only the trailing MAX_HANDOVER_BLOB_BYTES bytes.
    let mut hib = HibernationState::default();
    let mut raw = vec![0x11u8; MAX_HANDOVER_BLOB_BYTES];
    raw.extend_from_slice(&[0x22u8; 64]);
    hib.hibernate(&raw);
    assert_eq!(hib.archived_bytes, MAX_HANDOVER_BLOB_BYTES);
    let woken = hib.wake();
    assert_eq!(woken.len(), MAX_HANDOVER_BLOB_BYTES);
    assert_eq!(woken.last().copied(), Some(0x22));

    // ReplayBuffer ignores empty chunks and caps entry count at 4_096.
    let mut replay = ReplayBuffer::new(1024 * 1024);
    replay.push(SeqId(1), Vec::new());
    assert!(replay.replay_after(SeqId(0)).is_empty());
    for i in 1..=4_100u64 {
        replay.push(SeqId(i), vec![b'x']);
    }
    assert_eq!(replay.replay_after(SeqId(0)).len(), 4_096);

    // build_stdin_wait_prompt strips choices when !echo_enabled and caps/scrubs when echo_enabled.
    let hidden = build_stdin_wait_prompt(
        SessionId([1; 16]),
        SeqId(1),
        10,
        StdinWaitSource::PtyWaitChannel,
        "Password:",
        false,
        vec!["secret-choice".to_owned()],
    );
    assert!(hidden.suggested_choices.is_empty());

    let many_choices: Vec<String> = (0..20)
        .map(|i| format!("choice-{i}-ghp_1234567890abcdefghij1234567890123456"))
        .collect();
    let visible = build_stdin_wait_prompt(
        SessionId([1; 16]),
        SeqId(2),
        10,
        StdinWaitSource::Osc7501WaitingInput,
        &"z".repeat(2_048),
        true,
        many_choices,
    );
    assert_eq!(visible.prompt_excerpt.len(), 1_024);
    assert_eq!(visible.suggested_choices.len(), 16);
    assert!(
        visible
            .suggested_choices
            .iter()
            .all(|c| !c.contains("ghp_1234567890"))
    );
}

#[test]
fn vt_grid_handover_and_ipc_hardening() -> Result<(), Box<dyn std::error::Error>> {
    // VT factory rejects out-of-bounds grid dimensions.
    assert!(
        AlacrittyBackendFactory {
            session_cookie: [1; 16],
            hmac_key: [2; 32],
        }
        .build(GridSize {
            cols: 0,
            rows: 24,
            ..GridSize::default()
        })
        .is_err()
    );
    assert!(
        AlacrittyBackendFactory {
            session_cookie: [1; 16],
            hmac_key: [2; 32],
        }
        .build(GridSize {
            cols: 65_535,
            rows: 65_535,
            ..GridSize::default()
        })
        .is_err()
    );

    let mut vt = AlacrittyBackendFactory {
        session_cookie: [1; 16],
        hmac_key: [2; 32],
    }
    .build(GridSize::default())?;
    assert!(
        vt.resize(GridSize {
            cols: 513,
            rows: 24,
            ..GridSize::default()
        })
        .is_err()
    );

    // restore_handover rejects oversized grid, excess visible_lines, and control chars.
    let bad_grid_blob = postcard::to_allocvec(&VtSnapshot {
        seq_id: SeqId(1),
        size: GridSize {
            cols: 65_535,
            rows: 65_535,
            ..GridSize::default()
        },
        cursor_col: 0,
        cursor_row: 0,
        alt_screen: false,
        visible_lines: Vec::new(),
        truncated_before: None,
    })?;
    assert!(vt.restore_handover(&bad_grid_blob).is_err());

    let bad_lines_blob = postcard::to_allocvec(&VtSnapshot {
        seq_id: SeqId(1),
        size: GridSize {
            cols: 10,
            rows: 2,
            ..GridSize::default()
        },
        cursor_col: 0,
        cursor_row: 0,
        alt_screen: false,
        visible_lines: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        truncated_before: None,
    })?;
    assert!(vt.restore_handover(&bad_lines_blob).is_err());

    let bad_ctrl_blob = postcard::to_allocvec(&VtSnapshot {
        seq_id: SeqId(1),
        size: GridSize::default(),
        cursor_col: 0,
        cursor_row: 0,
        alt_screen: false,
        visible_lines: vec!["ok\x1b]52;c;?\x07".to_owned()],
        truncated_before: None,
    })?;
    assert!(vt.restore_handover(&bad_ctrl_blob).is_err());

    // VtActorHandle::advance rejects payloads > MAX_VT_ADVANCE_BYTES instead of truncating.
    let actor = VtActorHandle::spawn(
        AlacrittyBackendFactory {
            session_cookie: [1; 16],
            hmac_key: [2; 32],
        },
        GridSize::default(),
    )?;
    assert!(actor.advance(vec![b'a'; MAX_VT_ADVANCE_BYTES + 1]).is_err());
    drop(actor);

    // verify_reconnect_handshake rejects inverted min_ver > max_ver and mismatched ready.negotiated.
    let secret = ReconnectSecret::from_bytes([0x44; 32]);
    let v12 = ProtoVersion { major: 1, minor: 2 };
    let v13 = ProtoVersion { major: 1, minor: 3 };
    let mac = secret.compute_challenge_mac(&[0xAA; 32], &[0xBB; 32])?;
    let inverted_hello = ClientHello {
        min_ver: v13,
        max_ver: v12,
        plane: SocketPlane::Client,
        client_nonce: [0xAA; 32],
        client_caps: 0,
        auth: HandshakeAuth::ReconnectChallenge,
    };
    let ready_v12 = Ready {
        negotiated: v12,
        reconnect_mac: Some(mac),
    };
    assert!(matches!(
        verify_reconnect_handshake(&secret, &inverted_hello, v12, &[0xBB; 32], &ready_v12),
        Err(PtyError::ReconnectAuthFailed)
    ));
    let good_hello = ClientHello {
        min_ver: v12,
        max_ver: v12,
        ..inverted_hello
    };
    let wrong_ready = Ready {
        negotiated: v13,
        reconnect_mac: Some(mac),
    };
    assert!(matches!(
        verify_reconnect_handshake(&secret, &good_hello, v12, &[0xBB; 32], &wrong_ready),
        Err(PtyError::ReconnectAuthFailed)
    ));

    // PtyGroupState rejects zero session_id, >64 KiB fenced_write, idempotency mismatch, and non-empty body.
    let mut group = PtyGroupState::new(WorkspaceGroupId([1; 16]), "pty.sock", secret);
    assert!(
        group
            .attach_session(AttachSessionRequest {
                session_id: SessionId([0; 16]),
                cols: 80,
                rows: 24,
            })
            .is_err()
    );
    let sid = SessionId([7; 16]);
    let snap = group.attach_session(AttachSessionRequest {
        session_id: sid,
        cols: 80,
        rows: 24,
    })?;
    let oversized = group.fenced_write(FencedWriteRequest {
        session_id: sid,
        expected_fg_pgid: 0,
        expected_seq_id: snap.seq_id,
        idempotency_key: IdempotencyKey([1; 16]),
        payload: vec![b'x'; MAX_VT_ADVANCE_BYTES + 1],
    })?;
    assert_eq!(oversized, FencedWriteOutcome::BackpressureLimit);

    let key = IdempotencyKey([2; 16]);
    let written = group.fenced_write(FencedWriteRequest {
        session_id: sid,
        expected_fg_pgid: 0,
        expected_seq_id: snap.seq_id,
        idempotency_key: key,
        payload: b"hello\n".to_vec(),
    })?;
    assert_eq!(written, FencedWriteOutcome::Written { bytes: 6 });
    assert!(
        group
            .fenced_write(FencedWriteRequest {
                session_id: sid,
                expected_fg_pgid: 0,
                expected_seq_id: snap.seq_id,
                idempotency_key: key,
                payload: b"other\n".to_vec(),
            })
            .is_err()
    );
    assert!(
        group
            .dispatch_envelope(&RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: CMD_LIST_MANIFESTS,
                body_bytes: vec![1],
                ext_bytes: Vec::new(),
            })
            .is_err()
    );
    assert!(
        group
            .dispatch_envelope(&RpcEnvelope {
                proto_version: ProtoVersion::CURRENT,
                kind: CMD_KILL_GROUP,
                body_bytes: vec![1],
                ext_bytes: Vec::new(),
            })
            .is_err()
    );
    Ok(())
}

#[test]
fn cli_rejects_unknown_flags_and_invalid_group_id() -> Result<(), Box<dyn std::error::Error>> {
    let bin = env!("CARGO_BIN_EXE_srx-pty");
    let bad_flag = Command::new(bin).arg("--unknown-flag").output()?;
    assert!(!bad_flag.status.success());

    let bad_group = Command::new(bin)
        .args(["--group-id", "not-hex!"])
        .output()?;
    assert!(!bad_group.status.success());

    let extra_arg = Command::new(bin).args(["--self-test", "extra"]).output()?;
    assert!(!extra_arg.status.success());

    let esc_shell = Command::new(bin)
        .args(["--shell-init", "\x1b[31mbad"])
        .output()?;
    assert!(!esc_shell.status.success());
    assert!(!String::from_utf8_lossy(&esc_shell.stderr).contains('\x1b'));
    Ok(())
}

#[test]
fn deep_osc_c1_invisible_split_secret_vt_pixel_and_handshake_hardening()
-> Result<(), Box<dyn std::error::Error>> {
    // OSC 8: invisible chars, control chars in label, and file:// traversal/%2e%2e.
    for ch in ['\u{200B}', '\u{FEFF}', '\u{2028}'] {
        let uri_res = validate_osc8_link(&format!("https://example.com/{ch}a"), "ok");
        assert!(matches!(uri_res, Osc8Verdict::Blocked(_)), "ch={ch:?}");
        assert_eq!(
            validate_osc8_link("https://example.com/", &format!("ok{ch}label")),
            Osc8Verdict::Blocked("bidi_control_character")
        );
    }
    assert_eq!(
        validate_osc8_link("https://example.com/", "ok\x1b[31m"),
        Osc8Verdict::Blocked("unsafe_uri")
    );
    for bad_file in ["file:///tmp/../etc/passwd", "file:///tmp/%2e%2e/etc/passwd"] {
        assert_eq!(
            validate_osc8_link(bad_file, "doc"),
            Osc8Verdict::Blocked("unsafe_uri")
        );
    }

    // EscapeGuard: parameterized CSI t, XTVERSION, and OSC 52 read.
    for q in [
        "\x1b[14;2t",
        "\u{009B}21;0t",
        "\x1b[>0q",
        "\u{009B}>q",
        "\x1b]52;c;?",
        "\u{009B}14t\x1b[0m",
        "\x1b[0m\u{009B}18t\x1b[0m",
        "\u{009B}21;0t\x1b[?25h",
    ] {
        assert!(EscapeGuard::is_blocked_query(q), "expected blocked: {q:?}");
    }

    // BoundedOscParser: split secret in OSC 99, OSC 7 %2e/invisible, OSC 7577 invisible, C1 OSC.
    let mut parser = BoundedOscParser::new([0x11u8; 16], [0x22u8; 32]);
    let split_secret = "99;Alert:token ghp_\u{200B}1234567890abcdefghij1234567890123456";
    if let Some(OscEvent::Notification99 { body, .. }) =
        parser.parse_osc(split_secret.as_bytes(), SeqId(1), ByteOffset(0))
    {
        assert!(!body.contains("ghp_1234567890"));
        assert!(!body.contains('\u{200B}'));
    } else {
        panic!("expected Notification99");
    }
    assert!(
        parser
            .parse_osc(b"7;file:///tmp/%2e%2e/etc", SeqId(2), ByteOffset(0))
            .is_none()
    );
    assert!(
        parser
            .parse_osc("7;/tmp/a\u{200B}b".as_bytes(), SeqId(3), ByteOffset(0))
            .is_none()
    );
    assert!(
        parser
            .parse_osc(
                format!("7577;id\u{200B}1;{}", "aa".repeat(32)).as_bytes(),
                SeqId(4),
                ByteOffset(0),
            )
            .is_none()
    );
    let c1_stream = "\u{009D}133;A\u{009C}".as_bytes();
    let c1_events = parser.scan_stream(c1_stream, SeqId(5), ByteOffset(0));
    assert_eq!(c1_events.len(), 1);
    // A bare ESC, CAN, or SUB ends an unterminated OSC, as `vte` does, so the next OSC survives.
    for (abort, stream, offset) in [
        ("ESC", &b"\x1b]0;title\x1b[0m\x1b]133;A\x07"[..], 13),
        ("CAN", &b"\x1b]0;title\x18\x1b]133;A\x07"[..], 10),
        ("SUB", &b"\x1b]0;title\x1a\x1b]133;A\x07"[..], 10),
    ] {
        let events = parser.scan_stream(stream, SeqId(5), ByteOffset(0));
        assert_eq!(
            events,
            vec![OscEvent::Prompt133 {
                seq_id: SeqId(5),
                mark: Osc133Mark::PromptStart,
                command_offset: ByteOffset(offset),
            }],
            "{abort}: expected one PromptStart event"
        );
    }

    // build_stdin_wait_prompt strips invisible chars and catches split secrets.
    let prompt = build_stdin_wait_prompt(
        SessionId([2u8; 16]),
        SeqId(6),
        100,
        StdinWaitSource::Osc7501WaitingInput,
        "tok ghp_\u{200B}1234567890abcdefghij1234567890123456\u{202E}",
        true,
        vec!["ghp_\u{200B}1234567890abcdefghij1234567890123456".to_owned()],
    );
    assert!(!prompt.prompt_excerpt.contains('\u{202E}'));
    assert!(!prompt.prompt_excerpt.contains("ghp_1234567890"));
    assert!(!prompt.suggested_choices[0].contains("ghp_1234567890"));

    // VT: cell pixel bounds, advance cap, restore_handover invisible and line-len checks.
    assert!(
        AlacrittyBackendFactory {
            session_cookie: [1; 16],
            hmac_key: [2; 32],
        }
        .build(GridSize {
            cols: 80,
            rows: 24,
            cell_width_px: 257,
            cell_height_px: 16,
        })
        .is_err()
    );
    let mut vt = AlacrittyBackendFactory {
        session_cookie: [1; 16],
        hmac_key: [2; 32],
    }
    .build(GridSize::default())?;
    let big_input = vec![b'a'; MAX_VT_ADVANCE_BYTES + 128];
    let adv = vt.advance(&big_input, MAX_VT_ADVANCE_BYTES + 128)?;
    assert_eq!(adv.bytes_consumed, MAX_VT_ADVANCE_BYTES);

    let inv_blob = postcard::to_allocvec(&VtSnapshot {
        seq_id: SeqId(1),
        size: GridSize::default(),
        cursor_col: 0,
        cursor_row: 0,
        alt_screen: false,
        visible_lines: vec!["ok\u{202E}".to_owned()],
        truncated_before: None,
    })?;
    assert!(vt.restore_handover(&inv_blob).is_err());

    let wide_line_blob = postcard::to_allocvec(&VtSnapshot {
        seq_id: SeqId(1),
        size: GridSize {
            cols: 10,
            rows: 2,
            ..GridSize::default()
        },
        cursor_col: 0,
        cursor_row: 0,
        alt_screen: false,
        visible_lines: vec!["a".repeat(41)],
        truncated_before: None,
    })?;
    assert!(vt.restore_handover(&wide_line_blob).is_err());

    // verify_reconnect_handshake rejects all-zero reconnect_mac.
    let secret = ReconnectSecret::from_bytes([0x44; 32]);
    let v = ProtoVersion::CURRENT;
    let hello = ClientHello {
        min_ver: v,
        max_ver: v,
        plane: SocketPlane::Client,
        client_nonce: [0xAA; 32],
        client_caps: 0,
        auth: HandshakeAuth::ReconnectChallenge,
    };
    let zero_ready = Ready {
        negotiated: v,
        reconnect_mac: Some([0u8; 32]),
    };
    assert!(matches!(
        verify_reconnect_handshake(&secret, &hello, v, &[0xBB; 32], &zero_ready),
        Err(PtyError::ReconnectAuthFailed)
    ));

    // resize_session rejects cell_width_px > 256.
    let mut group = PtyGroupState::new(WorkspaceGroupId([1; 16]), "pty.sock", secret);
    let sid = SessionId([8; 16]);
    let _ = group.attach_session(AttachSessionRequest {
        session_id: sid,
        cols: 80,
        rows: 24,
    })?;
    assert!(
        group
            .resize_session(ResizeSessionRequest {
                session_id: sid,
                size: GridSize {
                    cols: 80,
                    rows: 24,
                    cell_width_px: 257,
                    cell_height_px: 16,
                },
            })
            .is_err()
    );

    #[cfg(unix)]
    {
        assert!(srx_pty::UnixPtyServer::bind("/tmp/pty\u{200B}.sock").is_err());
    }
    Ok(())
}
