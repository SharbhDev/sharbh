use hmac::{Hmac, Mac};
use sha2::Sha256;
use srx_proto::{ClientHello, HandshakeAuth, Ready, ReconnectSecret, SocketPlane};
use srx_pty::{
    AgentState, AlacrittyBackendFactory, AlacrittyVtBackend, BoundedOscParser, ByteOffset,
    ComposerGuard, DualChannelStatus, EscapeGuard, FencedWriteOutcome, FencedWriteRequest,
    FlowControlState, GridSize, HIGH_WATER_BYTES, HOOK_SILENCE_FALLBACK_NS, HibernationState,
    IdempotencyKey, ImageStorageConfig, InlineImageProtocol, InlineImageStore, LOW_WATER_BYTES,
    MAX_OSC_PAYLOAD_BYTES, Osc8Verdict, Osc133Mark, OscEvent, ProtoVersion, PtyError, ReplayBuffer,
    SeqId, SessionId, ShellKind, StdinWaitSource, VtActorHandle, VtBackend, VtBackendFactory,
    build_stdin_wait_prompt, evaluate_fenced_write, generate_shell_init,
    negotiate_protocol_version, validate_osc8_link, verify_reconnect_handshake,
};

#[test]
fn pty01_replay_buffer_and_vt_actor_roundtrip() -> Result<(), Box<dyn std::error::Error>> {
    let mut replay = ReplayBuffer::new(64);
    replay.push(SeqId(1), b"one".to_vec());
    replay.push(SeqId(2), b"two".to_vec());
    replay.push(SeqId(3), b"three".to_vec());
    let missed = replay.replay_after(SeqId(1));
    assert_eq!(missed.len(), 2);
    assert_eq!(missed[0].0, SeqId(2));

    let actor = VtActorHandle::spawn(
        AlacrittyBackendFactory {
            session_cookie: [0xAB; 16],
            hmac_key: [0xCD; 32],
        },
        GridSize::default(),
    )?;
    let seq = actor.advance(b"hello sharbh\r\n".to_vec())?;
    assert_eq!(seq, SeqId(1));
    let snap = actor.snapshot()?;
    assert!(
        snap.visible_lines
            .iter()
            .any(|l| l.contains("hello sharbh"))
    );
    let _resized = actor.resize(GridSize {
        cols: 100,
        rows: 30,
        cell_width_px: 8,
        cell_height_px: 16,
    })?;
    Ok(())
}

#[test]
fn pty02_reconnect_hmac_rejects_same_uid_without_secret() -> Result<(), Box<dyn std::error::Error>>
{
    let secret = ReconnectSecret::from_bytes([0x11; 32]);
    let wrong = ReconnectSecret::from_bytes([0x22; 32]);
    let client_nonce = [0xAA; 32];
    let daemon_nonce = [0xBB; 32];
    let ver = ProtoVersion { major: 1, minor: 2 };
    let hello = ClientHello {
        min_ver: ver,
        max_ver: ver,
        plane: SocketPlane::Worker,
        client_nonce,
        client_caps: 1,
        auth: HandshakeAuth::ReconnectChallenge,
    };
    let good_mac = secret.compute_challenge_mac(&client_nonce, &daemon_nonce)?;
    let bad_mac = wrong.compute_challenge_mac(&client_nonce, &daemon_nonce)?;
    let good_ready = Ready {
        negotiated: ver,
        reconnect_mac: Some(good_mac),
    };
    let bad_ready = Ready {
        negotiated: ver,
        reconnect_mac: Some(bad_mac),
    };
    assert!(verify_reconnect_handshake(&secret, &hello, ver, &daemon_nonce, &good_ready).is_ok());
    assert!(matches!(
        verify_reconnect_handshake(&secret, &hello, ver, &daemon_nonce, &bad_ready),
        Err(PtyError::ReconnectAuthFailed)
    ));
    Ok(())
}

#[test]
fn pty03_protocol_version_skew_matrix() {
    let n = ProtoVersion { major: 1, minor: 2 };
    assert!(negotiate_protocol_version(n, ProtoVersion { major: 1, minor: 2 }).is_ok());
    assert!(negotiate_protocol_version(n, ProtoVersion { major: 1, minor: 1 }).is_ok());
    assert!(matches!(
        negotiate_protocol_version(n, ProtoVersion { major: 1, minor: 0 }),
        Err(PtyError::ProtocolSkewRejected { .. })
    ));
    assert!(matches!(
        negotiate_protocol_version(n, ProtoVersion { major: 2, minor: 2 }),
        Err(PtyError::ProtocolMajorMismatch { .. })
    ));
}

#[test]
fn pty05_pty22_fenced_write_and_password_prompt_redaction() {
    let req = FencedWriteRequest {
        session_id: SessionId([1; 16]),
        expected_fg_pgid: 42,
        expected_seq_id: SeqId(7),
        idempotency_key: IdempotencyKey([2; 16]),
        payload: b"ls\n".to_vec(),
    };
    assert_eq!(
        evaluate_fenced_write(&req, 42, SeqId(7), true, 0),
        FencedWriteOutcome::Written { bytes: 3 }
    );
    assert!(matches!(
        evaluate_fenced_write(&req, 99, SeqId(7), true, 0),
        FencedWriteOutcome::FenceMismatch { .. }
    ));
    assert_eq!(
        evaluate_fenced_write(&req, 42, SeqId(7), false, 0),
        FencedWriteOutcome::PasswordPromptActive
    );

    let prompt = build_stdin_wait_prompt(
        SessionId([1; 16]),
        SeqId(8),
        100,
        StdinWaitSource::PtyWaitChannel,
        "Password: super-secret-value",
        false,
        vec![],
    );
    assert!(prompt.prompt_excerpt.contains("REDACTED"));
}

#[test]
fn pty08_pty18_pty23_osc_bounds_auth_and_escape_guards() -> Result<(), Box<dyn std::error::Error>> {
    let cookie = [0x01u8; 16];
    let cookie_hex = "01010101010101010101010101010101";
    let key = [0x02u8; 32];
    let mut parser = BoundedOscParser::new(cookie, key);

    let huge = vec![b'A'; MAX_OSC_PAYLOAD_BYTES + 10];
    assert!(parser.parse_osc(&huge, SeqId(1), ByteOffset(0)).is_none());
    assert_eq!(parser.truncated_osc_count, 1);

    let ev133 = parser.parse_osc(b"133;D;0", SeqId(2), ByteOffset(10));
    assert!(matches!(
        ev133,
        Some(OscEvent::Prompt133 {
            mark: Osc133Mark::CommandFinished { exit_code: Some(0) },
            ..
        })
    ));

    let good7501 = format!("7501;{cookie_hex};waiting_input;confirm?");
    assert!(
        parser
            .parse_osc(good7501.as_bytes(), SeqId(3), ByteOffset(20))
            .is_some()
    );
    assert!(
        parser
            .parse_osc(
                b"7501;00000000000000000000000000000000;running",
                SeqId(4),
                ByteOffset(30)
            )
            .is_none()
    );
    assert_eq!(parser.dropped_unauth_7501, 1);

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key)?;
    mac.update(b"sess-123");
    let mac_hex = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let good7577 = format!("7577;sess-123;{mac_hex}");
    assert!(
        parser
            .parse_osc(good7577.as_bytes(), SeqId(5), ByteOffset(40))
            .is_some()
    );
    assert!(
        parser
            .parse_osc(
                b"7577;sess-123;0000000000000000000000000000000000000000000000000000000000000000",
                SeqId(6),
                ByteOffset(50)
            )
            .is_none()
    );
    assert_eq!(parser.dropped_unauth_7577, 1);

    let ev99 = parser.parse_osc(
        b"99;Build:token ghp_1234567890abcdefghij1234567890123456",
        SeqId(7),
        ByteOffset(60),
    );
    if let Some(OscEvent::Notification99 { body, .. }) = ev99 {
        assert!(!body.contains("ghp_1234567890"));
    } else {
        panic!("expected Notification99");
    }

    let mut guard = EscapeGuard::new(false);
    assert!(EscapeGuard::allow_kitty_transmission('d'));
    assert!(!EscapeGuard::allow_kitty_transmission('f'));
    assert!(!EscapeGuard::allow_kitty_transmission('t'));
    assert!(!EscapeGuard::allow_kitty_transmission('s'));
    assert!(!guard.allow_osc52("c;?"));
    assert!(!guard.allow_osc52("c;SGVsbG8="));
    assert!(EscapeGuard::is_blocked_query("\x1b[21t"));
    assert!(EscapeGuard::is_blocked_query("10;?"));
    assert!(guard.try_queue_da_dsr_reply(4096));
    assert!(!guard.try_queue_da_dsr_reply(1));
    guard.observe_fg_pgid(99);
    assert!(guard.try_queue_da_dsr_reply(1));

    assert!(matches!(
        validate_osc8_link("javascript:alert(1)", "click"),
        Osc8Verdict::Blocked(_)
    ));
    assert!(matches!(
        validate_osc8_link("https://evil.example/x", "https://good.example"),
        Osc8Verdict::NeedsConfirmHostMismatch { .. }
    ));
    assert!(matches!(
        validate_osc8_link("https://example.com/\u{202E}txt", "doc"),
        Osc8Verdict::Blocked(_)
    ));
    Ok(())
}

fn build_vt() -> Result<AlacrittyVtBackend, PtyError> {
    AlacrittyBackendFactory {
        session_cookie: [0xAB; 16],
        hmac_key: [0xCD; 32],
    }
    .build(GridSize::default())
}

#[test]
fn pty10_snapshot_skips_wide_char_spacers() -> Result<(), Box<dyn std::error::Error>> {
    let mut vt = build_vt()?;
    vt.advance("漢字 ok".as_bytes(), 64)?;
    let snap = vt.snapshot(SeqId(1), 1 << 20)?;
    assert_eq!(snap.visible_lines[0], "漢字 ok");

    let blob = vt.encode_handover(1 << 20)?;
    let mut restored = build_vt()?;
    restored.restore_handover(&blob)?;
    let restored_snap = restored.snapshot(SeqId(1), 1 << 20)?;
    assert_eq!(restored_snap.visible_lines, snap.visible_lines);
    assert_eq!(restored_snap.visible_lines[0], "漢字 ok");
    Ok(())
}

#[test]
fn pty10_handover_restores_cursor() -> Result<(), Box<dyn std::error::Error>> {
    let mut vt = build_vt()?;
    vt.advance(b"ab\r\ncd\x1b[1;2H", 64)?;
    let snap = vt.snapshot(SeqId(1), 1 << 20)?;
    assert_eq!((snap.cursor_row, snap.cursor_col), (0, 1));

    let blob = vt.encode_handover(1 << 20)?;
    let mut restored = build_vt()?;
    restored.restore_handover(&blob)?;
    let restored_snap = restored.snapshot(SeqId(1), 1 << 20)?;
    assert_eq!((restored_snap.cursor_row, restored_snap.cursor_col), (0, 1));
    assert_eq!(restored_snap.visible_lines, snap.visible_lines);
    assert_eq!(restored_snap.visible_lines[..2], ["ab", "cd"]);
    Ok(())
}

#[test]
fn pty14_shell_init_guards() {
    let zsh = generate_shell_init(ShellKind::Zsh);
    assert!(zsh.contains("SRX_SHELL_INTEGRATION") && zsh.contains("TMUX"));
    let bash = generate_shell_init(ShellKind::Bash);
    assert!(bash.contains("PROMPT_COMMAND") && bash.contains("ZELLIJ"));
    let fish = generate_shell_init(ShellKind::Fish);
    assert!(fish.contains("fish 4.0+"));
}

#[test]
fn pty16_inline_image_store_lru_eviction() -> Result<(), Box<dyn std::error::Error>> {
    let mut store = InlineImageStore::new(ImageStorageConfig {
        image_storage_limit_bytes: 100,
        allow_osc1337_fallback: true,
        evict_lru: true,
    });
    let _ = store.insert(InlineImageProtocol::KittyGraphics, vec![1u8; 60])?;
    let _ = store.insert(InlineImageProtocol::Iterm2Osc1337, vec![2u8; 60])?;
    assert_eq!(store.len(), 1);
    assert_eq!(store.evicted_count, 1);
    assert_eq!(store.total_bytes(), 60);
    Ok(())
}

#[test]
fn pty24_flow_control_dual_channel_composer_and_hibernation() {
    let mut flow = FlowControlState::default();
    assert!(flow.record_unread(HIGH_WATER_BYTES));
    assert!(flow.record_unread(LOW_WATER_BYTES + 1));
    assert!(!flow.record_unread(LOW_WATER_BYTES));

    let mut status = DualChannelStatus::new();
    status.record_osc7501(AgentState::WaitingInput);
    status.record_hook(AgentState::Running, 100);
    assert_eq!(status.effective(1000), AgentState::Running);
    assert_eq!(
        status.effective(100 + HOOK_SILENCE_FALLBACK_NS + 1),
        AgentState::WaitingInput
    );

    let cg = ComposerGuard {
        last_human_keystroke_ns: 0,
        prompt_empty: true,
        copy_mode_active: false,
    };
    assert!(!cg.can_inject(1_000_000_000));
    assert!(cg.can_inject(2_000_000_000));

    let mut hib = HibernationState::default();
    hib.hibernate(b"scrollback-data");
    assert!(hib.hibernated);
    assert_eq!(hib.wake(), b"scrollback-data");
    assert!(!hib.hibernated);
}

#[test]
fn osc8_userinfo_osc52_query_and_unterminated_stream_rejected() {
    assert!(matches!(
        validate_osc8_link(
            "https://trusted.com:443@evil.com/path",
            "https://trusted.com"
        ),
        Osc8Verdict::Blocked(_)
    ));
    assert!(!EscapeGuard::new(true).allow_osc52("c;? \r"));

    let mut parser = BoundedOscParser::new([0x01; 16], [0x02; 32]);
    let events = parser.scan_stream(b"\x1b]133;A", SeqId(1), ByteOffset(0));
    assert!(events.is_empty());
}

#[test]
fn pty_osc_images_and_server_hardening_guards() -> Result<(), Box<dyn std::error::Error>> {
    use srx_proto::{ClientHello, HandshakeAuth, Ready, ReconnectSecret, SocketPlane};
    use srx_pty::{
        AttachSessionRequest, FencedWriteRequest, IdempotencyKey, OscEvent, PtyError,
        PtyGroupState, WorkspaceGroupId, verify_reconnect_handshake,
    };

    // OSC 8: block remote file:// hosts, empty http hosts, LRM/RLM, Unicode space, and userinfo label spoof.
    assert!(matches!(
        validate_osc8_link("file://attacker.example/share", "local"),
        Osc8Verdict::Blocked("remote_file_host")
    ));
    assert!(matches!(
        validate_osc8_link("https:///empty", "ok"),
        Osc8Verdict::Blocked("unsafe_uri")
    ));
    assert!(matches!(
        validate_osc8_link("https://example.com/\u{200F}a", "ok"),
        Osc8Verdict::Blocked("bidi_control_character")
    ));
    assert!(matches!(
        validate_osc8_link("https://example.com/\u{00A0}a", "ok"),
        Osc8Verdict::Blocked("unsafe_uri")
    ));
    assert!(matches!(
        validate_osc8_link("https://evil.example/x", "https://user@good.example"),
        Osc8Verdict::NeedsConfirmHostMismatch { .. }
    ));

    // EscapeGuard blocks C1 CSI 21t, CSI 20t, C1 DCS, and multi-param OSC 10/11/12 queries.
    assert!(EscapeGuard::is_blocked_query("\u{009B}21t"));
    assert!(EscapeGuard::is_blocked_query("\x1b[20t"));
    assert!(EscapeGuard::is_blocked_query("10;white;?"));

    // BoundedOscParser strips controls/BiDi from OSC 99 and OSC 7501, rejects invalid OSC 7577 resume_id.
    let cookie = [0x11u8; 16];
    let hmac_key = [0x22u8; 32];
    let mut parser = BoundedOscParser::new(cookie, hmac_key);
    let ev99 = parser
        .parse_osc(
            "99;Hi\u{202E}\x07:body\u{200F}ok".as_bytes(),
            SeqId(2),
            ByteOffset(0),
        )
        .ok_or("expected osc99")?;
    assert!(matches!(
        ev99,
        OscEvent::Notification99 { ref title, ref body, .. }
        if !title.contains('\u{202E}') && !title.contains('\x07') && !body.contains('\u{200F}')
    ));
    let cookie_hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
    let ev7501 = parser
        .parse_osc(
            format!("7501;{cookie_hex};running;hi\u{202E}\x07ok").as_bytes(),
            SeqId(3),
            ByteOffset(0),
        )
        .ok_or("expected osc7501")?;
    assert!(matches!(
        ev7501,
        OscEvent::Status7501 { detail: Some(ref d), .. }
        if !d.contains('\u{202E}') && !d.contains('\x07')
    ));
    let ev7577 = parser.parse_osc(
        format!("7577;bad\nid;{}", "00".repeat(32)).as_bytes(),
        SeqId(4),
        ByteOffset(0),
    );
    assert!(ev7577.is_none());
    assert_eq!(parser.dropped_unauth_7577, 1);

    // InlineImageStore rejects empty images and enforces MAX_STORED_IMAGES entry cap.
    let mut store = InlineImageStore::new(ImageStorageConfig {
        image_storage_limit_bytes: 1_000_000,
        allow_osc1337_fallback: false,
        evict_lru: true,
    });
    assert_eq!(
        store.insert(InlineImageProtocol::KittyGraphics, Vec::new()),
        Err("empty_image")
    );
    for _ in 0..1_025usize {
        let _ = store.insert(InlineImageProtocol::KittyGraphics, vec![1u8])?;
    }
    assert_eq!(store.len(), 1_024);
    assert_eq!(store.evicted_count, 1);

    // PtyGroupState rejects operations after kill_group(); verify_reconnect_handshake rejects zero nonces.
    let secret = ReconnectSecret::from_bytes([0x55; 32]);
    let mut group = PtyGroupState::new(WorkspaceGroupId([1; 16]), "pty.sock", secret);
    let _ = group.kill_group();
    assert!(group.is_shutdown_requested());
    assert!(
        group
            .attach_session(AttachSessionRequest {
                session_id: SessionId([2; 16]),
                cols: 80,
                rows: 24,
            })
            .is_err()
    );
    assert!(
        group
            .fenced_write(FencedWriteRequest {
                session_id: SessionId([2; 16]),
                idempotency_key: IdempotencyKey([3; 16]),
                expected_fg_pgid: 0,
                expected_seq_id: SeqId(0),
                payload: b"ls\n".to_vec(),
            })
            .is_err()
    );

    let hello_zero = ClientHello {
        min_ver: ProtoVersion::CURRENT,
        max_ver: ProtoVersion::CURRENT,
        plane: SocketPlane::Client,
        client_nonce: [0u8; 32],
        client_caps: 0,
        auth: HandshakeAuth::ReconnectChallenge,
    };
    let ready = Ready {
        negotiated: ProtoVersion::CURRENT,
        reconnect_mac: Some([0x11; 32]),
    };
    assert!(matches!(
        verify_reconnect_handshake(
            &ReconnectSecret::from_bytes([0x55; 32]),
            &hello_zero,
            ProtoVersion::CURRENT,
            &[0x33; 32],
            &ready,
        ),
        Err(PtyError::ReconnectAuthFailed)
    ));
    let hello_ok = ClientHello {
        client_nonce: [0x44; 32],
        ..hello_zero
    };
    assert!(matches!(
        verify_reconnect_handshake(
            &ReconnectSecret::from_bytes([0x55; 32]),
            &hello_ok,
            ProtoVersion::CURRENT,
            &[0u8; 32],
            &ready,
        ),
        Err(PtyError::ReconnectAuthFailed)
    ));
    Ok(())
}
