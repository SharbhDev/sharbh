//! Integration tests for `srx-voice` (`FF-107`, `VOC-02/03/05/07`, `P-03`).

use srx_onnx::{OnnxModelKind, compute_sha256};
use srx_proto::{
    ActionRisk, ApprovalDecision, ApprovalReceipt, ContentDigest, EgressTier, HardwareSig, LeaseId,
    ResourceGrant, SessionId, Sha256Digest, VoiceVocab,
};
use srx_voice::{
    G2pBackend, HalfDuplexLeaseGuard, IDLE_MIC_CLOSE_NS, LoquiCompatibleG2p, OfflineKokoroPipeline,
    OfflineParakeetPipeline, PcmPreRollRing, SileroCompatibleVad, SttPipeline, TtsPipeline,
    VAD_FRAME_SAMPLES, VoiceActionVerdict, VoiceError, VoiceModelArtifact, VoiceModelManifest,
    VoiceState, VoiceTranscriptDraft, VoiceVadController, ensure_offline_audio_boundary,
    evaluate_voice_action_barrier, rerank_transcript_with_vocab, validate_weight_license,
    verify_voice_manifest,
};
use std::process::Command;

#[test]
fn weight_license_allowlist_and_manifest_sha256_pinning() {
    assert!(validate_weight_license("MIT", None).is_ok());
    assert!(validate_weight_license("Apache-2.0", None).is_ok());
    assert!(validate_weight_license("CC-BY-4.0", Some("NVIDIA Parakeet")).is_ok());
    assert!(matches!(
        validate_weight_license("CC-BY-4.0", None),
        Err(VoiceError::MissingAttribution)
    ));
    for banned in ["GPL-3.0", "AGPL-3.0", "LGPL-2.1", "MPL-2.0", "CC-BY-NC-4.0"] {
        assert!(matches!(
            validate_weight_license(banned, None),
            Err(VoiceError::DisallowedWeightLicense { .. })
        ));
    }

    let dir = std::env::temp_dir().join(format!("srx-voice-manifest-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
    }
    let payload = b"onnx-weights-fixture";
    std::fs::write(dir.join("model.onnx"), payload).unwrap_or_else(|e| panic!("write: {e}"));
    let manifest = VoiceModelManifest {
        model_kind: OnnxModelKind::SileroVad,
        license: "MIT".to_owned(),
        attribution: None,
        artifacts: vec![VoiceModelArtifact {
            rel_path: "model.onnx".to_owned(),
            expected_sha256: compute_sha256(payload),
        }],
    };
    assert!(verify_voice_manifest(&manifest, &dir, 0o700, None).is_ok());
    assert!(verify_voice_manifest(&manifest, &dir, 0o700, Some("/tmp/evil.so")).is_err());
    assert!(verify_voice_manifest(&manifest, &dir, 0o755, None).is_err());

    let mut bad = manifest;
    bad.artifacts[0].expected_sha256[0] ^= 0xFF;
    assert!(verify_voice_manifest(&bad, &dir, 0o700, None).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn airgap_audio_upload_blocked_and_vad_barge_in_idle_close() {
    assert!(ensure_offline_audio_boundary(EgressTier::AirgapLocal, None).is_ok());
    assert!(matches!(
        ensure_offline_audio_boundary(EgressTier::AirgapLocal, Some("https://evil.example/a")),
        Err(VoiceError::AirgapAudioUploadBlocked { .. })
    ));

    let mut ring = PcmPreRollRing::new(VAD_FRAME_SAMPLES * 2);
    let mut ctrl = VoiceVadController::new(SileroCompatibleVad::default());
    assert_eq!(ctrl.state(), VoiceState::VoiceOff);
    assert_eq!(ctrl.state().glyph_id(), "mic-off");

    ctrl.enter_standby(0);
    assert_eq!(ctrl.state().glyph_id(), "ear");
    assert!(ctrl.state().is_capturing());

    let loud = vec![1_500i16; VAD_FRAME_SAMPLES];
    let st1 = ctrl.process_frame(&loud, &mut ring, 100);
    assert_eq!(st1, VoiceState::VoiceWakingModel);
    assert_eq!(st1.glyph_id(), "loader-circle");

    let st2 = ctrl.process_frame(&loud, &mut ring, 200);
    assert_eq!(st2, VoiceState::VoiceMicLive);
    assert_eq!(st2.glyph_id(), "mic");

    let mut tts_out = vec![500i16; 32];
    assert!(ctrl.apply_barge_in_zero_fill(&mut tts_out));
    assert!(tts_out.iter().all(|&s| s == 0));

    let silent = vec![0i16; VAD_FRAME_SAMPLES];
    let closed = ctrl.process_frame(&silent, &mut ring, 200 + IDLE_MIC_CLOSE_NS);
    assert_eq!(closed, VoiceState::VoiceOff);
    assert!(ring.is_empty());
}

#[test]
fn zero_gpl_g2p_half_duplex_lease_and_action_risk_barrier() {
    let g2p = LoquiCompatibleG2p::new();
    assert!(!g2p.engine_name().contains("espeak"));
    let ph = g2p
        .phonemize("sharbh cargo test passed")
        .unwrap_or_else(|e| panic!("g2p: {e}"));
    assert!(ph.contains(&"SH".to_owned()));
    assert!(g2p.phonemize("bad\x07ctrl").is_err());

    let kokoro = OfflineKokoroPipeline::new();
    let audio = kokoro
        .synthesize_offline(&ph, &std::sync::atomic::AtomicBool::new(false))
        .unwrap_or_else(|e| panic!("kokoro: {e}"));
    assert!(!audio.is_empty());

    let mut ring = PcmPreRollRing::new(VAD_FRAME_SAMPLES);
    ring.push_frame(&[42i16; VAD_FRAME_SAMPLES]);
    let mut guard = HalfDuplexLeaseGuard::new();
    let grant = ResourceGrant {
        grant_id: LeaseId([1u8; 16]),
        owner_worker: "srx-voice".to_owned(),
        cpu_mb: 256,
        vram_mb: 1024,
        priority: 2,
        expires_ns: 500,
    };
    assert!(matches!(
        guard.acquire(grant.clone(), 850, 500),
        Err(VoiceError::LeaseExpired)
    ));
    guard
        .acquire(grant.clone(), 850, 100)
        .unwrap_or_else(|e| panic!("acquire: {e}"));
    assert!(matches!(
        guard.acquire(grant, 850, 100),
        Err(VoiceError::LeaseBusy)
    ));

    let stt = OfflineParakeetPipeline::new(Some("check srx proto".to_owned()));
    let vocab = VoiceVocab {
        terms: vec!["Sharbh".to_owned()],
        aliases: vec![("srx proto".to_owned(), "srx-proto".to_owned())],
        max_terms: 64,
    };
    let text = stt
        .transcribe_offline(&[10i16; 16], &vocab)
        .unwrap_or_else(|e| panic!("stt: {e}"));
    assert_eq!(text, "check srx-proto");

    let _ = guard.terminate_and_reclaim(&mut ring);
    assert!(ring.is_empty());
    assert!(guard.active_grant().is_none());

    // ActionRisk barrier & SpeakerId ban.
    let draft = VoiceTranscriptDraft::from_transcript(
        "git push --force".to_owned(),
        9_900,
        OnnxModelKind::ParakeetTdt06bInt8.model_id(),
    );
    assert!(!draft.human_approved);
    let digest = ContentDigest([0xAB; 32]);
    assert!(matches!(
        evaluate_voice_action_barrier(&draft, ActionRisk::ReadOnly, None, digest, 10, true),
        Err(VoiceError::SpeakerIdBanned)
    ));
    assert_eq!(
        evaluate_voice_action_barrier(&draft, ActionRisk::LocalStateWrite, None, digest, 10, false),
        Ok(VoiceActionVerdict::StageDraftOnly)
    );
    assert!(matches!(
        evaluate_voice_action_barrier(
            &draft,
            ActionRisk::ExternalMutation,
            None,
            digest,
            10,
            false
        ),
        Err(VoiceError::ApprovalReceiptRequired)
    ));
    let mut forged = draft.clone();
    forged.human_approved = true;
    assert!(matches!(
        evaluate_voice_action_barrier(&forged, ActionRisk::ReadOnly, None, digest, 10, false),
        Err(VoiceError::ApprovalReceiptRequired)
    ));
    let valid_receipt = ApprovalReceipt {
        receipt_id: [0x55; 16],
        host_node_id: [0u8; 32],
        device_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        request_id: [3u8; 16],
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        action_digest: digest,
        decision: ApprovalDecision::ApproveOnce,
        expires_ns: 100,
        signature: HardwareSig::Ed25519([0x11u8; 64]),
    };
    assert_eq!(
        evaluate_voice_action_barrier(
            &draft,
            ActionRisk::DestructiveOrPrivilege,
            Some(&valid_receipt),
            digest,
            10,
            false
        ),
        Ok(VoiceActionVerdict::ApprovedWithReceipt {
            receipt_id: [0x55; 16]
        })
    );
}

#[test]
fn srx_voice_cli_self_test_passes() {
    let out = Command::new(env!("CARGO_BIN_EXE_srx-voice"))
        .arg("--self-test")
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-voice: {e}"));
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("srx-voice self-test OK:"));
}

#[test]
fn voice_hardening_rejects_zero_sigs_normalized_dups_bad_grants_and_ctrl_vocab() {
    let draft = VoiceTranscriptDraft::from_transcript(
        "echo ok".to_owned(),
        9_000,
        OnnxModelKind::ParakeetTdt06bInt8.model_id(),
    );
    let digest = ContentDigest([0xCD; 32]);
    let base_receipt = ApprovalReceipt {
        receipt_id: [0x55; 16],
        host_node_id: [0u8; 32],
        device_id: [1u8; 16],
        session_id: SessionId([2u8; 16]),
        request_id: [3u8; 16],
        challenge_nonce: [4u8; 32],
        card_display_digest: Sha256Digest([5u8; 32]),
        action_digest: digest,
        decision: ApprovalDecision::ApproveOnce,
        expires_ns: 100,
        signature: HardwareSig::Ed25519([0x11; 64]),
    };

    // Zero expected action digest fails closed.
    assert!(matches!(
        evaluate_voice_action_barrier(
            &draft,
            ActionRisk::ExternalMutation,
            Some(&base_receipt),
            ContentDigest([0u8; 32]),
            10,
            false
        ),
        Err(VoiceError::ApprovalReceiptInvalid)
    ));

    // Zero Ed25519 sig, invalid ECDSA DER, zero nonce/card/device/request IDs fail closed.
    let mut bad_ed = base_receipt.clone();
    bad_ed.signature = HardwareSig::Ed25519([0u8; 64]);
    let mut bad_ecdsa_empty = base_receipt.clone();
    bad_ecdsa_empty.signature = HardwareSig::EcdsaP256Der(Vec::new());
    let mut bad_ecdsa_zero = base_receipt.clone();
    bad_ecdsa_zero.signature = HardwareSig::EcdsaP256Der(vec![0u8; 16]);
    let mut bad_nonce = base_receipt.clone();
    bad_nonce.challenge_nonce = [0u8; 32];
    let mut bad_card = base_receipt.clone();
    bad_card.card_display_digest = Sha256Digest([0u8; 32]);
    let mut bad_device = base_receipt.clone();
    bad_device.device_id = [0u8; 16];
    let mut bad_req = base_receipt.clone();
    bad_req.request_id = [0u8; 16];
    let mut bad_session_ttl = base_receipt.clone();
    bad_session_ttl.decision = ApprovalDecision::AllowForSession {
        grant_scope: "git:status".to_owned(),
        ttl_s: 0,
    };
    let mut bad_session_ctrl = base_receipt;
    bad_session_ctrl.decision = ApprovalDecision::AllowForSession {
        grant_scope: "git\x07status".to_owned(),
        ttl_s: 60,
    };
    for bad in [
        bad_ed,
        bad_ecdsa_empty,
        bad_ecdsa_zero,
        bad_nonce,
        bad_card,
        bad_device,
        bad_req,
        bad_session_ttl,
        bad_session_ctrl,
    ] {
        assert!(matches!(
            evaluate_voice_action_barrier(
                &draft,
                ActionRisk::ExternalMutation,
                Some(&bad),
                digest,
                10,
                false
            ),
            Err(VoiceError::ApprovalReceiptInvalid)
        ));
    }

    // Attribution control chars rejected.
    assert!(matches!(
        validate_weight_license("CC-BY-4.0", Some("bad\x1battr")),
        Err(VoiceError::InvalidInput { .. })
    ));

    // Normalized duplicate manifest paths and all-zero digests fail closed.
    let dir = std::env::temp_dir().join(format!("srx-voice-harden-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod: {e}"));
    }
    let payload = b"onnx-harden";
    std::fs::write(dir.join("model.onnx"), payload).unwrap_or_else(|e| panic!("write: {e}"));
    let sha = compute_sha256(payload);
    let dup_manifest = VoiceModelManifest {
        model_kind: OnnxModelKind::SileroVad,
        license: "MIT".to_owned(),
        attribution: None,
        artifacts: vec![
            VoiceModelArtifact {
                rel_path: "model.onnx".to_owned(),
                expected_sha256: sha,
            },
            VoiceModelArtifact {
                rel_path: "./model.onnx".to_owned(),
                expected_sha256: sha,
            },
        ],
    };
    assert!(matches!(
        verify_voice_manifest(&dup_manifest, &dir, 0o700, None),
        Err(VoiceError::InvalidInput { .. })
    ));
    let zero_manifest = VoiceModelManifest {
        model_kind: OnnxModelKind::SileroVad,
        license: "MIT".to_owned(),
        attribution: None,
        artifacts: vec![VoiceModelArtifact {
            rel_path: "model.onnx".to_owned(),
            expected_sha256: [0u8; 32],
        }],
    };
    assert!(matches!(
        verify_voice_manifest(&zero_manifest, &dir, 0o700, None),
        Err(VoiceError::InvalidInput { .. })
    ));
    let _ = std::fs::remove_dir_all(&dir);

    // Zero grant_id and empty owner_worker rejected.
    let mut guard = HalfDuplexLeaseGuard::new();
    let zero_grant = ResourceGrant {
        grant_id: LeaseId([0u8; 16]),
        owner_worker: "srx-voice".to_owned(),
        cpu_mb: 128,
        vram_mb: 1024,
        priority: 1,
        expires_ns: 500,
    };
    assert!(matches!(
        guard.acquire(zero_grant, 256, 10),
        Err(VoiceError::InvalidInput { .. })
    ));
    let empty_owner = ResourceGrant {
        grant_id: LeaseId([2u8; 16]),
        owner_worker: "   ".to_owned(),
        cpu_mb: 128,
        vram_mb: 1024,
        priority: 1,
        expires_ns: 500,
    };
    assert!(matches!(
        guard.acquire(empty_owner, 256, 10),
        Err(VoiceError::InvalidInput { .. })
    ));

    // Control-char aliases and terms are skipped during reranking.
    let stt = OfflineParakeetPipeline::new(Some("check sharp".to_owned()));
    let vocab = VoiceVocab {
        terms: vec!["bad\x1bterm".to_owned()],
        aliases: vec![("sharp".to_owned(), "evil\x07cmd".to_owned())],
        max_terms: 64,
    };
    let text = stt
        .transcribe_offline(&[1i16; 8], &vocab)
        .unwrap_or_else(|e| panic!("stt: {e}"));
    assert_eq!(text, "check sharp");
}

#[test]
fn vocab_aliases_replace_whole_words_only() {
    let vocab = VoiceVocab {
        terms: Vec::new(),
        aliases: vec![
            ("sharp".to_owned(), "Sharbh".to_owned()),
            ("srx proto".to_owned(), "srx-proto".to_owned()),
        ],
        max_terms: 64,
    };
    let cases = [
        ("sharpen the knife", "sharpen the knife"),
        ("check sharp", "check Sharbh"),
        ("sharp, then", "Sharbh, then"),
        ("Sharp", "Sharbh"),
        ("check srx proto now", "check srx-proto now"),
        ("ésharp", "ésharp"),
        ("sharpé", "sharpé"),
        ("unsharp", "unsharp"),
    ];
    for (raw, want) in cases {
        assert_eq!(
            rerank_transcript_with_vocab(raw, &vocab),
            want,
            "input {raw:?}"
        );
    }
}
