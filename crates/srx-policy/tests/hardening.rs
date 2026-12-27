#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Security and operational hardening integration tests for `srx-policy`.

use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use srx_policy::*;

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x55u8; 32])
}

fn base_ctx() -> PolicyContext {
    PolicyContext {
        session_id: SessionId([2u8; 16]),
        autonomy_mode: AutonomyMode::DarkFactory,
        sandbox_tier: SandboxTier::Tier3WorktreeOnly,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode: AgentMode::Plan,
        tainted_by_untrusted_read: true,
        action_consumes_tainted_input: true,
        target_is_pinned_llm_provider: false,
        source_trust_rank: TrustRank::UntrustedExternal,
        action_risk: ActionRisk::ExternalMutation,
        human_approved: false,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: false,
        room_shared: false,
        scrubbed_clean: false,
        surface_kind: SurfaceKind::DesktopGui,
        peer_role: "Operator".into(),
        peer_verified: true,
        peer_revoked: false,
        target_url_scheme: None,
        target_url_host: None,
        target_url_path: None,
        expected_source_digest: None,
        declassification: None,
    }
}

fn sign_declass(
    sk: &SigningKey,
    scope: &str,
    digest: ContentDigest,
    approved_by: &str,
    expires_ns: i64,
) -> DeclassificationReceipt {
    let mut receipt = DeclassificationReceipt {
        receipt_id: [0x12u8; 16],
        source_digest: digest,
        destination_scope: scope.to_owned(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: approved_by.to_owned(),
        expires_ns,
        signature: [0u8; 64],
    };
    let msg = {
        let mut h = Sha256::new();
        h.update(b"srx.declass.v1");
        h.update(receipt.receipt_id);
        h.update(receipt.source_digest.0);
        h.update((receipt.destination_scope.len() as u64).to_le_bytes());
        h.update(receipt.destination_scope.as_bytes());
        h.update([receipt.action_risk as u8]);
        h.update((receipt.approved_by.len() as u64).to_le_bytes());
        h.update(receipt.approved_by.as_bytes());
        h.update(receipt.expires_ns.to_le_bytes());
        let d = h.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&d);
        out
    };
    receipt.signature = sk.sign(&msg).to_bytes();
    receipt
}

fn sign_override(
    sk: &SigningKey,
    session_id: SessionId,
    approved_by: &str,
    expires_ns: i64,
) -> SessionTierOverride {
    let mut ov = SessionTierOverride {
        override_id: [0x34u8; 16],
        session_id,
        approved_by: approved_by.to_owned(),
        expires_ns,
        signature: [0u8; 64],
    };
    let mut h = Sha256::new();
    h.update(b"srx.tier3_override.v1");
    h.update(ov.override_id);
    h.update(ov.session_id.0);
    h.update((ov.approved_by.len() as u64).to_le_bytes());
    h.update(ov.approved_by.as_bytes());
    h.update(ov.expires_ns.to_le_bytes());
    let d = h.finalize();
    let mut msg = [0u8; 32];
    msg.copy_from_slice(&d);
    ov.signature = sk.sign(&msg).to_bytes();
    ov
}

#[test]
fn receipt_verification_enforces_strict_ed25519_and_metadata_hygiene() {
    let sk = signing_key();
    let vk = sk.verifying_key().to_bytes();
    let digest = ContentDigest([0x77u8; 32]);
    let session = SessionId([0x88u8; 16]);

    let ok_d = sign_declass(&sk, "scope:repo", digest, "sarvex", 100);
    assert!(verify_declassification_receipt(&ok_d, &vk, &digest, "scope:repo", 10).is_ok());

    let bad_approver = sign_declass(&sk, "scope:repo", digest, "bad\nuser", 100);
    assert_eq!(
        verify_declassification_receipt(&bad_approver, &vk, &digest, "scope:repo", 10),
        Err(PolicyError::ReceiptScopeMismatch)
    );
    let empty_scope = sign_declass(&sk, "   ", digest, "sarvex", 100);
    assert_eq!(
        verify_declassification_receipt(&empty_scope, &vk, &digest, "   ", 10),
        Err(PolicyError::ReceiptScopeMismatch)
    );

    let ok_ov = sign_override(&sk, session, "sarvex", 100);
    assert!(verify_session_tier_override(&ok_ov, &vk, session, 10).is_ok());
    let bad_ov = sign_override(&sk, session, "", 100);
    assert_eq!(
        verify_session_tier_override(&bad_ov, &vk, session, 10),
        Err(PolicyError::ReceiptScopeMismatch)
    );

    // Small-order / all-zero Ed25519 signature & key must fail strict verification.
    let mut zero_sig = ok_d;
    zero_sig.signature = [0u8; 64];
    assert_eq!(
        verify_declassification_receipt(&zero_sig, &[0u8; 32], &digest, "scope:repo", 10),
        Err(PolicyError::ReceiptInvalidSignature)
    );
    assert_eq!(
        verify_session_tier_override(&ok_ov, &[0u8; 32], session, 10),
        Err(PolicyError::ReceiptInvalidSignature)
    );
}

#[test]
fn cedar_evaluate_returns_deterministic_forbid_rule_and_bounds_inspect() {
    let eng = CedarPolicyEngine::new(signing_key().verifying_key().to_bytes())
        .unwrap_or_else(|e| panic!("engine init: {e}"));

    let req = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "WriteFile".into(),
        resource_type: "File".into(),
        resource_id: "AGENTS.md".into(),
        context: base_ctx(),
    };
    let first = eng
        .evaluate(&req, 10)
        .unwrap_or_else(|e| panic!("eval 0: {e}"));
    assert!(matches!(first.verdict, PolicyVerdict::Forbid { .. }));
    for i in 1..32 {
        let next = eng
            .evaluate(&req, 10)
            .unwrap_or_else(|e| panic!("eval {i}: {e}"));
        assert_eq!(next.verdict, first.verdict);
    }

    let ctrl_req = PolicyRequest {
        resource_id: "src/ok\n.rs".into(),
        ..req
    };
    assert!(matches!(
        eng.evaluate(&ctrl_req, 10),
        Err(PolicyError::EntityParse(_))
    ));

    let huge_src = " ".repeat(MAX_CEDAR_POLICY_SOURCE_BYTES + 1);
    assert!(matches!(
        inspect_cedar_policies(&huge_src),
        Err(PolicyError::SchemaValidation(_))
    ));
}

#[test]
fn protected_paths_block_ntfs_trailing_dots_bidi_controls_and_gemini_creds() {
    let blocked = [
        "AGENTS.md.",
        "src/Cargo.toml ",
        " Cargo.toml",
        " .env",
        " .git/config",
        ".git./config",
        "src/\u{202E}ok.rs",
        "src/ok\n.rs",
        "GEMINI.md",
        ".gemini/settings.json",
        ".ssh/id_ed25519",
        ".gnupg/secring.gpg",
        ".aws/credentials",
        ".github/actions/run.yml",
        ".github/CODEOWNERS",
        ".netrc",
        ".pypirc",
    ];
    for p in blocked {
        assert!(is_protected_path(p), "expected protected path: {p:?}");
    }
    assert!(!is_protected_path("src/lib.rs"));
    assert!(!is_protected_path("docs/guide.md"));
    assert!(is_sensitive_search_path(" .env"));
    assert!(is_sensitive_search_path(".ssh/id_ed25519 "));
}

#[test]
fn secret_matcher_redacts_base64_tails_and_new_provider_prefixes() {
    let matcher = LinearSecretMatcher::new();
    let samples = [
        "SRX-PQC-SK1:abc+def/ghi==",
        "AIzaSyDummyKeyValue1234567890",
        "glpat-abcdef1234567890",
        "pypi-AgEIcHlwaS5vcmcCJDEyMzQ",
        "xoxr-12345-67890-abcdef",
        "whsec_abcdef0123456789",
    ];
    for sample in samples {
        let (redacted, count) = matcher.redact(sample);
        assert_eq!(count, 1, "expected 1 hit for {sample}");
        assert_eq!(
            redacted, "[REDACTED:SRX]",
            "leaked tail for {sample}: {redacted}"
        );
        let (again, count2) = matcher.redact(&redacted);
        assert_eq!(count2, 0);
        assert_eq!(again, redacted);
        assert_eq!(matcher.scan(redacted.as_bytes()), ScrubStatus::Clean);
    }
}

#[test]
fn deep_policy_invisible_paths_secrets_receipts_and_entities() {
    use srx_proto::ProtoVersion;

    // Protected paths block ZWSP/BOM evasion, NTFS ADS/drive prefixes, and repeated leading slashes.
    for p in [
        ".gi\u{200B}t/config",
        "AGE\u{200B}NTS.md",
        "Car\u{FEFF}go.toml",
        "AGENTS.md:$DATA",
        "Cargo.toml:stream",
        "C:/src/lib.rs",
        "///./.git/config",
    ] {
        assert!(is_protected_path(p), "expected protected path: {p:?}");
    }

    // Secret matcher catches both split-prefix and split-tail invisible-format obfuscation.
    let matcher = LinearSecretMatcher::new();
    for secret in [
        "gh\u{200B}p_1234567890abcdef",
        "ghp_\u{200B}1234567890abcdef",
        "sk-\u{FEFF}proj-1234567890abcdef",
    ] {
        assert!(
            matches!(
                matcher.scan(secret.as_bytes()),
                ScrubStatus::SecretFound { match_count: 1 }
            ),
            "expected scan hit for {secret:?}"
        );
        let (redacted, count) = matcher.redact(secret);
        assert_eq!(count, 1, "expected 1 redact hit for {secret:?}");
        assert_eq!(
            redacted, "[REDACTED:SRX]",
            "leaked tail for {secret:?}: {redacted}"
        );
        assert_eq!(matcher.scan(redacted.as_bytes()), ScrubStatus::Clean);
        let (again, count2) = matcher.redact(&redacted);
        assert_eq!(count2, 0);
        assert_eq!(again, redacted);
    }

    // Receipts reject BiDi/ZWSP and oversized (>512 byte) fields.
    let sk = signing_key();
    let vk = sk.verifying_key().to_bytes();
    let digest = ContentDigest([0x77u8; 32]);
    let session = SessionId([0x88u8; 16]);

    for bad_field in [
        "bad\u{202E}scope".to_owned(),
        "bad\u{200B}scope".to_owned(),
        "s".repeat(513),
    ] {
        let d = sign_declass(&sk, &bad_field, digest, "sarvex", 100);
        assert_eq!(
            verify_declassification_receipt(&d, &vk, &digest, &bad_field, 10),
            Err(PolicyError::ReceiptScopeMismatch)
        );
        let ov = sign_override(&sk, session, &bad_field, 100);
        assert_eq!(
            verify_session_tier_override(&ov, &vk, session, 10),
            Err(PolicyError::ReceiptScopeMismatch)
        );
    }

    // CedarPolicyEngine rejects BiDi/ZWSP in resource_id, principal_id, peer_role, and oversized id.
    let eng = CedarPolicyEngine::new(vk).unwrap_or_else(|e| panic!("engine init: {e}"));
    let base_req = PolicyRequest {
        principal_type: "Peer".into(),
        principal_id: "peer-1".into(),
        action: "ReadFile".into(),
        resource_type: "File".into(),
        resource_id: "src/lib.rs".into(),
        context: base_ctx(),
    };
    assert!(matches!(
        eng.evaluate(
            &PolicyRequest {
                resource_id: "src/lib\u{200B}.rs".into(),
                ..base_req.clone()
            },
            10
        ),
        Err(PolicyError::EntityParse(_))
    ));
    assert!(matches!(
        eng.evaluate(
            &PolicyRequest {
                principal_id: "peer\u{202E}1".into(),
                ..base_req.clone()
            },
            10
        ),
        Err(PolicyError::EntityParse(_))
    ));
    assert!(matches!(
        eng.evaluate(
            &PolicyRequest {
                resource_id: "a".repeat(2_049),
                ..base_req.clone()
            },
            10
        ),
        Err(PolicyError::EntityParse(_))
    ));
    let mut bad_role_ctx = base_ctx();
    bad_role_ctx.peer_role = "Operator\u{202E}".into();
    assert!(matches!(
        eng.evaluate(
            &PolicyRequest {
                context: bad_role_ctx,
                ..base_req
            },
            10
        ),
        Err(PolicyError::EntityParse(_))
    ));

    // validate_report_draft blocks ZWSP-split secrets in title and rendered_body.
    let bad_title = ReportDraft {
        schema_version: ProtoVersion::CURRENT,
        kind: ReportKind::Bug,
        surface: SurfaceKind::Cli,
        symptom_kind: Some(ReportSymptomKind::WrongResult),
        title: "leak gh\u{200B}p_1234567890abcdef".into(),
        rendered_body: "ok".into(),
        crate_scope: Some("srx-policy".into()),
        labels: vec!["bug".into()],
    };
    assert!(matches!(
        validate_report_draft(&bad_title, &matcher),
        Err(ReportPolicyError::SecretDetected { .. })
    ));
    let bad_body = ReportDraft {
        title: "clean title".into(),
        rendered_body: "trace: ghp_\u{200B}1234567890abcdef".into(),
        ..bad_title
    };
    assert!(matches!(
        validate_report_draft(&bad_body, &matcher),
        Err(ReportPolicyError::SecretDetected { .. })
    ));
}

#[test]
fn gate_requires_approval_for_destructive_or_privilege_risk() {
    let engine = CedarPolicyEngine::new([7u8; 32]).unwrap_or_else(|e| panic!("cedar init: {e}"));
    let gate = AgentPolicyGate::new(&engine);
    let mut input = AgentToolPolicyInput {
        session_id: SessionId([1u8; 16]),
        principal_id: "srx-agent".to_owned(),
        autonomy_mode: AutonomyMode::PairXp,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::InternetRelay,
        agent_mode: AgentMode::Build,
        surface_kind: SurfaceKind::Cli,
        tool_name: "deploy".to_owned(),
        server_id: None,
        resource_path: "src/lib.rs".to_owned(),
        pinned_allowlist_match: false,
        tainted_by_untrusted_read: false,
        source_trust_rank: TrustRank::OperatorSigned,
        expected_source_digest: None,
        declassification: None,
        ptc_readonly_only: false,
        multi_origin_taint: false,
        human_approved: false,
        action_risk_override: None,
    };

    // Every risk at or above ExternalMutation requires approval after a Cedar Permit.
    for risk in [
        ActionRisk::ExternalMutation,
        ActionRisk::DestructiveOrPrivilege,
    ] {
        input.action_risk_override = Some(risk);
        input.human_approved = false;
        let dec = gate
            .evaluate_tool(&input, 100)
            .unwrap_or_else(|e| panic!("{risk:?} unapproved: {e}"));
        assert!(
            matches!(
                dec.verdict,
                PolicyVerdict::RequireApproval { ref advice_reason }
                    if advice_reason == "ptc_external_mutation_non_reversible"
            ),
            "{risk:?} without approval must require approval, got {:?}",
            dec.verdict
        );

        input.human_approved = true;
        let dec = gate
            .evaluate_tool(&input, 100)
            .unwrap_or_else(|e| panic!("{risk:?} approved: {e}"));
        assert_eq!(dec.verdict, PolicyVerdict::Permit, "{risk:?} with approval");
    }
}
