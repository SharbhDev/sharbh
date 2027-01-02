use ed25519_dalek::{Signer, SigningKey};
use srx_policy::*;

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x42u8; 32])
}

fn base_ctx() -> PolicyContext {
    PolicyContext {
        session_id: SessionId([1u8; 16]),
        autonomy_mode: AutonomyMode::PairXp,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: false,
        action_consumes_tainted_input: false,
        target_is_pinned_llm_provider: false,
        source_trust_rank: TrustRank::OperatorSigned,
        action_risk: ActionRisk::LocalStateWrite,
        human_approved: false,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: true,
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

fn engine() -> CedarPolicyEngine {
    let key = signing_key().verifying_key().to_bytes();
    match CedarPolicyEngine::new(key) {
        Ok(e) => e,
        Err(err) => panic!("engine init failed: {err}"),
    }
}

fn make_receipt(scope: &str, digest: ContentDigest, expires_ns: i64) -> DeclassificationReceipt {
    let sk = signing_key();
    let mut receipt = DeclassificationReceipt {
        receipt_id: [9u8; 16],
        source_digest: digest,
        destination_scope: scope.into(),
        action_risk: ActionRisk::ExternalMutation,
        approved_by: "sarvex".into(),
        expires_ns,
        signature: [0u8; 64],
    };
    let msg = {
        use sha2::{Digest, Sha256};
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

#[test]
fn invariant_1_force_push_denied_for_non_human() {
    let eng = engine();
    for principal in ["Agent", "Worker", "Plugin", "Peer"] {
        let req = PolicyRequest {
            principal_type: principal.into(),
            principal_id: "p1".into(),
            action: "ForcePush".into(),
            resource_type: "Repo".into(),
            resource_id: "main".into(),
            context: base_ctx(),
        };
        let res = match eng.evaluate(&req, 10) {
            Ok(r) => r,
            Err(e) => panic!("eval failed: {e}"),
        };
        assert!(matches!(res.verdict, PolicyVerdict::Forbid { .. }));
    }
}

#[test]
fn invariant_2_dark_factory_tier3_requires_override() {
    let eng = engine();
    let mut ctx = base_ctx();
    ctx.autonomy_mode = AutonomyMode::DarkFactory;
    ctx.sandbox_tier = SandboxTier::Tier3WorktreeOnly;
    let req = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "ReadFile".into(),
        resource_type: "File".into(),
        resource_id: "src/lib.rs".into(),
        context: ctx.clone(),
    };
    let denied = match eng.evaluate(&req, 10) {
        Ok(d) => d,
        Err(e) => panic!("eval failed: {e}"),
    };
    assert!(matches!(denied.verdict, PolicyVerdict::Forbid { .. }));
    let has_inv_2 = |d: &PolicyDecision| {
        d.determining_policy_ids
            .iter()
            .any(|id| id == "inv-2-dark-factory-tier3")
    };
    assert!(has_inv_2(&denied));

    ctx.has_verified_tier3_override = true;
    let req2 = PolicyRequest {
        context: ctx,
        ..req
    };
    let allowed = match eng.evaluate(&req2, 10) {
        Ok(d) => d,
        Err(e) => panic!("eval failed: {e}"),
    };
    // The override clears Invariant 2 only. The checkpoint `0F` release gate still refuses.
    assert!(!has_inv_2(&allowed));
    assert_eq!(
        allowed.verdict,
        PolicyVerdict::Forbid {
            rule_id: release::AUTONOMY_GATE_RULE_ID.to_owned()
        }
    );
}

#[test]
fn invariant_3c_protected_paths_and_v29_v30() {
    assert!(is_protected_path("AGENTS.md"));
    assert!(is_protected_path("plan/tasks/t-7k3m9p.md"));
    assert!(is_protected_path("PLAN/TASKS/t-7k3m9p.md"));
    assert!(is_protected_path("skills/demo/SKILL.md"));
    assert!(is_protected_path(".mcp.json"));
    assert!(is_protected_path("Cargo.toml"));
    assert!(is_protected_path("../escape"));
    assert!(!is_protected_path("src/main.rs"));

    let eng = engine();
    for (action, path) in [
        ("WriteFile", "AGENTS.md"),
        ("WriteFile", "DESIGN.md"),
        ("WriteFile", "sub/SKILL.md"),
        ("WriteFile", ".mcp.json"),
        ("MutatePlan", "plan/tasks/t-new.md"),
    ] {
        let mut ctx = base_ctx();
        ctx.action_consumes_tainted_input = true;
        ctx.expected_source_digest = Some(ContentDigest([0xAA; 32]));
        let req = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: action.into(),
            resource_type: "File".into(),
            resource_id: path.into(),
            context: ctx,
        };
        let dec = match eng.evaluate(&req, 10) {
            Ok(d) => d,
            Err(e) => panic!("eval failed: {e}"),
        };
        assert!(matches!(
            dec.verdict,
            PolicyVerdict::RequireDeclassification { .. }
        ));
    }
}

#[test]
fn invariant_3e_plan_dispatch_receipt_gates() {
    let eng = engine();
    let digest = ContentDigest([0x77; 32]);
    let scope = "plan/tasks/t-demo.md";

    // Non-human Agent dispatch always forbidden.
    let mut ctx = base_ctx();
    ctx.expected_source_digest = Some(digest);
    ctx.declassification = Some(make_receipt(scope, digest, 100));
    let agent_req = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "DispatchPlanTask".into(),
        resource_type: "File".into(),
        resource_id: scope.into(),
        context: ctx,
    };
    let agent_dec = match eng.evaluate(&agent_req, 10) {
        Ok(d) => d,
        Err(e) => panic!("eval failed: {e}"),
    };
    assert!(matches!(agent_dec.verdict, PolicyVerdict::Forbid { .. }));

    // Bare humanApproved without receipt fails closed.
    let mut user_ctx = base_ctx();
    user_ctx.human_approved = true;
    let bare_req = PolicyRequest {
        principal_type: "User".into(),
        principal_id: "sarvex".into(),
        action: "DispatchPlanTask".into(),
        resource_type: "File".into(),
        resource_id: scope.into(),
        context: user_ctx.clone(),
    };
    let bare_dec = match eng.evaluate(&bare_req, 10) {
        Ok(d) => d,
        Err(e) => panic!("eval failed: {e}"),
    };
    assert!(matches!(bare_dec.verdict, PolicyVerdict::Forbid { .. }));

    // Valid Ed25519 receipt permits human dispatch.
    user_ctx.expected_source_digest = Some(digest);
    user_ctx.declassification = Some(make_receipt(scope, digest, 100));
    let ok_req = PolicyRequest {
        context: user_ctx.clone(),
        ..bare_req.clone()
    };
    let ok_dec = match eng.evaluate(&ok_req, 10) {
        Ok(d) => d,
        Err(e) => panic!("eval failed: {e}"),
    };
    assert_eq!(ok_dec.verdict, PolicyVerdict::Permit);

    // Expired receipt fails closed with PolicyError::ReceiptExpired.
    assert_eq!(eng.evaluate(&ok_req, 200), Err(PolicyError::ReceiptExpired));

    // Tampered receipt signature fails closed.
    let mut bad_receipt = make_receipt(scope, digest, 100);
    bad_receipt.signature[0] ^= 0xFF;
    user_ctx.declassification = Some(bad_receipt);
    let bad_req = PolicyRequest {
        context: user_ctx,
        ..bare_req
    };
    assert_eq!(
        eng.evaluate(&bad_req, 10),
        Err(PolicyError::ReceiptInvalidSignature)
    );
}

#[test]
fn invariants_4_5_6_7_8_9() {
    let eng = engine();

    // Invariant 4: voice-only mutation denied.
    let mut ctx4 = base_ctx();
    ctx4.voice_confirmed = true;
    let req4 = PolicyRequest {
        principal_type: "User".into(),
        principal_id: "sarvex".into(),
        action: "MutatePlan".into(),
        resource_type: "File".into(),
        resource_id: "plan/tasks/t-1.md".into(),
        context: ctx4,
    };
    assert!(matches!(
        eng.evaluate(&req4, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { .. })
    ));

    // Invariant 5: @advice("require_approval") triggers RequireApproval.
    let mut ctx5 = base_ctx();
    ctx5.egress_tier = EgressTier::LanVpnMesh;
    let req5 = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "EgressHttp".into(),
        resource_type: "Endpoint".into(),
        resource_id: "api.example.com".into(),
        context: ctx5,
    };
    assert!(matches!(
        eng.evaluate(&req5, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::RequireApproval { .. })
    ));

    // Invariant 6: TvKiosk restricted to ReadWallboard.
    let mut ctx6 = base_ctx();
    ctx6.surface_kind = SurfaceKind::TvKiosk;
    let tv_bad = PolicyRequest {
        principal_type: "Peer".into(),
        principal_id: "tv1".into(),
        action: "WriteFile".into(),
        resource_type: "File".into(),
        resource_id: "src/lib.rs".into(),
        context: ctx6.clone(),
    };
    assert!(matches!(
        eng.evaluate(&tv_bad, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { .. })
    ));
    let tv_ok = PolicyRequest {
        action: "ReadWallboard".into(),
        ..tv_bad
    };
    assert_eq!(
        eng.evaluate(&tv_ok, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Permit)
    );

    // Invariant 7: revoked peer denied even for ReadWallboard.
    ctx6.peer_revoked = true;
    let tv_revoked = PolicyRequest {
        context: ctx6,
        ..tv_ok
    };
    assert!(matches!(
        eng.evaluate(&tv_revoked, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { .. })
    ));

    // Invariant 8: Peer DispatchPlanTask without biometric denied.
    let mut ctx8 = base_ctx();
    ctx8.surface_kind = SurfaceKind::Mobile;
    ctx8.hardware_biometric_verified = false;
    ctx8.expected_source_digest = Some(ContentDigest([1u8; 32]));
    ctx8.declassification = Some(make_receipt(
        "plan/tasks/t-1.md",
        ContentDigest([1u8; 32]),
        100,
    ));
    let peer_req = PolicyRequest {
        principal_type: "Peer".into(),
        principal_id: "mob1".into(),
        action: "DispatchPlanTask".into(),
        resource_type: "File".into(),
        resource_id: "plan/tasks/t-1.md".into(),
        context: ctx8,
    };
    assert!(matches!(
        eng.evaluate(&peer_req, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { .. })
    ));

    // Invariant 9: Plan and Explore modes block mutations.
    for mode in [AgentMode::Plan, AgentMode::Explore] {
        let mut ctx9 = base_ctx();
        ctx9.agent_mode = mode;
        for action in ["WriteFile", "MutatePlan", "DispatchPlanTask"] {
            let req9 = PolicyRequest {
                principal_type: "Agent".into(),
                principal_id: "a1".into(),
                action: action.into(),
                resource_type: "File".into(),
                resource_id: "src/lib.rs".into(),
                context: ctx9.clone(),
            };
            assert!(matches!(
                eng.evaluate(&req9, 10).map(|d| d.verdict),
                Ok(PolicyVerdict::Forbid { .. })
            ));
        }
    }
}

#[test]
fn secret_matcher_scans_and_redacts_in_linear_time() {
    let matcher = LinearSecretMatcher::new();
    assert_eq!(matcher.scan(b"ordinary source code"), ScrubStatus::Clean);
    let sample = "token=ghp_1234567890abcdef and key=sk-proj-xyz987";
    assert_eq!(
        matcher.scan(sample.as_bytes()),
        ScrubStatus::SecretFound { match_count: 2 }
    );
    let (redacted, count) = matcher.redact(sample);
    assert_eq!(count, 2);
    assert!(!redacted.contains("ghp_"));
    assert!(!redacted.contains("sk-proj-"));
    assert_eq!(redacted, "token=[REDACTED:SRX] and key=[REDACTED:SRX]");
}

#[test]
fn secret_matcher_avoids_mid_word_false_positives() {
    let matcher = LinearSecretMatcher::new();
    let benign = "task-dream disk-cache risk-tier EURASIA";
    assert_eq!(matcher.scan(benign.as_bytes()), ScrubStatus::Clean);
    let (redacted_benign, count_benign) = matcher.redact(benign);
    assert_eq!(redacted_benign, benign);
    assert_eq!(count_benign, 0);

    for (sample, expected) in [
        ("sk-123456", "[REDACTED:SRX]"),
        ("key=sk-proj-xyz", "key=[REDACTED:SRX]"),
        ("\"sk-ant-abc\"", "\"[REDACTED:SRX]\""),
        ("foo_sk-123", "foo_[REDACTED:SRX]"),
    ] {
        assert_eq!(
            matcher.scan(sample.as_bytes()),
            ScrubStatus::SecretFound { match_count: 1 },
            "expected secret match for {sample}"
        );
        let (out, cnt) = matcher.redact(sample);
        assert_eq!(cnt, 1, "expected 1 redaction for {sample}");
        assert_eq!(out, expected, "unexpected redaction for {sample}");
    }
}

fn make_receipt_with_risk(
    scope: &str,
    digest: ContentDigest,
    risk: ActionRisk,
    expires_ns: i64,
) -> DeclassificationReceipt {
    let sk = signing_key();
    let mut receipt = DeclassificationReceipt {
        receipt_id: [9u8; 16],
        source_digest: digest,
        destination_scope: scope.into(),
        action_risk: risk,
        approved_by: "sarvex".into(),
        expires_ns,
        signature: [0u8; 64],
    };
    let msg = {
        use sha2::{Digest, Sha256};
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

#[test]
fn airgap_egress_forbid_tainted_approval_unverified_peer_and_receipt_risk() {
    let eng = engine();

    // AirgapLocal forbids Agent outbound egress, secret injection, and plugin install without receipt.
    for (action, res_type, res_id) in [
        ("EgressHttp", "Endpoint", "api.example.com"),
        ("CallA2a", "Endpoint", "peer.example.com"),
        ("InjectSecret", "SecretSlot", "openai"),
        ("InstallPlugin", "Plugin", "demo-plugin"),
    ] {
        let req = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: action.into(),
            resource_type: res_type.into(),
            resource_id: res_id.into(),
            context: base_ctx(),
        };
        assert!(
            matches!(
                eng.evaluate(&req, 10).map(|d| d.verdict),
                Ok(PolicyVerdict::Forbid { .. })
            ),
            "expected Forbid for {action} in AirgapLocal"
        );
    }

    // AirgapLocal denies EgressHttp even with a valid DeclassificationReceipt.
    let digest = ContentDigest([0x55; 32]);
    let mut ctx_ok = base_ctx();
    ctx_ok.expected_source_digest = Some(digest);
    ctx_ok.declassification = Some(make_receipt("api.example.com", digest, 100));
    let req_ok = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "EgressHttp".into(),
        resource_type: "Endpoint".into(),
        resource_id: "api.example.com".into(),
        context: ctx_ok,
    };
    assert!(matches!(
        eng.evaluate(&req_ok, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { .. })
    ));

    // LanVpnMesh with tainted session (not consuming tainted input) still requires approval.
    let mut ctx_tainted = base_ctx();
    ctx_tainted.egress_tier = EgressTier::LanVpnMesh;
    ctx_tainted.tainted_by_untrusted_read = true;
    ctx_tainted.action_consumes_tainted_input = false;
    let req_tainted = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "EgressHttp".into(),
        resource_type: "Endpoint".into(),
        resource_id: "api.example.com".into(),
        context: ctx_tainted,
    };
    assert!(matches!(
        eng.evaluate(&req_tainted, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::RequireApproval { .. })
    ));

    // Unverified Peer is denied even for ReadWallboard.
    let mut ctx_unverified = base_ctx();
    ctx_unverified.surface_kind = SurfaceKind::TvKiosk;
    ctx_unverified.peer_verified = false;
    let req_unverified = PolicyRequest {
        principal_type: "Peer".into(),
        principal_id: "tv-unverified".into(),
        action: "ReadWallboard".into(),
        resource_type: "Repo".into(),
        resource_id: "main".into(),
        context: ctx_unverified,
    };
    assert!(matches!(
        eng.evaluate(&req_unverified, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { .. })
    ));

    // Low-risk receipt cannot authorize DestructiveOrPrivilege action.
    let mut ctx_low_risk = base_ctx();
    ctx_low_risk.action_risk = ActionRisk::DestructiveOrPrivilege;
    ctx_low_risk.expected_source_digest = Some(digest);
    ctx_low_risk.declassification = Some(make_receipt_with_risk(
        "plan/tasks/t-1.md",
        digest,
        ActionRisk::ReadOnly,
        100,
    ));
    let req_low_risk = PolicyRequest {
        principal_type: "User".into(),
        principal_id: "sarvex".into(),
        action: "DispatchPlanTask".into(),
        resource_type: "File".into(),
        resource_id: "plan/tasks/t-1.md".into(),
        context: ctx_low_risk,
    };
    assert_eq!(
        eng.evaluate(&req_low_risk, 10),
        Err(PolicyError::ReceiptScopeMismatch)
    );

    // Additional protected paths fail closed while src/plan/mod.rs stays unprotected.
    assert!(is_protected_path(".githooks/pre-commit"));
    assert!(is_protected_path(".agents/skills/demo/SKILL.md"));
    assert!(is_protected_path("sub/.git/config"));
    assert!(is_protected_path(".env"));
    assert!(is_protected_path(".env.local"));
    assert!(!is_protected_path("src/plan/mod.rs"));
}

#[test]
fn v_swm_01_plan_explore_inv_9b_tools_egress_and_secrets() {
    let eng = engine();

    for mode in [AgentMode::Plan, AgentMode::Explore] {
        // Planted fault 1: mutating CallMcp/InvokeTool/CallA2a denied even when pinned.
        for action in ["CallMcp", "InvokeTool", "CallA2a"] {
            for risk in [ActionRisk::LocalReversible, ActionRisk::LocalStateWrite] {
                let mut ctx = base_ctx();
                ctx.agent_mode = mode;
                ctx.action_risk = risk;
                ctx.pinned_allowlist_match = true;
                let req = PolicyRequest {
                    principal_type: "Agent".into(),
                    principal_id: "a1".into(),
                    action: action.into(),
                    resource_type: "Tool".into(),
                    resource_id: "srv:write".into(),
                    context: ctx,
                };
                let dec = eng.evaluate(&req, 10).unwrap_or_else(|e| panic!("{e}"));
                assert!(
                    matches!(dec.verdict, PolicyVerdict::Forbid { .. })
                        && dec
                            .determining_policy_ids
                            .iter()
                            .any(|id| id == "inv-9b-plan-explore-write-tools"),
                    "action={action} risk={risk:?} got {dec:?}"
                );
            }

            // Planted fault 2: unpinned read-only CallMcp/InvokeTool/CallA2a denied.
            let mut ctx_unpinned = base_ctx();
            ctx_unpinned.agent_mode = mode;
            ctx_unpinned.action_risk = ActionRisk::ReadOnly;
            ctx_unpinned.pinned_allowlist_match = false;
            ctx_unpinned.egress_tier = EgressTier::InternetRelay;
            let req_unpinned = PolicyRequest {
                principal_type: "Agent".into(),
                principal_id: "a1".into(),
                action: action.into(),
                resource_type: "Tool".into(),
                resource_id: "srv:unpinned".into(),
                context: ctx_unpinned,
            };
            let dec_unpinned = eng
                .evaluate(&req_unpinned, 10)
                .unwrap_or_else(|e| panic!("{e}"));
            assert!(
                matches!(dec_unpinned.verdict, PolicyVerdict::Forbid { .. })
                    && dec_unpinned
                        .determining_policy_ids
                        .iter()
                        .any(|id| id == "inv-9b-plan-explore-write-tools"),
                "unpinned action={action} got {dec_unpinned:?}"
            );
        }

        // Clean control 1: pinned read-only CallMcp permitted under InternetRelay.
        let mut ctx_ro = base_ctx();
        ctx_ro.agent_mode = mode;
        ctx_ro.egress_tier = EgressTier::InternetRelay;
        ctx_ro.action_risk = ActionRisk::ReadOnly;
        ctx_ro.pinned_allowlist_match = true;
        let req_ro = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: "CallMcp".into(),
            resource_type: "Tool".into(),
            resource_id: "srv:read".into(),
            context: ctx_ro,
        };
        assert_eq!(
            eng.evaluate(&req_ro, 10).map(|d| d.verdict),
            Ok(PolicyVerdict::Permit)
        );

        // Clean control 2: pinned remote LLM EgressHttp and InjectSecret allowed (advice only).
        for action in ["EgressHttp", "InjectSecret"] {
            let mut ctx_llm = base_ctx();
            ctx_llm.agent_mode = mode;
            ctx_llm.egress_tier = EgressTier::InternetRelay;
            ctx_llm.action_risk = ActionRisk::NetworkRead;
            ctx_llm.target_is_pinned_llm_provider = true;
            ctx_llm.pinned_allowlist_match = true;
            let req_llm = PolicyRequest {
                principal_type: "Agent".into(),
                principal_id: "a1".into(),
                action: action.into(),
                resource_type: "Endpoint".into(),
                resource_id: "llm-pinned".into(),
                context: ctx_llm,
            };
            let decision = eng.evaluate(&req_llm, 10).unwrap_or_else(|e| panic!("{e}"));
            assert!(decision.cedar_allow && !decision.cedar_forbid);
        }

        // Clean control 3: upfront human-approved Lane-C NetworkRead EgressHttp allowed.
        let mut ctx_lanec = base_ctx();
        ctx_lanec.agent_mode = mode;
        ctx_lanec.egress_tier = EgressTier::InternetRelay;
        ctx_lanec.action_risk = ActionRisk::NetworkRead;
        ctx_lanec.target_is_pinned_llm_provider = false;
        ctx_lanec.pinned_allowlist_match = true;
        ctx_lanec.human_approved = true;
        let req_lanec = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: "EgressHttp".into(),
            resource_type: "Endpoint".into(),
            resource_id: "https://example.org/rfc".into(),
            context: ctx_lanec,
        };
        let dec_lanec = eng
            .evaluate(&req_lanec, 10)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(dec_lanec.cedar_allow && !dec_lanec.cedar_forbid);

        // Planted fault 3a: unapproved non-LLM EgressHttp forbidden.
        let mut ctx_eg_deny = base_ctx();
        ctx_eg_deny.agent_mode = mode;
        ctx_eg_deny.egress_tier = EgressTier::InternetRelay;
        ctx_eg_deny.action_risk = ActionRisk::NetworkRead;
        ctx_eg_deny.target_is_pinned_llm_provider = false;
        ctx_eg_deny.pinned_allowlist_match = true;
        ctx_eg_deny.human_approved = false;
        let req_eg_deny = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: "EgressHttp".into(),
            resource_type: "Endpoint".into(),
            resource_id: "https://example.org/rfc".into(),
            context: ctx_eg_deny,
        };
        assert!(matches!(
            eng.evaluate(&req_eg_deny, 10).map(|d| d.verdict),
            Ok(PolicyVerdict::Forbid { rule_id }) if rule_id == "inv-9b-plan-explore-egress"
        ));

        // Planted fault 3b: ExternalMutation EgressHttp forbidden even if approved.
        let mut ctx_mut = base_ctx();
        ctx_mut.agent_mode = mode;
        ctx_mut.egress_tier = EgressTier::InternetRelay;
        ctx_mut.action_risk = ActionRisk::ExternalMutation;
        ctx_mut.pinned_allowlist_match = true;
        ctx_mut.human_approved = true;
        let req_mut = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: "EgressHttp".into(),
            resource_type: "Endpoint".into(),
            resource_id: "https://example.org/post".into(),
            context: ctx_mut,
        };
        assert!(matches!(
            eng.evaluate(&req_mut, 10).map(|d| d.verdict),
            Ok(PolicyVerdict::Forbid { rule_id }) if rule_id == "inv-9b-plan-explore-egress"
        ));

        // Planted fault 3c: non-LLM InjectSecret forbidden even when pinned and approved.
        let mut ctx_sec = base_ctx();
        ctx_sec.agent_mode = mode;
        ctx_sec.egress_tier = EgressTier::InternetRelay;
        ctx_sec.action_risk = ActionRisk::NetworkRead;
        ctx_sec.target_is_pinned_llm_provider = false;
        ctx_sec.pinned_allowlist_match = true;
        ctx_sec.human_approved = true;
        let req_sec = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: "InjectSecret".into(),
            resource_type: "SecretSlot".into(),
            resource_id: "gh-token".into(),
            context: ctx_sec,
        };
        assert!(matches!(
            eng.evaluate(&req_sec, 10).map(|d| d.verdict),
            Ok(PolicyVerdict::Forbid { rule_id }) if rule_id == "inv-9b-plan-explore-secret"
        ));
    }
}

#[test]
fn adr0010_pqc_actions_secret_wrapper_and_armor_prefixes() {
    let eng = engine();

    // Clean PqcKem, PqcSign, and Entropy actions permit.
    for action in ["PqcKem", "PqcSign", "Entropy"] {
        let req = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: action.into(),
            resource_type: "Tool".into(),
            resource_id: "pqc-leaf".into(),
            context: base_ctx(),
        };
        assert!(matches!(
            eng.evaluate(&req, 10).map(|d| d.verdict),
            Ok(PolicyVerdict::Permit)
        ));
    }

    // Tainted PqcKem and PqcSign forbid without approval or declassification.
    for action in ["PqcKem", "PqcSign"] {
        let mut ctx = base_ctx();
        ctx.action_consumes_tainted_input = true;
        let req = PolicyRequest {
            principal_type: "Agent".into(),
            principal_id: "a1".into(),
            action: action.into(),
            resource_type: "Tool".into(),
            resource_id: "pqc-leaf".into(),
            context: ctx,
        };
        assert!(matches!(
            eng.evaluate(&req, 10).map(|d| d.verdict),
            Ok(PolicyVerdict::Forbid { rule_id }) if rule_id == "inv-10-pqc-tainted-sign-or-kem"
        ));
    }

    // Voice-only PqcSign forbids without human approval.
    let mut voice_ctx = base_ctx();
    voice_ctx.voice_confirmed = true;
    voice_ctx.human_approved = false;
    let voice_req = PolicyRequest {
        principal_type: "Agent".into(),
        principal_id: "a1".into(),
        action: "PqcSign".into(),
        resource_type: "Tool".into(),
        resource_id: "pqc-leaf".into(),
        context: voice_ctx,
    };
    assert!(matches!(
        eng.evaluate(&voice_req, 10).map(|d| d.verdict),
        Ok(PolicyVerdict::Forbid { rule_id }) if rule_id == "inv-10a-pqc-voice-only-sign"
    ));

    // Opaque PolicySecretBytes supports ct_eq and redacts Debug output.
    let secret = PolicySecretBytes::from_bytes([0x42u8; 32]);
    assert!(secret.ct_eq(&[0x42u8; 32]));
    assert!(!secret.ct_eq(&[0x24u8; 32]));
    let dbg = format!("{secret:?}");
    assert!(!dbg.contains("66") && !dbg.contains("42"));
    assert!(dbg.contains("REDACTED"));

    // LinearSecretMatcher detects and redacts armored PQC key prefixes.
    let matcher = LinearSecretMatcher::new();
    for sample in ["SRX-PQC-SK1:abcd1234", "SRX-PQC-WRAP1:wxyz5678"] {
        assert!(matches!(
            matcher.scan(sample.as_bytes()),
            ScrubStatus::SecretFound { match_count: 1 }
        ));
        let (redacted, count) = matcher.redact(sample);
        assert_eq!(count, 1);
        assert_eq!(redacted, "[REDACTED:SRX]");
    }
}

fn extract_fenced_block(md: &str, lang: &str) -> String {
    let opener = format!("```{lang}");
    let mut found = false;
    let mut buf = Vec::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !found {
            if trimmed == opener {
                found = true;
            }
        } else if trimmed == "```" {
            return buf.join("\n");
        } else {
            buf.push(line);
        }
    }
    panic!("missing fenced code block '```{lang}' in design/pilot.md");
}

#[test]
fn pilot_kit_cedar_addon_validates_strictly_and_enforces_forbid_rules() {
    use cedar_policy::{
        Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request, Schema,
        ValidationMode, Validator,
    };
    use std::str::FromStr;

    let pilot_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../design/pilot.md");
    let md = std::fs::read_to_string(&pilot_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", pilot_path.display()));
    let addon_cedar = extract_fenced_block(&md, "cedar");

    let metas = inspect_cedar_policies(&addon_cedar)
        .unwrap_or_else(|e| panic!("inspect_cedar_policies failed: {e}"));
    assert_eq!(metas.len(), 2, "expected 2 forbid policies in pilot.md");
    assert!(metas.iter().all(|m| m.is_forbid));
    assert!(
        metas
            .iter()
            .any(|m| m.id == "org-forbid-force-push-non-human")
    );
    assert!(
        metas
            .iter()
            .any(|m| m.id == "org-forbid-unpinned-egress-http")
    );

    let (schema, _) = Schema::from_cedarschema_str(CEDAR_SCHEMA_SRC)
        .unwrap_or_else(|e| panic!("schema parse failed: {e}"));
    let combined = format!(
        "{CEDAR_BASELINE_POLICIES_SRC}\n{addon_cedar}\npermit (principal, action, resource);\n"
    );
    let policies =
        PolicySet::from_str(&combined).unwrap_or_else(|e| panic!("PolicySet parse failed: {e}"));
    let validation = Validator::new(schema.clone()).validate(&policies, ValidationMode::Strict);
    assert!(
        validation.validation_passed(),
        "combined pilot Cedar policies failed strict validation: {:?}",
        validation.validation_errors().collect::<Vec<_>>()
    );

    let make_ctx = |pinned: bool| {
        let json = serde_json::json!({
            "axes": {
                "autonomyMode": "Manual",
                "sandboxTier": "Tier1MicroVm",
                "egressTier": "InternetRelay"
            },
            "agentMode": "Build",
            "taintedByUntrustedRead": false,
            "actionConsumesTaintedInput": false,
            "sourceTrustRank": 4,
            "actionRisk": 1,
            "targetIsPinnedLlmProvider": false,
            "hasVerifiedTier3Override": false,
            "humanApproved": false,
            "hardwareBiometricVerified": false,
            "voiceConfirmed": false,
            "declassified": false,
            "protectedPath": false,
            "pinnedAllowlistMatch": pinned,
            "roomShared": false,
            "scrubbedClean": true,
            "crlState": "Fresh",
            "blobIsPublic": false,
            "blobPointerPath": false,
            "exportScanClass": "Clean",
            "laneAPinnedMatch": false,
            "orgMdmOverride": false,
            "proximityPosture": "Disabled",
            "meshIsLocalPrivate": false,
            "meshPrivateScope": "",
            "meshRuntimeClass": "Disabled",
            "meshAllowCompute": false,
            "meshAllowInfer": false,
            "donorSandboxTier": "Tier1MicroVm",
            "botProfileSlug": "",
            "targetBotProfileSlug": "",
            "botCrossProfileReceipt": false,
            "spaceId": "",
            "spaceMemberRole": "",
            "spaceMutation": false,
            "browserTier": "",
            "browserOriginAllowlisted": false,
            "browserTakeoverActive": false
        });
        let mut json = json;
        if let Some(map) = json.as_object_mut() {
            map.insert("reviewFrozen".to_owned(), serde_json::json!(false));
            map.insert("reviewSoakPassed".to_owned(), serde_json::json!(false));
            map.insert("reviewEvidenceBucket".to_owned(), serde_json::json!(""));
            map.insert("reviewGraphCompleteness".to_owned(), serde_json::json!(""));
            map.insert("reviewAutomergeOptIn".to_owned(), serde_json::json!(false));
            map.insert("contractSkewOk".to_owned(), serde_json::json!(false));
            map.insert(
                "contractRevertVerified".to_owned(),
                serde_json::json!(false),
            );
            map.insert("contractStage".to_owned(), serde_json::json!(""));
            map.insert(
                "contractHumanConfirmed".to_owned(),
                serde_json::json!(false),
            );
            map.insert("belowMinSemver".to_owned(), serde_json::json!(false));
            map.insert("updateChannel".to_owned(), serde_json::json!("stable"));
            map.insert("updateMirrorOrigin".to_owned(), serde_json::json!(""));
            map.insert("updateFromDir".to_owned(), serde_json::json!(false));
            map.insert("updateCohort".to_owned(), serde_json::json!("default"));
            map.insert("updateRolloutHeld".to_owned(), serde_json::json!(false));
            map.insert("updatePqcVerified".to_owned(), serde_json::json!(false));
            map.insert("updatePqcRequired".to_owned(), serde_json::json!(false));
            map.insert("reproTrustRank".to_owned(), serde_json::json!(-1));
            map.insert("reproHasHeapDump".to_owned(), serde_json::json!(false));
            map.insert("reproAirgapOnly".to_owned(), serde_json::json!(true));
            map.insert(
                "reproHasDeclassReceipt".to_owned(),
                serde_json::json!(false),
            );
            map.insert("envHostIsLoopback".to_owned(), serde_json::json!(false));
            map.insert("actorPlane".to_owned(), serde_json::json!(""));
            map.insert("sessionTainted".to_owned(), serde_json::json!(false));
            map.insert("isReadonlyPeer".to_owned(), serde_json::json!(false));
            map.insert(
                "decisionReversibility".to_owned(),
                serde_json::json!("HardToReverse"),
            );
            map.insert("scheduledGrantValid".to_owned(), serde_json::json!(false));
            map.insert("scheduledGrantRevoked".to_owned(), serde_json::json!(true));
            map.insert(
                "scheduledGrantBudgetOk".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "scheduledGrantAirgapSafe".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "twinEgressPolicy".to_owned(),
                serde_json::json!("AirgapLocal"),
            );
            map.insert("twinBackend".to_owned(), serde_json::json!("Mandrh"));
            map.insert(
                "twinDowngradeAttempted".to_owned(),
                serde_json::json!(false),
            );
            map.insert("twinActiveCount".to_owned(), serde_json::json!(0));
            map.insert("twinIsWorkerPlane".to_owned(), serde_json::json!(false));
            map.insert("twinIsReadonlyPeer".to_owned(), serde_json::json!(false));
            map.insert("twinMemoryMib".to_owned(), serde_json::json!(256));
            map.insert("speculateOptIn".to_owned(), serde_json::json!(false));
            map.insert(
                "speculatePowerAdmitted".to_owned(),
                serde_json::json!(false),
            );
            map.insert("speculateScopeFrozen".to_owned(), serde_json::json!(false));
            map.insert(
                "speculatePlanDigestSigned".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "speculateProjectedCloudSpendMicroUsd".to_owned(),
                serde_json::json!(0),
            );
            map.insert(
                "speculateCapCloudSpendMicroUsd".to_owned(),
                serde_json::json!(0),
            );
            map.insert("checkerOp".to_owned(), serde_json::json!(""));
            map.insert(
                "checkerHasApprovalReceipt".to_owned(),
                serde_json::json!(false),
            );
            map.insert("checkerSourceTrustRank".to_owned(), serde_json::json!(0));
            map.insert("checkerSessionTainted".to_owned(), serde_json::json!(false));
            map.insert(
                "checkerHasLivenessReceipt".to_owned(),
                serde_json::json!(false),
            );
            map.insert("envelopeRevoked".to_owned(), serde_json::json!(false));
            map.insert("envelopeExpired".to_owned(), serde_json::json!(false));
            map.insert(
                "envelopeBudgetExhausted".to_owned(),
                serde_json::json!(false),
            );
            map.insert("envelopeScopeFrozen".to_owned(), serde_json::json!(false));
            map.insert(
                "envelopeOverlayTightenOnly".to_owned(),
                serde_json::json!(false),
            );
            map.insert("envelopeCustomOverlay".to_owned(), serde_json::json!(false));
            map.insert(
                "envelopeHasRatifyReceipt".to_owned(),
                serde_json::json!(false),
            );
            map.insert("envelopeTargetAction".to_owned(), serde_json::json!(""));
            map.insert("envelopeA2aNextState".to_owned(), serde_json::json!(""));
            map.insert(
                "evolutionSourceMinTrustRank".to_owned(),
                serde_json::json!(0),
            );
            map.insert("evolutionCanaryPass".to_owned(), serde_json::json!(false));
            map.insert("evolutionEvalPass3DeltaBp".to_owned(), serde_json::json!(0));
            map.insert(
                "evolutionHasDeclassReceipt".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "evolutionRankerEmitsVerified".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "evolutionRankerReadsHoldout".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "evolutionHasCedarSmtProof".to_owned(),
                serde_json::json!(false),
            );
            map.insert(
                "evolutionZone01HashMatch".to_owned(),
                serde_json::json!(false),
            );
            map.insert("evolutionScopeFrozen".to_owned(), serde_json::json!(false));
            map.insert(
                "groundingSameWorkspace".to_owned(),
                serde_json::json!(false),
            );
            map.insert("groundingConditionKind".to_owned(), serde_json::json!(""));
            map.insert("groundingRestartOption".to_owned(), serde_json::json!(""));
        }
        Context::from_json_value(json, None).unwrap_or_else(|e| panic!("Context parse failed: {e}"))
    };

    let authorizer = Authorizer::new();
    let entities = Entities::empty();
    let agent =
        EntityUid::from_str("Srx::Agent::\"pilot\"").unwrap_or_else(|e| panic!("agent uid: {e}"));
    let force_push = EntityUid::from_str("Srx::Action::\"ForcePush\"")
        .unwrap_or_else(|e| panic!("action uid: {e}"));
    let egress_http = EntityUid::from_str("Srx::Action::\"EgressHttp\"")
        .unwrap_or_else(|e| panic!("action uid: {e}"));
    let repo =
        EntityUid::from_str("Srx::Repo::\"demo\"").unwrap_or_else(|e| panic!("repo uid: {e}"));
    let unpinned_ep = EntityUid::from_str("Srx::Endpoint::\"unpinned\"")
        .unwrap_or_else(|e| panic!("endpoint uid: {e}"));
    let pinned_ep = EntityUid::from_str("Srx::Endpoint::\"pinned\"")
        .unwrap_or_else(|e| panic!("endpoint uid: {e}"));

    let has_annotation = |resp: &cedar_policy::Response, expected_id: &str| {
        resp.diagnostics().reason().any(|pid| {
            policies
                .policy(pid)
                .and_then(|p| p.annotation("id"))
                .is_some_and(|val| val == expected_id)
        })
    };

    let req_fp = Request::new(
        agent.clone(),
        force_push,
        repo,
        make_ctx(true),
        Some(&schema),
    )
    .unwrap_or_else(|e| panic!("force_push request: {e}"));
    let resp_fp = authorizer.is_authorized(&req_fp, &policies, &entities);
    assert_eq!(resp_fp.decision(), Decision::Deny);
    assert!(has_annotation(&resp_fp, "org-forbid-force-push-non-human"));

    let req_unpinned = Request::new(
        agent.clone(),
        egress_http.clone(),
        unpinned_ep,
        make_ctx(false),
        Some(&schema),
    )
    .unwrap_or_else(|e| panic!("unpinned egress request: {e}"));
    let resp_unpinned = authorizer.is_authorized(&req_unpinned, &policies, &entities);
    assert_eq!(resp_unpinned.decision(), Decision::Deny);
    assert!(has_annotation(
        &resp_unpinned,
        "org-forbid-unpinned-egress-http"
    ));

    let req_pinned = Request::new(agent, egress_http, pinned_ep, make_ctx(true), Some(&schema))
        .unwrap_or_else(|e| panic!("pinned egress request: {e}"));
    let resp_pinned = authorizer.is_authorized(&req_pinned, &policies, &entities);
    assert!(!has_annotation(
        &resp_pinned,
        "org-forbid-unpinned-egress-http"
    ));
}

#[test]
fn start_task_environment_enforces_adr0044_invariants() {
    let eng = engine();
    let now_ns = 1_700_000_000_000_000_000_i64;

    let base_req = |tainted: bool, voice: bool, biometric: bool, mode: AgentMode, ptype: &str| {
        let mut context = base_ctx();
        context.agent_mode = mode;
        context.tainted_by_untrusted_read = tainted;
        context.action_consumes_tainted_input = tainted;
        context.source_trust_rank = if tainted {
            TrustRank::UntrustedExternal
        } else {
            TrustRank::OperatorSigned
        };
        context.hardware_biometric_verified = biometric;
        context.voice_confirmed = voice;
        context.pinned_allowlist_match = false;
        PolicyRequest {
            principal_type: ptype.to_owned(),
            principal_id: "p1".to_owned(),
            action: "StartTaskEnvironment".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: "dev-env".to_owned(),
            context,
        }
    };

    // Fail-closed: non-loopback under AirgapLocal denied by inv-env-1-airgap-loopback.
    let d_loop = eng
        .evaluate_start_task_environment(
            &base_req(false, false, false, AgentMode::Build, "Agent"),
            &TaskEnvPolicyContext::default(),
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval loopback default: {e}"));
    assert_eq!(
        d_loop.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-env-1-airgap-loopback".to_owned()
        }
    );

    // Clean loopback under AirgapLocal permitted.
    let d_ok = eng
        .evaluate_start_task_environment(
            &base_req(false, false, false, AgentMode::Build, "Agent"),
            &TaskEnvPolicyContext {
                env_host_is_loopback: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval loopback clean: {e}"));
    assert_eq!(d_ok.verdict, PolicyVerdict::Permit);

    // Tainted denied by inv-3b.
    let d_taint = eng
        .evaluate_start_task_environment(
            &base_req(true, false, false, AgentMode::Build, "Agent"),
            &TaskEnvPolicyContext {
                env_host_is_loopback: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval tainted: {e}"));
    assert_eq!(
        d_taint.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-3b-tainted-exec-or-install".to_owned()
        }
    );

    // Voice-only denied by inv-4.
    let d_voice = eng
        .evaluate_start_task_environment(
            &base_req(false, true, false, AgentMode::Build, "Agent"),
            &TaskEnvPolicyContext {
                env_host_is_loopback: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval voice: {e}"));
    assert_eq!(
        d_voice.verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-4-voice-only-mutation".to_owned()
        }
    );

    // Peer without biometric denied by inv-8.
    let d_peer = eng
        .evaluate_start_task_environment(
            &base_req(false, false, false, AgentMode::Build, "Peer"),
            &TaskEnvPolicyContext {
                env_host_is_loopback: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval peer: {e}"));
    assert!(
        d_peer
            .determining_policy_ids
            .iter()
            .any(|id| id == "inv-8-peer-biometric-required")
    );

    // Plan mode denied by inv-9.
    let d_plan = eng
        .evaluate_start_task_environment(
            &base_req(false, false, false, AgentMode::Plan, "Agent"),
            &TaskEnvPolicyContext {
                env_host_is_loopback: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval plan: {e}"));
    assert!(
        d_plan
            .determining_policy_ids
            .iter()
            .any(|id| id == "inv-9-plan-explore-readonly")
    );
}

#[test]
fn worktree_push_requires_user_approval_and_blocks_airgap() {
    let eng = engine();
    let now_ns = 1_700_000_000_000_000_000;
    let make_req = |principal_type: &str, human_approved: bool, egress_tier: EgressTier| {
        let mut context = base_ctx();
        context.egress_tier = egress_tier;
        context.human_approved = human_approved;
        context.action_risk = ActionRisk::ExternalMutation;
        PolicyRequest {
            principal_type: principal_type.to_owned(),
            principal_id: "actor-1".to_owned(),
            action: "WorktreePush".to_owned(),
            resource_type: "Repo".to_owned(),
            resource_id: "wt-1:origin".to_owned(),
            context,
        }
    };

    // Non-human Agent principal denied even with human_approved=true.
    let d_agent = eng
        .evaluate(&make_req("Agent", true, EgressTier::LanVpnMesh), now_ns)
        .unwrap_or_else(|e| panic!("eval agent: {e}"));
    assert!(matches!(d_agent.verdict, PolicyVerdict::Forbid { .. }));

    // Unapproved User denied.
    let d_unapproved = eng
        .evaluate(&make_req("User", false, EgressTier::LanVpnMesh), now_ns)
        .unwrap_or_else(|e| panic!("eval unapproved: {e}"));
    assert!(matches!(d_unapproved.verdict, PolicyVerdict::Forbid { .. }));

    // Approved User denied under AirgapLocal.
    let d_airgap = eng
        .evaluate(&make_req("User", true, EgressTier::AirgapLocal), now_ns)
        .unwrap_or_else(|e| panic!("eval airgap: {e}"));
    assert!(matches!(d_airgap.verdict, PolicyVerdict::Forbid { .. }));

    // Approved User permitted outside AirgapLocal.
    let d_ok = eng
        .evaluate(&make_req("User", true, EgressTier::LanVpnMesh), now_ns)
        .unwrap_or_else(|e| panic!("eval ok: {e}"));
    assert_eq!(d_ok.verdict, PolicyVerdict::Permit);
}

#[test]
fn update_release_forbids_unverified_pqc_when_required() {
    let eng = engine();
    let now_ns = 1_700_000_000_000_000_000;
    let mut context = base_ctx();
    context.egress_tier = EgressTier::AirgapLocal;
    let req = PolicyRequest {
        principal_type: "User".to_owned(),
        principal_id: "operator-1".to_owned(),
        action: "UpdateRelease".to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh-cli:stable".to_owned(),
        context,
    };

    let d_blocked = eng
        .evaluate_with_update_release(
            &req,
            &UpdateReleasePolicyContext {
                below_min_semver: false,
                update_channel: "stable".to_owned(),
                update_mirror_origin: String::new(),
                update_from_dir: true,
                update_cohort: "default".to_owned(),
                update_rollout_held: false,
                update_pqc_verified: false,
                update_pqc_required: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval blocked: {e}"));
    assert!(matches!(d_blocked.verdict, PolicyVerdict::Forbid { .. }));
    assert!(
        d_blocked
            .determining_policy_ids
            .iter()
            .any(|id| id == "inv-update-5-forbid-unverified-pqc")
    );

    let d_verified = eng
        .evaluate_with_update_release(
            &req,
            &UpdateReleasePolicyContext {
                below_min_semver: false,
                update_channel: "stable".to_owned(),
                update_mirror_origin: String::new(),
                update_from_dir: true,
                update_cohort: "default".to_owned(),
                update_rollout_held: false,
                update_pqc_verified: true,
                update_pqc_required: true,
            },
            now_ns,
        )
        .unwrap_or_else(|e| panic!("eval verified: {e}"));
    assert_eq!(d_verified.verdict, PolicyVerdict::Permit);
}
