//! Cedar invariant tests for grounding inspection, human restarts, and `ToolWhy` non-authority (`design/grounding.md`).

use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CEDAR_BASELINE_POLICIES_SRC, CEDAR_SCHEMA_SRC,
    CedarPolicyEngine, EgressTier, GroundingPolicyContext, PolicyContext, PolicyRequest,
    PolicyVerdict, SandboxTier, SessionId, SurfaceKind, TrustRank,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const NOW_NS: i64 = 1_766_318_400_000_000_000;

fn make_req(
    principal_type: &str,
    action: &str,
    surface_kind: SurfaceKind,
    peer_role: &str,
    peer_verified: bool,
    peer_revoked: bool,
) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: "actor-1".to_owned(),
        action: action.to_owned(),
        resource_type: "Repo".to_owned(),
        resource_id: "sharbh".to_owned(),
        context: PolicyContext {
            session_id: SessionId([0x42; 16]),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::LanVpnMesh,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: TrustRank::OperatorSigned,
            action_risk: ActionRisk::LocalReversible,
            human_approved: true,
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: true,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind,
            peer_role: peer_role.to_owned(),
            peer_verified,
            peer_revoked,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    }
}

#[test]
fn inv_grounding_1_enforces_same_workspace_and_blocks_plugins_and_bad_peers() -> TestResult {
    let engine = CedarPolicyEngine::new([0x31; 32])?;
    let same_ws = GroundingPolicyContext {
        same_workspace: true,
        condition_kind: String::new(),
        restart_option: String::new(),
    };
    let cross_ws = GroundingPolicyContext::neutral();

    for principal in ["User", "Agent", "Worker"] {
        let req = make_req(
            principal,
            "InspectAgent",
            SurfaceKind::Cli,
            "Operator",
            true,
            false,
        );
        assert_eq!(
            engine
                .evaluate_with_grounding_attrs(&req, &same_ws, NOW_NS)?
                .verdict,
            PolicyVerdict::Permit
        );
        assert_eq!(
            engine
                .evaluate_with_grounding_attrs(&req, &cross_ws, NOW_NS)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-grounding-1-inspect-workspace-scope".to_owned(),
            }
        );
    }

    let verified_peer = make_req(
        "Peer",
        "InspectAgent",
        SurfaceKind::DesktopGui,
        "Operator",
        true,
        false,
    );
    assert_eq!(
        engine
            .evaluate_with_grounding_attrs(&verified_peer, &same_ws, NOW_NS)?
            .verdict,
        PolicyVerdict::Permit
    );

    let plugin_req = make_req(
        "Plugin",
        "InspectAgent",
        SurfaceKind::Cli,
        "Operator",
        true,
        false,
    );
    assert_eq!(
        engine
            .evaluate_with_grounding_attrs(&plugin_req, &same_ws, NOW_NS)?
            .verdict,
        PolicyVerdict::Forbid {
            rule_id: "inv-grounding-1-inspect-workspace-scope".to_owned(),
        }
    );

    for (verified, revoked) in [(false, false), (true, true)] {
        let bad_peer = make_req(
            "Peer",
            "InspectAgent",
            SurfaceKind::DesktopGui,
            "Operator",
            verified,
            revoked,
        );
        assert!(matches!(
            engine
                .evaluate_with_grounding_attrs(&bad_peer, &same_ws, NOW_NS)?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
    }
    Ok(())
}

#[test]
fn inv_grounding_2_restricts_restart_to_verified_human_and_blocks_tv() -> TestResult {
    let engine = CedarPolicyEngine::new([0x32; 32])?;
    let ctx = GroundingPolicyContext {
        same_workspace: true,
        condition_kind: "ToolTimeout".to_owned(),
        restart_option: "AbortTurn".to_owned(),
    };

    let human = make_req(
        "User",
        "TurnRestartInvoke",
        SurfaceKind::Cli,
        "Operator",
        true,
        false,
    );
    assert_eq!(
        engine
            .evaluate_with_grounding_attrs(&human, &ctx, NOW_NS)?
            .verdict,
        PolicyVerdict::Permit
    );

    let verified_peer = make_req(
        "Peer",
        "TurnRestartInvoke",
        SurfaceKind::DesktopGui,
        "Operator",
        true,
        false,
    );
    assert_eq!(
        engine
            .evaluate_with_grounding_attrs(&verified_peer, &ctx, NOW_NS)?
            .verdict,
        PolicyVerdict::Permit
    );

    for non_human in ["Agent", "Worker", "Plugin"] {
        let req = make_req(
            non_human,
            "TurnRestartInvoke",
            SurfaceKind::Cli,
            "Operator",
            true,
            false,
        );
        assert_eq!(
            engine
                .evaluate_with_grounding_attrs(&req, &ctx, NOW_NS)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-grounding-2-restart-human-only-and-no-tv".to_owned(),
            }
        );
    }

    for (surface, role, verified, revoked) in [
        (SurfaceKind::TvKiosk, "Operator", true, false),
        (SurfaceKind::DesktopGui, "KioskViewer", true, false),
        (SurfaceKind::DesktopGui, "Observer", true, false),
        (SurfaceKind::DesktopGui, "Operator", false, false),
        (SurfaceKind::DesktopGui, "Operator", true, true),
    ] {
        let req = make_req(
            "Peer",
            "TurnRestartInvoke",
            surface,
            role,
            verified,
            revoked,
        );
        assert!(matches!(
            engine
                .evaluate_with_grounding_attrs(&req, &ctx, NOW_NS)?
                .verdict,
            PolicyVerdict::Forbid { .. }
        ));
    }
    Ok(())
}

#[test]
fn inv_grounding_3_blocks_policy_blocked_bypass_restarts() -> TestResult {
    let engine = CedarPolicyEngine::new([0x33; 32])?;
    let human = make_req(
        "User",
        "TurnRestartInvoke",
        SurfaceKind::Cli,
        "Operator",
        true,
        false,
    );

    for bypass in ["RetryWithBackoff", "SubstituteValue", "SkipToolCall"] {
        let ctx = GroundingPolicyContext {
            same_workspace: true,
            condition_kind: "PolicyBlocked".to_owned(),
            restart_option: bypass.to_owned(),
        };
        assert_eq!(
            engine
                .evaluate_with_grounding_attrs(&human, &ctx, NOW_NS)?
                .verdict,
            PolicyVerdict::Forbid {
                rule_id: "inv-grounding-3-policy-blocked-no-bypass".to_owned(),
            }
        );
    }

    for allowed in ["AbortTurn", "AskHuman"] {
        let ctx = GroundingPolicyContext {
            same_workspace: true,
            condition_kind: "PolicyBlocked".to_owned(),
            restart_option: allowed.to_owned(),
        };
        assert_eq!(
            engine
                .evaluate_with_grounding_attrs(&human, &ctx, NOW_NS)?
                .verdict,
            PolicyVerdict::Permit
        );
    }

    let timeout_retry = GroundingPolicyContext {
        same_workspace: true,
        condition_kind: "ToolTimeout".to_owned(),
        restart_option: "RetryWithBackoff".to_owned(),
    };
    assert_eq!(
        engine
            .evaluate_with_grounding_attrs(&human, &timeout_retry, NOW_NS)?
            .verdict,
        PolicyVerdict::Permit
    );
    Ok(())
}

#[test]
fn grounding_context_rejects_oversized_and_invisible_strings() -> TestResult {
    let engine = CedarPolicyEngine::new([0x34; 32])?;
    let human = make_req(
        "User",
        "InspectAgent",
        SurfaceKind::Cli,
        "Operator",
        true,
        false,
    );

    let too_long = GroundingPolicyContext {
        same_workspace: true,
        condition_kind: "A".repeat(65),
        restart_option: String::new(),
    };
    assert!(
        engine
            .evaluate_with_grounding_attrs(&human, &too_long, NOW_NS)
            .is_err()
    );

    let hidden_char = GroundingPolicyContext {
        same_workspace: true,
        condition_kind: String::new(),
        restart_option: "Abort\u{202E}Turn".to_owned(),
    };
    assert!(
        engine
            .evaluate_with_grounding_attrs(&human, &hidden_char, NOW_NS)
            .is_err()
    );
    Ok(())
}

#[test]
fn tool_why_is_structurally_excluded_from_cedar_schema_and_policies() {
    assert!(
        !CEDAR_SCHEMA_SRC.to_ascii_lowercase().contains("toolwhy"),
        "toolWhy must not appear in Cedar schema"
    );
    assert!(
        !CEDAR_BASELINE_POLICIES_SRC
            .to_ascii_lowercase()
            .contains("toolwhy"),
        "toolWhy must not appear in Cedar baseline policies"
    );
}
