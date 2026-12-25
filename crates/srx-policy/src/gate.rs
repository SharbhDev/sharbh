//! Shared `Cedar` authorization gate for `srx-agent`, `srx-mcp`, and `srxd`'s `PTC` mediator.

use crate::engine::{
    PolicyContext, PolicyDecision, PolicyEngine, PolicyError, PolicyRequest, PolicyVerdict,
};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, ContentDigest, DeclassificationReceipt, EgressTier,
    SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use std::collections::BTreeSet;

/// Built-in tools permitted as `ActionRisk::ReadOnly` in `v0.1.0` `0G` `PTC`.
pub const PTC_READ_ONLY_TOOLS: &[&str] = &[
    "read_file",
    "list_dir",
    "glob_files",
    "grep_files",
    "grep_search",
    "read_cas_span",
    "todo_read",
    "skill_search",
    "search_tools",
];

/// Returns `true` when `tool_name` is a built-in read-only workspace or metadata tool.
pub fn is_ptc_readonly_tool(tool_name: &str) -> bool {
    PTC_READ_ONLY_TOOLS.contains(&tool_name)
}

/// Classifies a tool call into `(cedar_action, resource_type, ActionRisk)`.
///
/// External MCP tools (`server_id.is_some()`) are `ActionRisk::ReadOnly` strictly when
/// `pinned_allowlist_match` is `true` (never trusting untrusted external `readOnlyHint`).
pub fn classify_agent_tool(
    tool_name: &str,
    server_id: Option<&str>,
    pinned_allowlist_match: bool,
) -> (&'static str, &'static str, ActionRisk) {
    if server_id.is_some() {
        let risk = if pinned_allowlist_match {
            ActionRisk::ReadOnly
        } else {
            ActionRisk::NetworkRead
        };
        return ("CallMcp", "Tool", risk);
    }
    match tool_name {
        "read_file" | "list_dir" | "glob_files" | "grep_files" | "grep_search"
        | "read_cas_span" => ("ReadFile", "File", ActionRisk::ReadOnly),
        "todo_read" | "skill_search" | "search_tools" => ("ReadFile", "Tool", ActionRisk::ReadOnly),
        "edit_file" | "write_file" | "apply_patch" | "todo_write" => {
            ("WriteFile", "File", ActionRisk::LocalReversible)
        }
        "run_command" => ("ExecCommand", "Tool", ActionRisk::LocalStateWrite),
        _ => ("InvokeTool", "Tool", ActionRisk::LocalStateWrite),
    }
}

/// Input context evaluated by [`AgentPolicyGate::evaluate_tool`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentToolPolicyInput {
    pub session_id: SessionId,
    pub principal_id: String,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub agent_mode: AgentMode,
    pub surface_kind: SurfaceKind,
    pub tool_name: String,
    pub server_id: Option<String>,
    pub resource_path: String,
    pub pinned_allowlist_match: bool,
    pub tainted_by_untrusted_read: bool,
    pub source_trust_rank: TrustRank,
    pub expected_source_digest: Option<ContentDigest>,
    pub declassification: Option<DeclassificationReceipt>,
    pub ptc_readonly_only: bool,
    pub multi_origin_taint: bool,
}

fn is_unsafe_gate_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn forbid_decision(rule_id: &str, reason: &str) -> PolicyDecision {
    PolicyDecision {
        verdict: PolicyVerdict::Forbid {
            rule_id: rule_id.to_owned(),
        },
        cedar_allow: false,
        cedar_forbid: true,
        advice_tags: BTreeSet::new(),
        determining_policy_ids: vec![rule_id.to_owned()],
        deny_reason: Some(reason.to_owned()),
    }
}

/// Unified single-hop `Cedar` authorization gate shared across agent, MCP, and `srxd`.
pub struct AgentPolicyGate<'a> {
    engine: &'a dyn PolicyEngine,
}

impl<'a> AgentPolicyGate<'a> {
    /// Borrows a [`PolicyEngine`] implementation for evaluation.
    pub fn new(engine: &'a dyn PolicyEngine) -> Self {
        Self { engine }
    }

    /// Evaluates one host tool call, returning all four [`PolicyVerdict`] states intact.
    pub fn evaluate_tool(
        &self,
        input: &AgentToolPolicyInput,
        now_ns: i64,
    ) -> Result<PolicyDecision, PolicyError> {
        if input.principal_id.is_empty()
            || input.principal_id.len() > 128
            || input.principal_id.contains([':', '/', '\\'])
            || input
                .principal_id
                .chars()
                .any(|c| c.is_whitespace() || is_unsafe_gate_char(c))
        {
            return Ok(forbid_decision(
                "ptc-invalid-input",
                "principal_id must be 1..=128 safe non-whitespace characters",
            ));
        }
        if input.tool_name.is_empty()
            || input.tool_name.len() > 128
            || input.tool_name.contains([':', '/', '\\'])
            || input
                .tool_name
                .chars()
                .any(|c| c.is_whitespace() || is_unsafe_gate_char(c))
        {
            return Ok(forbid_decision(
                "ptc-invalid-input",
                "tool_name must be 1..=128 safe non-whitespace characters",
            ));
        }
        if let Some(srv) = input.server_id.as_deref()
            && (srv.is_empty()
                || srv.len() > 128
                || srv.contains([':', '/', '\\'])
                || srv
                    .chars()
                    .any(|c| c.is_whitespace() || is_unsafe_gate_char(c)))
        {
            return Ok(forbid_decision(
                "ptc-invalid-input",
                "server_id must be 1..=128 safe non-whitespace characters without ':', '/', or '\\'",
            ));
        }
        if input.resource_path.len() > 4_096 || input.resource_path.chars().any(is_unsafe_gate_char)
        {
            return Ok(forbid_decision(
                "ptc-invalid-input",
                "resource_path exceeds 4096 bytes or contains forbidden characters",
            ));
        }

        let (action, resource_type, action_risk) = classify_agent_tool(
            &input.tool_name,
            input.server_id.as_deref(),
            input.pinned_allowlist_match,
        );

        if input.ptc_readonly_only && action_risk != ActionRisk::ReadOnly {
            return Ok(forbid_decision(
                "ptc-mutation-forbidden",
                "0G PTC permits ActionRisk::ReadOnly calls only",
            ));
        }

        if input.multi_origin_taint {
            return Ok(forbid_decision(
                "ptc-multi-origin-taint",
                "multi-origin tainted escalation fails closed in 0G",
            ));
        }

        let resource_id = match input.server_id.as_deref() {
            Some(server_id) => format!("{server_id}:{}", input.tool_name),
            None if !input.resource_path.is_empty() => input.resource_path.clone(),
            None => input.tool_name.clone(),
        };

        let req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: input.principal_id.clone(),
            action: action.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id,
            context: PolicyContext {
                session_id: input.session_id,
                autonomy_mode: input.autonomy_mode,
                sandbox_tier: input.sandbox_tier,
                egress_tier: input.egress_tier,
                agent_mode: input.agent_mode,
                tainted_by_untrusted_read: input.tainted_by_untrusted_read,
                action_consumes_tainted_input: input.tainted_by_untrusted_read,
                target_is_pinned_llm_provider: false,
                source_trust_rank: input.source_trust_rank,
                action_risk,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: input.pinned_allowlist_match,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: input.surface_kind,
                peer_role: "owner".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: input.expected_source_digest,
                declassification: input.declassification.clone(),
            },
        };
        self.engine.evaluate(&req, now_ns)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CedarPolicyEngine;

    fn base_input(tool_name: &str) -> AgentToolPolicyInput {
        AgentToolPolicyInput {
            session_id: SessionId([1u8; 16]),
            principal_id: "srx-agent".to_owned(),
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            agent_mode: AgentMode::Plan,
            surface_kind: SurfaceKind::Cli,
            tool_name: tool_name.to_owned(),
            server_id: None,
            resource_path: "src/lib.rs".to_owned(),
            pinned_allowlist_match: false,
            tainted_by_untrusted_read: false,
            source_trust_rank: TrustRank::OperatorSigned,
            expected_source_digest: None,
            declassification: None,
            ptc_readonly_only: true,
            multi_origin_taint: false,
        }
    }

    #[test]
    fn gate_enforces_readonly_allowlist_and_taint_rules() {
        let engine =
            CedarPolicyEngine::new([1u8; 32]).unwrap_or_else(|e| panic!("cedar init: {e}"));
        let gate = AgentPolicyGate::new(&engine);

        for tool in PTC_READ_ONLY_TOOLS {
            let dec = gate
                .evaluate_tool(&base_input(tool), 100)
                .unwrap_or_else(|e| panic!("eval {tool}: {e}"));
            assert_eq!(
                dec.verdict,
                PolicyVerdict::Permit,
                "expected Permit for {tool}"
            );
        }

        for write_tool in ["write_file", "run_command"] {
            let dec = gate
                .evaluate_tool(&base_input(write_tool), 100)
                .unwrap_or_else(|e| panic!("eval {write_tool}: {e}"));
            assert!(matches!(
                dec.verdict,
                PolicyVerdict::Forbid { ref rule_id } if rule_id == "ptc-mutation-forbidden"
            ));
        }

        let mut mcp_unpinned = base_input("list_issues");
        mcp_unpinned.server_id = Some("github".to_owned());
        mcp_unpinned.egress_tier = EgressTier::LanVpnMesh;
        let dec = gate
            .evaluate_tool(&mcp_unpinned, 100)
            .unwrap_or_else(|e| panic!("eval mcp unpinned: {e}"));
        assert!(matches!(dec.verdict, PolicyVerdict::Forbid { .. }));

        let mut mcp_pinned = mcp_unpinned.clone();
        mcp_pinned.pinned_allowlist_match = true;
        let dec = gate
            .evaluate_tool(&mcp_pinned, 100)
            .unwrap_or_else(|e| panic!("eval mcp pinned: {e}"));
        assert_eq!(dec.verdict, PolicyVerdict::Permit);

        let mut multi = base_input("read_file");
        multi.tainted_by_untrusted_read = true;
        multi.multi_origin_taint = true;
        let dec = gate
            .evaluate_tool(&multi, 100)
            .unwrap_or_else(|e| panic!("eval multi: {e}"));
        assert!(matches!(
            dec.verdict,
            PolicyVerdict::Forbid { ref rule_id } if rule_id == "ptc-multi-origin-taint"
        ));

        let digest = ContentDigest([0x42; 32]);
        let mut single_tainted = base_input("run_command");
        single_tainted.agent_mode = AgentMode::Build;
        single_tainted.ptc_readonly_only = false;
        single_tainted.tainted_by_untrusted_read = true;
        single_tainted.source_trust_rank = TrustRank::UntrustedExternal;
        single_tainted.expected_source_digest = Some(digest);
        let dec = gate
            .evaluate_tool(&single_tainted, 100)
            .unwrap_or_else(|e| panic!("eval single tainted: {e}"));
        assert!(matches!(
            dec.verdict,
            PolicyVerdict::RequireDeclassification { source_digest, .. } if source_digest == digest.0
        ));

        // multi_origin_taint fails closed unconditionally even if tainted_by_untrusted_read is false.
        let mut multi_only = base_input("read_file");
        multi_only.tainted_by_untrusted_read = false;
        multi_only.multi_origin_taint = true;
        let dec = gate
            .evaluate_tool(&multi_only, 100)
            .unwrap_or_else(|e| panic!("eval multi_only: {e}"));
        assert!(matches!(
            dec.verdict,
            PolicyVerdict::Forbid { ref rule_id } if rule_id == "ptc-multi-origin-taint"
        ));

        // Malformed inputs fail closed with ptc-invalid-input.
        let mut empty_tool = base_input("   ");
        empty_tool.tool_name = "   ".to_owned();
        let mut empty_srv = base_input("list_issues");
        empty_srv.server_id = Some(String::new());
        let mut spoof_srv = base_input("list_issues");
        spoof_srv.server_id = Some("github:spoof".to_owned());
        let mut bidi_path = base_input("read_file");
        bidi_path.resource_path = "src/a\u{202E}b.rs".to_owned();
        let mut ws_tool = base_input(" read_file");
        ws_tool.tool_name = " read_file".to_owned();
        let mut colon_tool = base_input("a:b");
        colon_tool.tool_name = "a:b".to_owned();
        let mut ws_principal = base_input("read_file");
        ws_principal.principal_id = "srx agent".to_owned();
        let mut tag_path = base_input("read_file");
        tag_path.resource_path = "src/a\u{E0041}b.rs".to_owned();
        let mut shy_srv = base_input("list_issues");
        shy_srv.server_id = Some("git\u{00AD}hub".to_owned());
        for bad in [
            empty_tool,
            empty_srv,
            spoof_srv,
            bidi_path,
            ws_tool,
            colon_tool,
            ws_principal,
            tag_path,
            shy_srv,
        ] {
            let dec = gate
                .evaluate_tool(&bad, 100)
                .unwrap_or_else(|e| panic!("eval bad input: {e}"));
            assert!(matches!(
                dec.verdict,
                PolicyVerdict::Forbid { ref rule_id } if rule_id == "ptc-invalid-input"
            ));
        }
    }
}
