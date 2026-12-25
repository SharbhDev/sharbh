#![forbid(unsafe_code)]
//! Zero-dependency pure-Rust Cedar invariant evaluator for `sharbh.dev/learn/studio/`.
//!
//! Mirrors the baseline kernel invariants in `crates/srx-policy/policies/baseline.cedar`.

pub mod boot;

/// Event-driven policy studio outputting JSON decision receipts and status lines.
#[derive(Debug, Clone, Default)]
pub struct PolicyStudio {
    output: Vec<u8>,
    status: Vec<u8>,
}

const FLAG_TAINTED: u32 = 1;
const FLAG_PROTECTED_PATH: u32 = 2;
const FLAG_VOICE_CONFIRMED: u32 = 4;
const FLAG_HUMAN_APPROVED: u32 = 8;
const FLAG_BIOMETRIC: u32 = 16;
const FLAG_PINNED_ALLOWLIST: u32 = 32;
const FLAG_DECLASSIFIED: u32 = 64;
const ALL_KNOWN_FLAGS: u32 = FLAG_TAINTED
    | FLAG_PROTECTED_PATH
    | FLAG_VOICE_CONFIRMED
    | FLAG_HUMAN_APPROVED
    | FLAG_BIOMETRIC
    | FLAG_PINNED_ALLOWLIST
    | FLAG_DECLASSIFIED;

impl PolicyStudio {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Evaluates one policy request against Sharbh baseline invariants.
    ///
    /// Returns `1` = `ALLOW`, `2` = `DENY`, `3` = `REQUIRE_APPROVAL`.
    pub fn evaluate(
        &mut self,
        principal: u32,
        action: u32,
        autonomy: u32,
        tier: u32,
        egress: u32,
        flags: u32,
    ) -> u32 {
        let p_name = match principal {
            0 => "Agent",
            1 => "Worker",
            2 => "Plugin",
            3 => "Peer",
            4 => "TvKioskPeer",
            5 => "HumanUser",
            _ => "Unknown",
        };
        let a_name = match action {
            0 => "ExecCommand",
            1 => "WriteFile",
            2 => "ForcePush",
            3 => "EgressHttp",
            4 => "InjectSecret",
            5 => "InstallPlugin",
            6 => "MutatePlan",
            7 => "DispatchPlanTask",
            8 => "ConfirmDestructive",
            9 => "ReadWallboard",
            _ => "Unknown",
        };
        let au_name = match autonomy {
            0 => "Supervised",
            1 => "DarkFactory",
            2 => "PlanReadOnly",
            _ => "Unknown",
        };
        let tier_name = match tier {
            0 => "Tier1MicroVm",
            1 => "Tier2OsSandbox",
            2 => "Tier3WorktreeOnly",
            _ => "Unknown",
        };
        let eg_name = match egress {
            0 => "AirgapLocal",
            1 => "LanVpnMesh",
            2 => "InternetRelay",
            _ => "Unknown",
        };

        let is_non_human = matches!(principal, 0..=4);
        let is_agent_worker_plugin = matches!(principal, 0..=2);
        let is_peer = matches!(principal, 3 | 4);
        let is_tv = principal == 4;

        let tainted = (flags & FLAG_TAINTED) != 0;
        let protected = (flags & FLAG_PROTECTED_PATH) != 0;
        let voice = (flags & FLAG_VOICE_CONFIRMED) != 0;
        let approved = (flags & FLAG_HUMAN_APPROVED) != 0;
        let biometric = (flags & FLAG_BIOMETRIC) != 0;
        let pinned = (flags & FLAG_PINNED_ALLOWLIST) != 0;
        let declassified = (flags & FLAG_DECLASSIFIED) != 0;

        let mut forbids: Vec<(&'static str, &'static str)> = Vec::new();
        let mut advice: Vec<&'static str> = Vec::new();

        // Fail closed on unknown enum discriminants or undocumented flag bits.
        if principal > 5 {
            forbids.push((
                "inv-0-invalid-principal",
                "Unknown principal discriminant denied fail-closed.",
            ));
        }
        if action > 9 {
            forbids.push((
                "inv-0-invalid-action",
                "Unknown action discriminant denied fail-closed.",
            ));
        }
        if autonomy > 2 {
            forbids.push((
                "inv-0-invalid-autonomy",
                "Unknown autonomy mode discriminant denied fail-closed.",
            ));
        }
        if tier > 2 {
            forbids.push((
                "inv-0-invalid-tier",
                "Unknown sandbox tier discriminant denied fail-closed.",
            ));
        }
        if egress > 2 {
            forbids.push((
                "inv-0-invalid-egress",
                "Unknown egress tier discriminant denied fail-closed.",
            ));
        }
        if (flags & !ALL_KNOWN_FLAGS) != 0 {
            forbids.push((
                "inv-0-unknown-flags",
                "Unknown policy flag bits denied fail-closed.",
            ));
        }

        // inv-1-force-push-non-human
        if action == 2 && is_non_human {
            forbids.push((
                "inv-1-force-push-non-human",
                "Non-human principals cannot force-push.",
            ));
        }
        // inv-2-dark-factory-tier3
        if autonomy == 1 && tier == 2 {
            forbids.push((
                "inv-2-dark-factory-tier3",
                "DarkFactory cannot run in Tier3WorktreeOnly without verified override.",
            ));
        }
        // inv-3-tainted-egress-and-tools
        if matches!(action, 3 | 4) && tainted && !approved && !declassified {
            forbids.push((
                "inv-3-tainted-egress-and-tools",
                "Tainted egress or secret injection requires human approval or declassification.",
            ));
        }
        // inv-3a-unpinned-secret-inject
        if action == 4 && !pinned {
            forbids.push((
                "inv-3a-unpinned-secret-inject",
                "Secret injection is blocked outside pinned allowlist endpoints.",
            ));
        }
        // inv-3b-tainted-exec-or-install
        if matches!(action, 0 | 5) && tainted && !approved && !declassified {
            forbids.push((
                "inv-3b-tainted-exec-or-install",
                "Tainted shell commands and plugin installs require approval or declassification.",
            ));
        }
        // inv-3c-protected-path-write
        if matches!(action, 1 | 6) && tainted && protected && !approved && !declassified {
            forbids.push((
                "inv-3c-protected-path-write",
                "Tainted writes to protected instruction or plan paths are blocked.",
            ));
        }
        // inv-3e-plan-dispatch-non-human & receipt
        if action == 7 && is_agent_worker_plugin {
            forbids.push((
                "inv-3e-plan-dispatch-non-human",
                "Only a human user or verified peer may dispatch plan tasks.",
            ));
        }
        if action == 7 && !declassified {
            forbids.push((
                "inv-3e-plan-dispatch-receipt",
                "Plan task dispatch requires a declassification receipt.",
            ));
        }
        // inv-4-voice-only-mutation
        if matches!(action, 0 | 2..=8) && voice && !approved {
            forbids.push((
                "inv-4-voice-only-mutation",
                "Voice confirmation alone cannot authorize high-risk or destructive actions.",
            ));
        }
        // inv-5a-airgap-forbid-egress
        if matches!(action, 3..=5) && is_agent_worker_plugin && egress == 0 {
            forbids.push((
                "inv-5a-airgap-forbid-egress",
                "AirgapLocal blocks outbound egress, secret injection, and plugin installs.",
            ));
        }
        // inv-5-egress-require-approval
        if matches!(action, 3..=5) && is_agent_worker_plugin && egress != 0 {
            advice.push("require_approval");
        }
        // inv-6-tv-kiosk-wallboard-only
        if is_tv && action != 9 {
            forbids.push((
                "inv-6-tv-kiosk-wallboard-only",
                "TvKiosk peers are restricted strictly to ReadWallboard.",
            ));
        }
        // inv-8-peer-biometric-required
        if is_peer && matches!(action, 2 | 6 | 7 | 8) && !biometric {
            forbids.push((
                "inv-8-peer-biometric-required",
                "Remote destructive and plan actions require hardware biometric proof.",
            ));
        }
        // inv-9-plan-explore-readonly
        if principal == 0 && autonomy == 2 && matches!(action, 0..=2 | 5..=8) {
            forbids.push((
                "inv-9-plan-explore-readonly",
                "PlanReadOnly agent mode blocks all write, command, and mutation actions.",
            ));
        }
        // inv-9b-plan-explore-egress
        if principal == 0 && autonomy == 2 && action == 3 && !(pinned && approved) {
            forbids.push((
                "inv-9b-plan-explore-egress",
                "PlanReadOnly egress requires a pinned allowlist match and human approval.",
            ));
        }
        // inv-9b-plan-explore-secret
        if principal == 0 && autonomy == 2 && action == 4 {
            forbids.push((
                "inv-9b-plan-explore-secret",
                "PlanReadOnly agent mode blocks non-LLM secret injection.",
            ));
        }

        let (rc, decision) = if !forbids.is_empty() {
            (2u32, "DENY")
        } else if !advice.is_empty() && !approved {
            (3u32, "REQUIRE_APPROVAL")
        } else {
            (1u32, "ALLOW")
        };

        let mut forbid_ids = String::from("[");
        let mut explain_json = String::from("[");
        for (idx, (id, msg)) in forbids.iter().enumerate() {
            if idx > 0 {
                forbid_ids.push_str(", ");
                explain_json.push_str(", ");
            }
            forbid_ids.push('"');
            forbid_ids.push_str(id);
            forbid_ids.push('"');
            explain_json.push_str("{\"rule\":\"");
            explain_json.push_str(id);
            explain_json.push_str("\",\"reason\":\"");
            explain_json.push_str(msg);
            explain_json.push_str("\"}");
        }
        forbid_ids.push(']');
        explain_json.push(']');

        let mut advice_json = String::from("[");
        for (idx, item) in advice.iter().enumerate() {
            if idx > 0 {
                advice_json.push_str(", ");
            }
            advice_json.push('"');
            advice_json.push_str(item);
            advice_json.push('"');
        }
        advice_json.push(']');

        let receipt = format!(
            "{{\n  \"decision\": \"{decision}\",\n  \"principal\": \"{p_name}\",\n  \"action\": \"{a_name}\",\n  \"axes\": {{\n    \"autonomyMode\": \"{au_name}\",\n    \"sandboxTier\": \"{tier_name}\",\n    \"egressTier\": \"{eg_name}\"\n  }},\n  \"forbid_rules\": {forbid_ids},\n  \"advice\": {advice_json},\n  \"explanations\": {explain_json}\n}}"
        );
        self.output = receipt.into_bytes();

        let status = if !forbids.is_empty() {
            let names: Vec<&str> = forbids.iter().map(|(id, _)| *id).collect();
            format!(
                "DENY · {} forbid rule(s): {} · 0 Hz idle",
                forbids.len(),
                names.join(", ")
            )
        } else if rc == 3 {
            "REQUIRE_APPROVAL · inv-5-egress-require-approval · 0 Hz idle".to_owned()
        } else {
            "ALLOW · 0 forbid rules triggered · 0 Hz idle".to_owned()
        };
        self.status = status.into_bytes();
        rc
    }

    #[must_use]
    pub fn output_bytes(&self) -> &[u8] {
        &self.output
    }

    #[must_use]
    pub fn output_ptr(&self) -> *const u8 {
        self.output.as_ptr()
    }

    #[must_use]
    pub fn output_len(&self) -> usize {
        self.output.len()
    }

    #[must_use]
    pub fn status_ptr(&self) -> *const u8 {
        self.status.as_ptr()
    }

    #[must_use]
    pub fn status_len(&self) -> usize {
        self.status.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_text(p: u32, a: u32, au: u32, t: u32, e: u32, f: u32) -> (u32, String, String) {
        let mut s = PolicyStudio::new();
        let rc = s.evaluate(p, a, au, t, e, f);
        let out = std::str::from_utf8(&s.output).unwrap_or("").to_owned();
        let st = std::str::from_utf8(&s.status).unwrap_or("").to_owned();
        (rc, out, st)
    }

    #[test]
    fn baseline_invariants_enforce_fail_closed_denies() {
        // inv-1 ForcePush by Agent
        let (rc, out, _) = eval_text(0, 2, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-1-force-push-non-human"));

        // inv-2 DarkFactory + Tier3
        let (rc, out, st) = eval_text(0, 0, 1, 2, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-2-dark-factory-tier3"));
        assert!(st.contains("0 Hz idle"));

        // inv-3a unpinned secret inject + inv-5a airgap
        let (rc, out, _) = eval_text(0, 4, 0, 1, 0, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-3a-unpinned-secret-inject"));
        assert!(out.contains("inv-5a-airgap-forbid-egress"));

        // inv-3b tainted exec
        let (rc, out, _) = eval_text(0, 0, 0, 1, 1, FLAG_TAINTED);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-3b-tainted-exec-or-install"));

        // inv-3c protected path write
        let (rc, out, _) = eval_text(0, 1, 0, 1, 1, FLAG_TAINTED | FLAG_PROTECTED_PATH);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-3c-protected-path-write"));

        // inv-4 voice-only confirm
        let (rc, out, _) = eval_text(5, 8, 0, 1, 1, FLAG_VOICE_CONFIRMED);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-4-voice-only-mutation"));

        // inv-5 egress require approval
        let (rc, out, _) = eval_text(0, 3, 0, 1, 1, 0);
        assert_eq!(rc, 3);
        assert!(out.contains("require_approval"));

        // inv-6 TvKiosk wallboard only
        let (rc, out, _) = eval_text(4, 0, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-6-tv-kiosk-wallboard-only"));

        // inv-8 peer biometric required
        let (rc, out, _) = eval_text(3, 8, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-8-peer-biometric-required"));

        // inv-9 PlanReadOnly blocks writes
        let (rc, out, _) = eval_text(0, 1, 2, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-9-plan-explore-readonly"));

        // inv-9b PlanReadOnly blocks unapproved egress and secret injection
        let (rc, out, _) = eval_text(0, 3, 2, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-9b-plan-explore-egress"));
        let (rc, out, _) = eval_text(0, 3, 2, 1, 1, FLAG_PINNED_ALLOWLIST | FLAG_HUMAN_APPROVED);
        assert_eq!(rc, 1);
        assert!(out.contains("\"decision\": \"ALLOW\""));
        let (rc, out, _) = eval_text(0, 4, 2, 1, 1, FLAG_PINNED_ALLOWLIST);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-9b-plan-explore-secret"));

        // Clean supervised write allowed
        let (rc, out, _) = eval_text(0, 1, 0, 1, 1, FLAG_PINNED_ALLOWLIST);
        assert_eq!(rc, 1);
        assert!(out.contains("\"decision\": \"ALLOW\""));
        assert!(out.contains("\"egressTier\": \"LanVpnMesh\""));
    }

    #[test]
    fn boot_js_is_event_driven_and_safe() {
        let js = boot::STUDIO_BOOT_JS;
        assert!(js.len() < 4096, "boot.js exceeds 4 KiB raw: {}", js.len());
        assert!(!js.contains("requestAnimationFrame"));
        assert!(!js.contains("setInterval"));
        assert!(!js.contains("innerHTML"));
        assert!(!js.contains(" eval("));
        assert!(!js.contains("new Function"));
    }

    #[test]
    fn unknown_discriminants_and_flags_deny_fail_closed() {
        // Unknown principal cannot impersonate HumanUser to force-push.
        let (rc, out, _) = eval_text(99, 2, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains(r#""principal": "Unknown""#));
        assert!(out.contains("inv-0-invalid-principal"));

        // Unknown action cannot impersonate ReadWallboard.
        let (rc, out, _) = eval_text(5, 99, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains(r#""action": "Unknown""#));
        assert!(out.contains("inv-0-invalid-action"));

        // Unknown autonomy, tier, egress, and flag bits all fail closed.
        let (rc, out, _) = eval_text(0, 1, 99, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-0-invalid-autonomy"));

        let (rc, out, _) = eval_text(0, 1, 1, 99, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains(r#""sandboxTier": "Unknown""#));
        assert!(out.contains("inv-0-invalid-tier"));

        let (rc, out, _) = eval_text(0, 1, 0, 1, 99, 0);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-0-invalid-egress"));

        let (rc, out, _) = eval_text(0, 1, 0, 1, 1, FLAG_PINNED_ALLOWLIST | 0x8000);
        assert_eq!(rc, 2);
        assert!(out.contains("inv-0-unknown-flags"));
    }
}
