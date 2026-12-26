#![forbid(unsafe_code)]
//! Zero-dependency pure-Rust Cedar invariant evaluator for `sharbh.dev/learn/studio/`.
//!
//! Mirrors the baseline kernel invariants in `crates/srx-policy/policies/baseline.cedar`.

pub mod boot;
pub mod optical;
pub mod qr;
pub mod vault;

/// Maximum UTF-8 byte length accepted by the WASM input scratch buffer.
pub const STUDIO_IN_CAP: usize = 8_192;

/// Event-driven policy and optical proof studio outputting JSON receipts and status lines.
#[derive(Debug, Clone)]
pub struct PolicyStudio {
    input: Vec<u8>,
    output: Vec<u8>,
    status: Vec<u8>,
}

impl Default for PolicyStudio {
    fn default() -> Self {
        Self {
            input: vec![0u8; STUDIO_IN_CAP],
            output: Vec::new(),
            status: Vec::new(),
        }
    }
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

pub const ORG_FLAG_ACTIVE: u32 = 1;
pub const ORG_FLAG_REPO_LLM_BASE_URL: u32 = 2;
pub const ORG_FLAG_REPO_HOOKS_DISABLE: u32 = 4;
pub const ORG_FLAG_EMERGENCY_FREEZE: u32 = 8;
pub const ORG_FLAG_PLAN_READONLY: u32 = 16;

fn principal_name(principal: u32) -> &'static str {
    match principal {
        0 => "Agent",
        1 => "Worker",
        2 => "Plugin",
        3 => "Peer",
        4 => "TvKioskPeer",
        5 => "HumanUser",
        _ => "Unknown",
    }
}

fn action_name(action: u32) -> &'static str {
    match action {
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
    }
}

fn autonomy_lattice_name(autonomy: u32) -> &'static str {
    match autonomy {
        0 => "Manual",
        1 => "PairXp",
        2 => "SupervisedWave",
        _ => "DarkFactory",
    }
}

fn tier_name(tier: u32) -> &'static str {
    match tier {
        0 => "Tier1MicroVm",
        1 => "Tier2OsSandbox",
        2 => "Tier3WorktreeOnly",
        _ => "Unknown",
    }
}

fn egress_name(egress: u32) -> &'static str {
    match egress {
        0 => "AirgapLocal",
        1 => "LanVpnMesh",
        2 => "InternetRelay",
        _ => "Unknown",
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_baseline_invariants(
    principal: u32,
    action: u32,
    is_dark_factory: bool,
    plan_readonly: bool,
    tier: u32,
    egress: u32,
    flags: u32,
    forbids: &mut Vec<(&'static str, &'static str)>,
    advice: &mut Vec<&'static str>,
) {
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

    if action == 2 && is_non_human {
        forbids.push((
            "inv-1-force-push-non-human",
            "Non-human principals cannot force-push.",
        ));
    }
    if is_dark_factory && tier == 2 {
        forbids.push((
            "inv-2-dark-factory-tier3",
            "DarkFactory cannot run in Tier3WorktreeOnly without verified override.",
        ));
    }
    if matches!(action, 3 | 4) && tainted && !approved && !declassified {
        forbids.push((
            "inv-3-tainted-egress-and-tools",
            "Tainted egress or secret injection requires human approval or declassification.",
        ));
    }
    if action == 4 && !pinned {
        forbids.push((
            "inv-3a-unpinned-secret-inject",
            "Secret injection is blocked outside pinned allowlist endpoints.",
        ));
    }
    if matches!(action, 0 | 5) && tainted && !approved && !declassified {
        forbids.push((
            "inv-3b-tainted-exec-or-install",
            "Tainted shell commands and plugin installs require approval or declassification.",
        ));
    }
    if matches!(action, 1 | 6) && tainted && protected && !approved && !declassified {
        forbids.push((
            "inv-3c-protected-path-write",
            "Tainted writes to protected instruction or plan paths are blocked.",
        ));
    }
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
    if matches!(action, 0 | 2..=8) && voice && !approved {
        forbids.push((
            "inv-4-voice-only-mutation",
            "Voice confirmation alone cannot authorize high-risk or destructive actions.",
        ));
    }
    if matches!(action, 3..=5) && is_agent_worker_plugin && egress == 0 {
        forbids.push((
            "inv-5a-airgap-forbid-egress",
            "AirgapLocal blocks outbound egress, secret injection, and plugin installs.",
        ));
    }
    if matches!(action, 3..=5) && is_agent_worker_plugin && egress != 0 {
        advice.push("require_approval");
    }
    if is_tv && action != 9 {
        forbids.push((
            "inv-6-tv-kiosk-wallboard-only",
            "TvKiosk peers are restricted strictly to ReadWallboard.",
        ));
    }
    if is_peer && matches!(action, 2 | 6 | 7 | 8) && !biometric {
        forbids.push((
            "inv-8-peer-biometric-required",
            "Remote destructive and plan actions require hardware biometric proof.",
        ));
    }
    if principal == 0 && plan_readonly && matches!(action, 0..=2 | 5..=8) {
        forbids.push((
            "inv-9-plan-explore-readonly",
            "PlanReadOnly agent mode blocks all write, command, and mutation actions.",
        ));
    }
    if principal == 0 && plan_readonly && action == 3 && !(pinned && approved) {
        forbids.push((
            "inv-9b-plan-explore-egress",
            "PlanReadOnly egress requires a pinned allowlist match and human approval.",
        ));
    }
    if principal == 0 && plan_readonly && action == 4 {
        forbids.push((
            "inv-9b-plan-explore-secret",
            "PlanReadOnly agent mode blocks non-LLM secret injection.",
        ));
    }
}

fn push_json_str_list(out: &mut String, items: &[&str]) {
    out.push('[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push('"');
        out.push_str(item);
        out.push('"');
    }
    out.push(']');
}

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
        let p_name = principal_name(principal);
        let a_name = action_name(action);
        let au_name = match autonomy {
            0 => "Supervised",
            1 => "DarkFactory",
            2 => "PlanReadOnly",
            _ => "Unknown",
        };
        let t_name = tier_name(tier);
        let eg_name = egress_name(egress);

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

        eval_baseline_invariants(
            principal,
            action,
            autonomy == 1,
            autonomy == 2,
            tier,
            egress,
            flags,
            &mut forbids,
            &mut advice,
        );

        let approved = (flags & FLAG_HUMAN_APPROVED) != 0;
        let (rc, decision) = if !forbids.is_empty() {
            (2u32, "DENY")
        } else if !advice.is_empty() && !approved {
            (3u32, "REQUIRE_APPROVAL")
        } else {
            (1u32, "ALLOW")
        };

        let forbid_names: Vec<&'static str> = forbids.iter().map(|(id, _)| *id).collect();
        let mut forbid_ids = String::new();
        push_json_str_list(&mut forbid_ids, &forbid_names);
        let mut explain_json = String::from("[");
        for (idx, (id, msg)) in forbids.iter().enumerate() {
            if idx > 0 {
                explain_json.push_str(", ");
            }
            explain_json.push_str("{\"rule\":\"");
            explain_json.push_str(id);
            explain_json.push_str("\",\"reason\":\"");
            explain_json.push_str(msg);
            explain_json.push_str("\"}");
        }
        explain_json.push(']');

        let mut advice_json = String::new();
        push_json_str_list(&mut advice_json, &advice);

        let receipt = format!(
            "{{\n  \"decision\": \"{decision}\",\n  \"principal\": \"{p_name}\",\n  \"action\": \"{a_name}\",\n  \"axes\": {{\n    \"autonomyMode\": \"{au_name}\",\n    \"sandboxTier\": \"{t_name}\",\n    \"egressTier\": \"{eg_name}\"\n  }},\n  \"forbid_rules\": {forbid_ids},\n  \"advice\": {advice_json},\n  \"explanations\": {explain_json}\n}}"
        );
        self.output = receipt.into_bytes();

        let status = if !forbids.is_empty() {
            format!(
                "DENY · {} forbid rule(s): {} · 0 Hz idle",
                forbids.len(),
                forbid_names.join(", ")
            )
        } else if rc == 3 {
            "REQUIRE_APPROVAL · inv-5-egress-require-approval · 0 Hz idle".to_owned()
        } else {
            "ALLOW · 0 forbid rules triggered · 0 Hz idle".to_owned()
        };
        self.status = status.into_bytes();
        rc
    }

    /// Evaluates one policy request under the `OrgMdmV2` tighten-only lattice and quorum flags.
    ///
    /// Returns `1` = `ALLOW`, `2` = `DENY`, `3` = `REQUIRE_APPROVAL`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_with_org(
        &mut self,
        principal: u32,
        action: u32,
        autonomy: u32,
        tier: u32,
        egress: u32,
        flags: u32,
        org_autonomy_cap: u32,
        org_tier_cap: u32,
        org_egress_cap: u32,
        org_flags: u32,
    ) -> u32 {
        let req_au = autonomy.min(3);
        let req_tier = tier.min(2);
        let req_eg = egress.min(2);
        let org_active = (org_flags & ORG_FLAG_ACTIVE) != 0;
        let plan_readonly = (org_flags & ORG_FLAG_PLAN_READONLY) != 0;
        let cap_au = org_autonomy_cap.min(3);
        let cap_tier = org_tier_cap.min(2);
        let cap_eg = org_egress_cap.min(2);

        let mut eff_au = req_au;
        let mut eff_tier = req_tier;
        let mut eff_eg = req_eg;
        let mut forbids: Vec<(&'static str, &'static str)> = Vec::new();
        let mut advice: Vec<&'static str> = Vec::new();
        let mut clamps: Vec<&'static str> = Vec::new();

        if org_active {
            if req_au > cap_au {
                eff_au = cap_au;
                clamps.push("autonomyMode");
                forbids.push((
                    "org-mdm-tighten-only-autonomy",
                    "Requested autonomy exceeds Org Lock ceiling; clamped to org ceiling.",
                ));
            }
            if req_tier > cap_tier {
                eff_tier = cap_tier;
                clamps.push("sandboxTier");
                forbids.push((
                    "org-mdm-tighten-only-sandbox",
                    "Requested sandbox tier weakens Org Lock ceiling; clamped to org ceiling.",
                ));
            }
            if req_eg > cap_eg {
                eff_eg = cap_eg;
                clamps.push("egressTier");
                forbids.push((
                    "org-mdm-tighten-only-egress",
                    "Requested egress tier exceeds Org Lock ceiling; clamped to org ceiling.",
                ));
            }
            if (org_flags & ORG_FLAG_REPO_LLM_BASE_URL) != 0 {
                forbids.push((
                    "org-mdm-repo-forbidden-llm-base-url",
                    "Repository config cannot override llm.base_url.",
                ));
            }
            if (org_flags & ORG_FLAG_REPO_HOOKS_DISABLE) != 0 {
                forbids.push((
                    "org-mdm-repo-forbidden-hooks-fail-closed",
                    "Repository config cannot set hooks.fail_closed to false.",
                ));
            }
            if (org_flags & ORG_FLAG_EMERGENCY_FREEZE) != 0 && action != 9 {
                forbids.push((
                    "org-mdm-emergency-freeze-1-of-3",
                    "Org emergency freeze blocks non-wallboard actions.",
                ));
            }
        }

        eval_baseline_invariants(
            principal,
            action,
            eff_au == 3,
            plan_readonly,
            eff_tier,
            eff_eg,
            flags,
            &mut forbids,
            &mut advice,
        );

        let approved = (flags & FLAG_HUMAN_APPROVED) != 0;
        let (rc, decision) = if !forbids.is_empty() {
            (2u32, "DENY")
        } else if !advice.is_empty() && !approved {
            (3u32, "REQUIRE_APPROVAL")
        } else {
            (1u32, "ALLOW")
        };

        let forbid_names: Vec<&'static str> = forbids.iter().map(|(id, _)| *id).collect();
        let mut forbid_ids = String::new();
        push_json_str_list(&mut forbid_ids, &forbid_names);
        let mut clamps_json = String::new();
        push_json_str_list(&mut clamps_json, &clamps);
        let mut advice_json = String::new();
        push_json_str_list(&mut advice_json, &advice);
        let mut explain_json = String::from("[");
        for (idx, (id, msg)) in forbids.iter().enumerate() {
            if idx > 0 {
                explain_json.push_str(", ");
            }
            explain_json.push_str("{\"rule\":\"");
            explain_json.push_str(id);
            explain_json.push_str("\",\"reason\":\"");
            explain_json.push_str(msg);
            explain_json.push_str("\"}");
        }
        explain_json.push(']');

        let receipt = format!(
            "{{\n  \"provenance\": \"Browser WASM · Sample Input\",\n  \"decision\": \"{decision}\",\n  \"principal\": \"{}\",\n  \"action\": \"{}\",\n  \"org_lock_active\": {org_active},\n  \"plan_readonly\": {plan_readonly},\n  \"requested_axes\": {{\n    \"autonomyMode\": \"{}\",\n    \"sandboxTier\": \"{}\",\n    \"egressTier\": \"{}\"\n  }},\n  \"effective_axes\": {{\n    \"autonomyMode\": \"{}\",\n    \"sandboxTier\": \"{}\",\n    \"egressTier\": \"{}\"\n  }},\n  \"org_clamps\": {clamps_json},\n  \"forbid_rules\": {forbid_ids},\n  \"advice\": {advice_json},\n  \"explanations\": {explain_json}\n}}",
            principal_name(principal),
            action_name(action),
            autonomy_lattice_name(req_au),
            tier_name(req_tier),
            egress_name(req_eg),
            autonomy_lattice_name(eff_au),
            tier_name(eff_tier),
            egress_name(eff_eg),
        );
        self.output = receipt.into_bytes();

        let status = if !forbids.is_empty() {
            format!(
                "DENY · {} rule(s): {} · 0 Hz idle",
                forbids.len(),
                forbid_names.join(", ")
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

    #[must_use]
    pub fn input_mut_ptr(&mut self) -> *mut u8 {
        self.input.as_mut_ptr()
    }

    #[must_use]
    pub fn input_cap(&self) -> usize {
        self.input.len()
    }

    /// Encodes a compact unsigned `SyncFrontierWaterline` read from `input[..len]`.
    ///
    /// Expected format: 4 newline-separated lines (`workspace_id`, `repo_head_oid_hex`,
    /// `crdt_frontier_blake3_hex`, `created_unix_secs`). Returns `1` OK, `2` error.
    pub fn optical_encode(&mut self, len: usize) -> u32 {
        let clamped = len.min(self.input.len());
        let raw = match core::str::from_utf8(&self.input[..clamped]) {
            Ok(s) => s,
            Err(_) => {
                self.set_optical_err("optical encode input is not valid UTF-8");
                return 2;
            }
        };
        let mut lines = raw.split('\n');
        let ws = lines.next().unwrap_or("").trim();
        let head = lines.next().unwrap_or("").trim();
        let crdt = lines.next().unwrap_or("").trim();
        let ts_s = lines.next().unwrap_or("1735000000").trim();
        let ts = if ts_s.is_empty() {
            1_735_000_000u64
        } else {
            match ts_s.parse::<u64>() {
                Ok(v) => v,
                Err(_) => {
                    self.set_optical_err("invalid created_unix_secs integer");
                    return 2;
                }
            }
        };
        match optical::encode_optical_sample(ws, head, crdt, ts) {
            Ok(res) => {
                let receipt = format!(
                    "{{\n  \"provenance\": \"Browser WASM · Sample Input\",\n  \"verdict\": \"ENCODED (UNSIGNED SAMPLE)\",\n  \"frame\": \"{}\",\n  \"frame_len\": {},\n  \"qr_version\": {},\n  \"qr_size\": {},\n  \"qr_path\": \"{}\",\n  \"commitment_sha256\": \"{}\",\n  \"signing_note\": \"Base45 carries no signature; detached ML-DSA-65+Ed25519 runs via srx bundle frontier.\"\n}}",
                    res.frame,
                    res.frame.len(),
                    res.qr.version,
                    res.qr.viewbox_size,
                    res.qr.path_d,
                    res.commitment_sha256,
                );
                self.output = receipt.into_bytes();
                self.status = format!(
                    "ENCODED · QR V{}-L ({}x{}) · {} chars · 0 Hz idle",
                    res.qr.version,
                    res.qr.modules,
                    res.qr.modules,
                    res.frame.len()
                )
                .into_bytes();
                1
            }
            Err(err) => {
                self.set_optical_err(err);
                2
            }
        }
    }

    /// Decodes and checks a pasted Base45 optical frame read from `input[..len]`.
    ///
    /// Expected format: `expected_sha256\nframe_text`. Returns `1` verified, `2` failed/tampered.
    pub fn optical_decode(&mut self, len: usize) -> u32 {
        let clamped = len.min(self.input.len());
        let raw = match core::str::from_utf8(&self.input[..clamped]) {
            Ok(s) => s,
            Err(_) => {
                self.set_optical_err("optical decode input is not valid UTF-8");
                return 2;
            }
        };
        let (expected, frame) = match raw.split_once('\n') {
            Some((a, b)) => (a, b),
            None => ("", raw),
        };
        let res = optical::decode_optical_frame(expected, frame);
        let wl_json = match res.waterline.as_ref() {
            Some(wl) => format!(
                "{{\"version\":{},\"workspace_id\":\"{}\",\"repo_head_oid_hex\":\"{}\",\"crdt_frontier_blake3_hex\":\"{}\",\"created_unix_secs\":{}}}",
                wl.version,
                wl.workspace_id,
                wl.repo_head_oid_hex,
                wl.crdt_frontier_blake3_hex,
                wl.created_unix_secs,
            ),
            None => "null".to_owned(),
        };
        let receipt = format!(
            "{{\n  \"provenance\": \"Browser WASM · Sample Input\",\n  \"verdict\": \"{}\",\n  \"commitment_match\": {},\n  \"expected_sha256\": \"{}\",\n  \"commitment_sha256\": \"{}\",\n  \"waterline\": {wl_json},\n  \"reason\": \"{}\",\n  \"signing_note\": \"Base45 carries no signature; detached ML-DSA-65+Ed25519 runs via srx bundle frontier.\"\n}}",
            res.verdict,
            res.commitment_match,
            res.expected_sha256,
            res.commitment_sha256,
            res.reason
        );
        self.output = receipt.into_bytes();
        self.status = format!("{} · {} · 0 Hz idle", res.verdict, res.reason).into_bytes();
        if res.verified { 1 } else { 2 }
    }

    fn set_optical_err(&mut self, msg: &str) {
        let receipt = format!(
            "{{\n  \"provenance\": \"Browser WASM · Sample Input\",\n  \"verdict\": \"ENCODE FAILED\",\n  \"reason\": \"{msg}\"\n}}"
        );
        self.output = receipt.into_bytes();
        self.status = format!("ENCODE FAILED · {msg} · 0 Hz idle").into_bytes();
    }

    /// Evaluates one Sensitive Vaults / Identity request (`inv-16a..inv-16f`, `ADR-0027`).
    ///
    /// Returns `1` = `ALLOW`, `2` = `DENY`.
    pub fn evaluate_vault(
        &mut self,
        action: u32,
        vault_kind: u32,
        trust_rank: u32,
        attestation_tier: u32,
        flags: u32,
    ) -> u32 {
        let (rc, receipt, status) =
            vault::evaluate_vault_request(action, vault_kind, trust_rank, attestation_tier, flags);
        self.output = receipt.into_bytes();
        self.status = status.into_bytes();
        rc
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
    fn org_mdm_tighten_only_lattice_and_freeze_flags() {
        let mut s = PolicyStudio::new();
        // Tighten-only clamp across all 3 axes.
        let rc = s.evaluate_with_org(
            0,
            1,
            3,
            2,
            2,
            FLAG_PINNED_ALLOWLIST,
            1,
            1,
            0,
            ORG_FLAG_ACTIVE,
        );
        let out = std::str::from_utf8(&s.output).unwrap_or("");
        assert_eq!(rc, 2);
        assert!(out.contains("Browser WASM · Sample Input"));
        assert!(out.contains("org-mdm-tighten-only-autonomy"));
        assert!(out.contains("org-mdm-tighten-only-sandbox"));
        assert!(out.contains("org-mdm-tighten-only-egress"));
        assert!(out.contains("\"autonomyMode\": \"PairXp\""));
        assert!(out.contains("\"sandboxTier\": \"Tier2OsSandbox\""));
        assert!(out.contains("\"egressTier\": \"AirgapLocal\""));

        // Forbidden repo keys: llm.base_url and hooks.fail_closed = false.
        let rc = s.evaluate_with_org(
            0,
            1,
            1,
            1,
            0,
            FLAG_PINNED_ALLOWLIST,
            2,
            1,
            1,
            ORG_FLAG_ACTIVE | ORG_FLAG_REPO_LLM_BASE_URL | ORG_FLAG_REPO_HOOKS_DISABLE,
        );
        let out = std::str::from_utf8(&s.output).unwrap_or("");
        assert_eq!(rc, 2);
        assert!(out.contains("org-mdm-repo-forbidden-llm-base-url"));
        assert!(out.contains("org-mdm-repo-forbidden-hooks-fail-closed"));

        // 1-of-3 emergency freeze denies WriteFile but allows ReadWallboard.
        let rc_write = s.evaluate_with_org(
            0,
            1,
            1,
            1,
            0,
            FLAG_PINNED_ALLOWLIST,
            2,
            1,
            1,
            ORG_FLAG_ACTIVE | ORG_FLAG_EMERGENCY_FREEZE,
        );
        assert_eq!(rc_write, 2);
        assert!(
            std::str::from_utf8(&s.output)
                .unwrap_or("")
                .contains("org-mdm-emergency-freeze-1-of-3")
        );
        let rc_wall = s.evaluate_with_org(
            4,
            9,
            1,
            1,
            0,
            0,
            2,
            1,
            1,
            ORG_FLAG_ACTIVE | ORG_FLAG_EMERGENCY_FREEZE,
        );
        assert_eq!(rc_wall, 1);

        // PlanReadOnly is orthogonal to PairXp and blocks writes.
        let rc_plan = s.evaluate_with_org(
            0,
            1,
            1,
            1,
            0,
            FLAG_PINNED_ALLOWLIST,
            2,
            1,
            1,
            ORG_FLAG_ACTIVE | ORG_FLAG_PLAN_READONLY,
        );
        assert_eq!(rc_plan, 2);
        let out = std::str::from_utf8(&s.output).unwrap_or("");
        assert!(out.contains("\"autonomyMode\": \"PairXp\""));
        assert!(out.contains("inv-9-plan-explore-readonly"));
    }

    #[test]
    fn boot_js_is_event_driven_and_safe() {
        let js = boot::STUDIO_BOOT_JS;
        assert!(js.len() <= 8192, "boot.js exceeds 8 KiB raw: {}", js.len());
        assert!(!js.contains("requestAnimationFrame"));
        assert!(!js.contains("setInterval"));
        assert!(!js.contains("innerHTML"));
        assert!(!js.contains(" eval("));
        assert!(!js.contains("new Function"));
        if let Some(pos) = js.find("fetch(") {
            let tail = &js[pos..];
            assert!(
                tail.contains("integrity:"),
                "fetch() in boot.js must pin SRI integrity"
            );
        }
    }

    #[test]
    fn unknown_discriminants_and_flags_deny_fail_closed() {
        let (rc, out, _) = eval_text(99, 2, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains(r#""principal": "Unknown""#));
        assert!(out.contains("inv-0-invalid-principal"));

        let (rc, out, _) = eval_text(5, 99, 0, 1, 1, 0);
        assert_eq!(rc, 2);
        assert!(out.contains(r#""action": "Unknown""#));
        assert!(out.contains("inv-0-invalid-action"));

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
