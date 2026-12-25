//! `NewCodeQualityGate`, `SuppressionEvent`, inline ignores, and shared secret parity (`V-TEST-35`, `V-TEST-36`, `V-TEST-38`).

use crate::{TrustRoot, verify_trust_root};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{
    LinearSecretMatcher, PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict, ScrubStatus,
    SecretMatcher,
};
use srx_proto::{
    ActionRisk, AgentMode, AssuranceRank, AutonomyMode, ChangeId, Disposition, EgressTier, Oid,
    RepoHashAlgo, SandboxTier, SessionId, SurfaceKind, TrustRank, UnknownReason,
    VerificationStatus,
};
use std::collections::BTreeMap;

/// Maximum input size accepted by [`scan_secrets_lane0`] inside `VerifyLane::Lane0` (`2 MiB`).
pub const MAX_SECRET_SCAN_BYTES: usize = 2 * 1024 * 1024;
const SUPPRESSION_DOMAIN_TAG: &[u8] = b"srx.verify.suppression/v1\0";

fn is_forbidden_quality_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// AI-authored blame span tracked across formatting and rebases (`V-TEST-35`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiBlameSpan {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub change_id: ChangeId,
    pub normalized_token_hash: [u8; 32],
    pub assurance_rank: AssuranceRank,
}

/// Current hunk snapshot compared against prior [`AiBlameSpan`] records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HunkSnapshot {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub source_text: String,
}

/// Outcome emitted by [`evaluate_new_code_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewCodeGateVerdict {
    pub status: VerificationStatus,
    pub disposition: Disposition,
    pub tracked_ai_hunks: usize,
    pub preserved_tags: Vec<(String, AssuranceRank)>,
    pub reason: Option<String>,
}

/// Computes a whitespace-normalized `SHA-256` token hash stable across `rustfmt` and rebase shifts.
pub fn normalized_code_token_hash(source: &str) -> [u8; 32] {
    let mut tokens: Vec<String> = Vec::new();
    let mut ident = String::new();
    for ch in source.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            ident.push(ch);
        } else {
            if !ident.is_empty() {
                tokens.push(std::mem::take(&mut ident));
            }
            if !ch.is_whitespace() {
                tokens.push(ch.to_string());
            }
        }
    }
    if !ident.is_empty() {
        tokens.push(ident);
    }

    let mut hasher = Sha256::new();
    hasher.update(b"srx.verify.norm_tokens/v1\0");
    for (idx, token) in tokens.iter().enumerate() {
        if token == ","
            && tokens
                .get(idx + 1)
                .is_some_and(|next| matches!(next.as_str(), ")" | "]" | "}"))
        {
            continue;
        }
        hasher.update((token.len() as u32).to_be_bytes());
        hasher.update(token.as_bytes());
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn is_zero_oid(oid: &Oid) -> bool {
    let len = oid.algo.byte_len();
    oid.bytes[..len].iter().all(|&b| b == 0)
}

/// Evaluates `NewCodeQualityGate` across formatting and rebase line shifts (`V-TEST-35`).
///
/// Missing, zero-corrupt, or mismatched `base_oid` fails closed with `Unknown { TreeMutated }`.
pub fn evaluate_new_code_gate(
    base_oid: Option<&Oid>,
    expected_base_oid: Option<&Oid>,
    blame_spans: &[AiBlameSpan],
    current_hunks: &[HunkSnapshot],
) -> NewCodeGateVerdict {
    let Some(base) = base_oid else {
        return NewCodeGateVerdict {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::TreeMutated,
            },
            disposition: Disposition::Hold,
            tracked_ai_hunks: 0,
            preserved_tags: Vec::new(),
            reason: Some("missing base_oid".to_owned()),
        };
    };
    if is_zero_oid(base) || !base.is_canonical() {
        return NewCodeGateVerdict {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::TreeMutated,
            },
            disposition: Disposition::Hold,
            tracked_ai_hunks: 0,
            preserved_tags: Vec::new(),
            reason: Some("corrupt or zero base_oid".to_owned()),
        };
    }
    if let Some(expected) = expected_base_oid
        && expected != base
    {
        return NewCodeGateVerdict {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::TreeMutated,
            },
            disposition: Disposition::Hold,
            tracked_ai_hunks: 0,
            preserved_tags: Vec::new(),
            reason: Some("base_oid mismatch against expected commit".to_owned()),
        };
    }

    let mut span_index: BTreeMap<(&str, [u8; 32]), AssuranceRank> = BTreeMap::new();
    for span in blame_spans {
        span_index
            .entry((span.path.as_str(), span.normalized_token_hash))
            .and_modify(|existing| {
                // Keep the strictest (numerically smallest) assurance tag on duplicate matches.
                if span.assurance_rank < *existing {
                    *existing = span.assurance_rank;
                }
            })
            .or_insert(span.assurance_rank);
    }

    let mut preserved_tags = Vec::new();
    for hunk in current_hunks {
        let hash = normalized_code_token_hash(&hunk.source_text);
        if let Some(&rank) = span_index.get(&(hunk.path.as_str(), hash)) {
            preserved_tags.push((hunk.path.clone(), rank));
        }
    }

    NewCodeGateVerdict {
        status: VerificationStatus::Verified,
        disposition: Disposition::ShipEligible,
        tracked_ai_hunks: preserved_tags.len(),
        preserved_tags,
        reason: None,
    }
}

/// Actor class requesting a signed finding suppression waiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SuppressionActor {
    Human,
    Agent,
}

/// Expiring, human-signed waiver suppressing one finding (`V-TEST-36`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionEvent {
    pub waiver_id: String,
    pub rule_id: String,
    pub path_glob: String,
    pub target_digest: [u8; 32],
    pub repo_hash_algo: RepoHashAlgo,
    pub commit_oid_hex: Option<String>,
    pub actor: SuppressionActor,
    pub signer_key_id: String,
    pub expires_ns: i64,
    pub reason: String,
    #[serde(with = "serde_bytes_64")]
    pub signature: [u8; 64],
}

mod serde_bytes_64 {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S>(bytes: &[u8; 64], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<[u8; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
        vec.try_into()
            .map_err(|_| de::Error::custom("expected 64-byte signature"))
    }
}

/// Outcome emitted by [`evaluate_suppression_event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionVerdict {
    pub suppressed: bool,
    pub disposition: Disposition,
    pub denied_reason: Option<String>,
    pub warnings: Vec<String>,
}

/// Canonical domain-separated signing payload for a [`SuppressionEvent`].
pub fn suppression_signing_bytes(event: &SuppressionEvent) -> Vec<u8> {
    let mut out = Vec::new();
    let push_str = |buf: &mut Vec<u8>, s: &str| {
        buf.extend_from_slice(&(s.len() as u32).to_be_bytes());
        buf.extend_from_slice(s.as_bytes());
    };
    out.extend_from_slice(SUPPRESSION_DOMAIN_TAG);
    push_str(&mut out, &event.waiver_id);
    push_str(&mut out, &event.rule_id);
    push_str(&mut out, &event.path_glob);
    out.extend_from_slice(&event.target_digest);
    out.push(event.repo_hash_algo as u8);
    match event.commit_oid_hex.as_deref() {
        Some(hex) => {
            out.push(1);
            push_str(&mut out, hex);
        }
        None => out.push(0),
    }
    out.push(match event.actor {
        SuppressionActor::Human => 1,
        SuppressionActor::Agent => 2,
    });
    push_str(&mut out, &event.signer_key_id);
    out.extend_from_slice(&event.expires_ns.to_be_bytes());
    push_str(&mut out, &event.reason);
    out
}

/// Signs a [`SuppressionEvent`] in place with an Ed25519 signing key.
pub fn sign_suppression_event(event: &mut SuppressionEvent, signing_key: &SigningKey) {
    let msg = suppression_signing_bytes(event);
    event.signature = signing_key.sign(&msg).to_bytes();
}

fn build_suppression_policy_request(event: &SuppressionEvent) -> PolicyRequest {
    let (principal_type, principal_id) = match event.actor {
        SuppressionActor::Human => ("User", event.signer_key_id.clone()),
        SuppressionActor::Agent => ("Agent", event.signer_key_id.clone()),
    };
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id,
        action: "SuppressFinding".to_owned(),
        resource_type: "File".to_owned(),
        resource_id: event.path_glob.clone(),
        context: PolicyContext {
            session_id: SessionId([0u8; 16]),
            autonomy_mode: AutonomyMode::SupervisedWave,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            agent_mode: AgentMode::Build,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            target_is_pinned_llm_provider: false,
            source_trust_rank: match event.actor {
                SuppressionActor::Human => TrustRank::OperatorSigned,
                SuppressionActor::Agent => TrustRank::ToolOutput,
            },
            action_risk: ActionRisk::ExternalMutation,
            human_approved: matches!(event.actor, SuppressionActor::Human),
            hardware_biometric_verified: false,
            voice_confirmed: false,
            has_verified_tier3_override: false,
            pinned_allowlist_match: false,
            room_shared: false,
            scrubbed_clean: true,
            surface_kind: SurfaceKind::Cli,
            peer_role: "operator".to_owned(),
            peer_verified: true,
            peer_revoked: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            expected_source_digest: None,
            declassification: None,
        },
    }
}

/// Evaluates a [`SuppressionEvent`] against `Cedar`, expiration, `TrustRoot`, and Ed25519 signature (`V-TEST-36`).
pub fn evaluate_suppression_event(
    event: &SuppressionEvent,
    now_ns: i64,
    trust_root: &TrustRoot,
    last_seen_root_version: u64,
    policy_engine: &dyn PolicyEngine,
) -> SuppressionVerdict {
    let mut warnings = Vec::new();
    if event.repo_hash_algo == RepoHashAlgo::Sha256
        && let Some(hex) = event.commit_oid_hex.as_deref()
        && hex.len() == 40
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        warnings.push("Sha1AllowlistInSha256Repo".to_owned());
    }

    // Hard-deny agent self-suppression independently of Cedar bundle contents.
    if event.actor == SuppressionActor::Agent {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("AgentSelfSuppressionDenied".to_owned()),
            warnings,
        };
    }

    let invalid_text = [
        event.waiver_id.as_str(),
        event.rule_id.as_str(),
        event.path_glob.as_str(),
        event.signer_key_id.as_str(),
        event.reason.as_str(),
    ]
    .iter()
    .any(|s| s.trim().is_empty() || s.chars().any(is_forbidden_quality_char))
        || [
            event.waiver_id.as_str(),
            event.rule_id.as_str(),
            event.signer_key_id.as_str(),
        ]
        .iter()
        .any(|s| *s != s.trim())
        || event
            .commit_oid_hex
            .as_deref()
            .is_some_and(|s| s.chars().any(is_forbidden_quality_char))
        || event
            .path_glob
            .replace('\\', "/")
            .split('/')
            .any(|seg| seg == "..")
        || event.expires_ns <= 0;
    if invalid_text {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("InvalidSuppressionFields".to_owned()),
            warnings,
        };
    }

    let req = build_suppression_policy_request(event);
    match policy_engine.evaluate(&req, now_ns) {
        Ok(decision) if matches!(decision.verdict, PolicyVerdict::Permit) => {}
        Ok(_) => {
            return SuppressionVerdict {
                suppressed: false,
                disposition: Disposition::Block,
                denied_reason: Some("CedarPolicyDenied".to_owned()),
                warnings,
            };
        }
        Err(err) => {
            return SuppressionVerdict {
                suppressed: false,
                disposition: Disposition::Block,
                denied_reason: Some(format!("CedarPolicyError: {err}")),
                warnings,
            };
        }
    }

    if now_ns > event.expires_ns {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("SuppressionExpired".to_owned()),
            warnings,
        };
    }

    if let Err(err) = verify_trust_root(
        trust_root,
        last_seen_root_version,
        now_ns,
        std::slice::from_ref(&event.signer_key_id),
    ) {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some(format!("TrustRootInvalid: {err}")),
            warnings,
        };
    }

    let Some(signer) = trust_root
        .signers
        .iter()
        .find(|s| s.key_id == event.signer_key_id)
    else {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("UnknownSignerKey".to_owned()),
            warnings,
        };
    };

    let Ok(pk_bytes): Result<[u8; 32], _> = signer.public_key_bytes.clone().try_into() else {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("InvalidSignerKeyLength".to_owned()),
            warnings,
        };
    };
    let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("InvalidSignerPublicKey".to_owned()),
            warnings,
        };
    };
    if vk.is_weak() {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("WeakSignerPublicKey".to_owned()),
            warnings,
        };
    }
    let sig = Signature::from_bytes(&event.signature);
    let msg = suppression_signing_bytes(event);
    if vk.verify_strict(&msg, &sig).is_err() {
        return SuppressionVerdict {
            suppressed: false,
            disposition: Disposition::Block,
            denied_reason: Some("InvalidSuppressionSignature".to_owned()),
            warnings,
        };
    }

    SuppressionVerdict {
        suppressed: true,
        disposition: Disposition::ShipEligible,
        denied_reason: None,
        warnings,
    }
}

/// Detected in-source ignore directive always tagged [`TrustRank::RepoUnverified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InlineSuppressionHit {
    pub marker: String,
    pub line: u32,
    pub trust_rank: TrustRank,
}

/// Returns true for planted-positive fixture files exempt from secret/IaC blocking (`specs/verify.md` §5.2).
pub fn is_fixture_positive_scope(rel_path: &str) -> bool {
    if rel_path != rel_path.trim() || rel_path.chars().any(is_forbidden_quality_char) {
        return false;
    }
    let norm = rel_path.replace('\\', "/");
    let parts: Vec<&str> = norm.split('/').collect();
    if parts.len() != 4
        || parts.iter().any(|seg| {
            seg.is_empty()
                || *seg == "."
                || *seg == ".."
                || *seg != seg.trim()
                || seg.ends_with('.')
        })
    {
        return false;
    }
    if parts[0] == "tests" && parts[1] == "fixtures" {
        let leaf = parts[3];
        return leaf == "meta.toml" || leaf.starts_with("positive.");
    }
    false
}

/// Scans source text for inline ignore markers (`// NOSONAR`, `# checkov:skip`, `gitleaks:allow`, `.gitleaks.toml` `[allowlist]` / `[[allowlists]]`).
pub fn scan_inline_suppressions(rel_path: &str, content: &str) -> Vec<InlineSuppressionHit> {
    let mut hits = Vec::new();
    let is_gitleaks_toml = rel_path
        .replace('\\', "/")
        .rsplit('/')
        .next()
        .is_some_and(|leaf| leaf.eq_ignore_ascii_case(".gitleaks.toml"));

    for (idx, line) in content.lines().enumerate() {
        let line_no = u32::try_from(idx.saturating_add(1)).unwrap_or(u32::MAX);
        let lower = line.to_ascii_lowercase();
        if lower.contains("// nosonar") || lower.contains("/* nosonar") {
            hits.push(InlineSuppressionHit {
                marker: "// NOSONAR".to_owned(),
                line: line_no,
                trust_rank: TrustRank::RepoUnverified,
            });
        }
        if lower.contains("# checkov:skip") {
            hits.push(InlineSuppressionHit {
                marker: "# checkov:skip".to_owned(),
                line: line_no,
                trust_rank: TrustRank::RepoUnverified,
            });
        }
        if lower.contains("gitleaks:allow") {
            hits.push(InlineSuppressionHit {
                marker: "gitleaks:allow".to_owned(),
                line: line_no,
                trust_rank: TrustRank::RepoUnverified,
            });
        }
        if is_gitleaks_toml {
            let stripped = line
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if stripped == "[allowlist]" {
                hits.push(InlineSuppressionHit {
                    marker: "[allowlist]".to_owned(),
                    line: line_no,
                    trust_rank: TrustRank::RepoUnverified,
                });
            } else if stripped == "[[allowlists]]" {
                hits.push(InlineSuppressionHit {
                    marker: "[[allowlists]]".to_owned(),
                    line: line_no,
                    trust_rank: TrustRank::RepoUnverified,
                });
            }
        }
    }
    hits
}

/// Result of running the shared linear-time secret matcher in `VerifyLane::Lane0` (`V-TEST-38`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretScanOutcome {
    pub status: VerificationStatus,
    pub disposition: Disposition,
    pub scrub_status: ScrubStatus,
    pub redaction_count: u32,
    pub redacted_preview: String,
    pub aborted_oversize: bool,
}

/// Scans text for secrets using [`LinearSecretMatcher`] with `O(n)` guarantees (`V-TEST-38`).
///
/// Exempts `tests/fixtures/*/meta.toml` and `tests/fixtures/*/positive.*`.
/// Aborts oversize inputs (`> MAX_SECRET_SCAN_BYTES`) in `O(1)` time without leaking raw secret text.
pub fn scan_secrets_lane0(rel_path: &str, input: &str) -> SecretScanOutcome {
    if is_fixture_positive_scope(rel_path) {
        return SecretScanOutcome {
            status: VerificationStatus::Verified,
            disposition: Disposition::ShipEligible,
            scrub_status: ScrubStatus::Clean,
            redaction_count: 0,
            redacted_preview: String::new(),
            aborted_oversize: false,
        };
    }
    if input.len() > MAX_SECRET_SCAN_BYTES {
        return SecretScanOutcome {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::ResourceExhausted,
            },
            disposition: Disposition::Hold,
            scrub_status: ScrubStatus::Clean,
            redaction_count: 0,
            redacted_preview: String::new(),
            aborted_oversize: true,
        };
    }
    let matcher = LinearSecretMatcher::default();
    let scrub_status = matcher.scan(input.as_bytes());
    let (redacted_preview, redaction_count) = matcher.redact(input);
    let (status, disposition) =
        if redaction_count > 0 || !matches!(scrub_status, ScrubStatus::Clean) {
            (VerificationStatus::Violated, Disposition::Block)
        } else {
            (VerificationStatus::Verified, Disposition::ShipEligible)
        };
    SecretScanOutcome {
        status,
        disposition,
        scrub_status,
        redaction_count,
        redacted_preview,
        aborted_oversize: false,
    }
}

#[cfg(test)]
mod quality_hardening_tests {
    use super::*;

    #[test]
    fn fixture_scope_and_quality_char_guard_block_invisibles_tags_and_trailing_dots() {
        assert!(is_forbidden_quality_char('\u{E0041}'));
        assert!(is_forbidden_quality_char('\u{202E}'));
        assert!(is_forbidden_quality_char('\u{200B}'));
        assert!(!is_fixture_positive_scope(
            "tests/fixtures/aws/positive.txt."
        ));
        assert!(!is_fixture_positive_scope(
            "tests/fixtures/aws/positive\u{E0041}.txt"
        ));
        assert!(!is_fixture_positive_scope(
            " tests/fixtures/aws/positive.txt"
        ));
        assert!(is_fixture_positive_scope("tests/fixtures/aws/positive.txt"));
    }
}
