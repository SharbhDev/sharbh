//! Prompt-digest isolation and secret scrubbing guards for `srx-dream`.

use crate::budget::{DreamError, MAX_SCORE_MILLI};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{Sha256Digest, Sha384Digest};
use std::collections::BTreeMap;

/// Maximum byte length allowed for `candidate_id`.
pub const MAX_CANDIDATE_ID_BYTES: usize = 128;
/// Maximum byte length allowed for `diff_summary`.
pub const MAX_DIFF_SUMMARY_BYTES: usize = 2_048;
/// Maximum number of metadata entries attached to a [`CandidateProposal`].
pub const MAX_METADATA_ENTRIES: usize = 32;
/// Maximum byte length allowed for a metadata key.
pub const MAX_METADATA_KEY_BYTES: usize = 64;
/// Maximum byte length allowed for a metadata value.
pub const MAX_METADATA_VALUE_BYTES: usize = 1_024;

/// Metadata keys forbidden from carrying raw prompts or secrets across the boundary.
pub const FORBIDDEN_PROMPT_KEYS: &[&str] = &[
    "raw_prompt",
    "prompt",
    "system_prompt",
    "user_prompt",
    "messages",
    "transcript",
    "api_key",
    "secret",
    "password",
    "token",
    "bearer",
];

const EXTRA_FORBIDDEN_KEY_SUBSTRINGS: &[&str] = &[
    "apikey",
    "auth",
    "authorization",
    "cookie",
    "credential",
    "privatekey",
    "sshkey",
    "accesskey",
    "secretkey",
    "passwd",
    "passphrase",
    "clientsecret",
    "signingkey",
    "webhooksecret",
    "sessiontoken",
    "authtoken",
    "refreshtoken",
    "accesstoken",
    "pem",
    "jwt",
    "sessionid",
];

/// Candidate proposal emitted by a `CandidateProposer` using hashed prompt provenance only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateProposal {
    pub candidate_id: String,
    pub round: u32,
    pub tree_sha384: Sha384Digest,
    pub diff_summary: String,
    pub prompt_sha256: Sha256Digest,
    pub tokens_consumed: u64,
    pub wall_ms: u64,
    pub score_milli: u32,
    pub metadata: BTreeMap<String, String>,
}

/// Computes the domain-separated SHA-256 digest of a raw prompt so plaintext never persists.
pub fn compute_prompt_digest(raw_prompt: &str) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.dream.prompt/v1\0");
    hasher.update(raw_prompt.as_bytes());
    let out = hasher.finalize();
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&out);
    Sha256Digest(digest)
}

/// Verifies a candidate proposal contains zero raw prompt keys, secrets, or invalid bounds.
pub fn sanitize_proposal_for_admission(proposal: &CandidateProposal) -> Result<(), DreamError> {
    if proposal.candidate_id.trim().is_empty()
        || proposal.candidate_id.trim() != proposal.candidate_id
        || proposal.candidate_id.len() > MAX_CANDIDATE_ID_BYTES
        || proposal
            .candidate_id
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "candidate_id failed bounds or control-char check".to_owned(),
        ));
    }
    if proposal.diff_summary.len() > MAX_DIFF_SUMMARY_BYTES
        || proposal
            .diff_summary
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "diff_summary failed bounds or control-char check".to_owned(),
        ));
    }
    if proposal.score_milli > MAX_SCORE_MILLI {
        return Err(DreamError::InvalidBudget(format!(
            "score_milli={} exceeds {MAX_SCORE_MILLI}",
            proposal.score_milli
        )));
    }
    if proposal.tree_sha384.0 == [0u8; 48] {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "tree_sha384 must not be all-zero".to_owned(),
        ));
    }
    if proposal.prompt_sha256.0 == [0u8; 32] {
        return Err(DreamError::PromptOrSecretLeakDetected(
            "prompt_sha256 must not be all-zero".to_owned(),
        ));
    }
    if proposal.metadata.len() > MAX_METADATA_ENTRIES {
        return Err(DreamError::PromptOrSecretLeakDetected(format!(
            "metadata count {} exceeds {MAX_METADATA_ENTRIES}",
            proposal.metadata.len()
        )));
    }

    let matcher = LinearSecretMatcher::new();
    check_no_secret(&matcher, "candidate_id", &proposal.candidate_id)?;
    check_no_secret(&matcher, "diff_summary", &proposal.diff_summary)?;

    for (key, value) in &proposal.metadata {
        if key.trim().is_empty()
            || key.trim() != key
            || key.len() > MAX_METADATA_KEY_BYTES
            || key
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(DreamError::PromptOrSecretLeakDetected(
                "metadata key failed bounds or control-char check".to_owned(),
            ));
        }
        if value.len() > MAX_METADATA_VALUE_BYTES
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(DreamError::PromptOrSecretLeakDetected(
                "metadata value failed bounds or control-char check".to_owned(),
            ));
        }
        let normalized_key = normalize_metadata_key(key);
        let is_forbidden = FORBIDDEN_PROMPT_KEYS.iter().any(|banned| {
            let norm_banned = normalize_metadata_key(banned);
            normalized_key == norm_banned || normalized_key.contains(&norm_banned)
        }) || EXTRA_FORBIDDEN_KEY_SUBSTRINGS
            .iter()
            .any(|banned| normalized_key == *banned || normalized_key.contains(banned));
        if is_forbidden {
            return Err(DreamError::PromptOrSecretLeakDetected(format!(
                "forbidden metadata key '{key}'"
            )));
        }
        check_no_secret(&matcher, "metadata.key", key)?;
        check_no_secret(&matcher, "metadata.value", value)?;
    }

    Ok(())
}

fn normalize_metadata_key(raw: &str) -> String {
    raw.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn check_no_secret(
    matcher: &LinearSecretMatcher,
    field: &str,
    value: &str,
) -> Result<(), DreamError> {
    let cleaned: String = value
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    if matches!(
        matcher.scan(value.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) || matches!(
        matcher.scan(cleaned.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(DreamError::PromptOrSecretLeakDetected(format!(
            "secret detected in {field}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_proposal() -> CandidateProposal {
        CandidateProposal {
            candidate_id: "cand-1".to_owned(),
            round: 1,
            tree_sha384: Sha384Digest([0x11; 48]),
            diff_summary: "tighten bounds".to_owned(),
            prompt_sha256: Sha256Digest([0x22; 32]),
            tokens_consumed: 100,
            wall_ms: 50,
            score_milli: 750,
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn rejects_untrimmed_candidate_id_and_metadata_keys() {
        let mut bad_id = valid_proposal();
        bad_id.candidate_id = " cand-1".to_owned();
        assert!(sanitize_proposal_for_admission(&bad_id).is_err());

        let mut bad_key = valid_proposal();
        bad_key
            .metadata
            .insert(" note ".to_owned(), "clean".to_owned());
        assert!(sanitize_proposal_for_admission(&bad_key).is_err());

        assert!(sanitize_proposal_for_admission(&valid_proposal()).is_ok());
    }
}
