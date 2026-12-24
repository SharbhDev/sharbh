//! Multi-account broker registry (`FF-030`), 13-provider quota parsing (`FF-031`),
//! and age-gated CLI updater (`FF-037`).

use crate::forges::verify_mutation_approval;
use crate::prompt::cached_secret_matcher;
use crate::types::{AccountProvider, AgentError, QuotaWindow};
use serde::{Deserialize, Serialize};
use srx_policy::{ScrubStatus, SecretMatcher};
use srx_proto::{ApprovalReceipt, EgressTier};
use std::collections::BTreeMap;

/// Default minimum release cooldown window (`7 days`) before CLI auto-updates (`FF-037`).
pub const DEFAULT_MIN_RELEASE_AGE_SECS: u64 = 7 * 86_400;
/// Maximum number of accounts permitted in [`MultiAccountRegistry`].
pub const MAX_REGISTERED_ACCOUNTS: usize = 256;
const MAX_ACCOUNT_ID_BYTES: usize = 128;
const MAX_BROKER_REF_BYTES: usize = 512;
const MAX_CLI_FIELD_BYTES: usize = 128;

const fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

/// One broker-backed account entry holding only an opaque secret reference (`FF-030`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSlot {
    pub account_id: String,
    pub provider: AccountProvider,
    pub broker_ref: String,
}

/// Registry enforcing opaque broker references (`aws://`, `op://`, `keychain://`) per account.
#[derive(Clone, Debug, Default)]
pub struct MultiAccountRegistry {
    slots: BTreeMap<String, AccountSlot>,
}

impl MultiAccountRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an account slot after rejecting raw plaintext secrets and invalid schemes.
    pub fn register(&mut self, slot: AccountSlot) -> Result<(), AgentError> {
        if slot.account_id.trim().is_empty()
            || slot.account_id.len() > MAX_ACCOUNT_ID_BYTES
            || slot
                .account_id
                .chars()
                .any(|c| c.is_control() || is_bidi_or_invisible(c))
        {
            return Err(AgentError::PolicyDenied {
                reason: "invalid account_id".to_owned(),
            });
        }
        if !self.slots.contains_key(&slot.account_id) && self.slots.len() >= MAX_REGISTERED_ACCOUNTS
        {
            return Err(AgentError::PolicyDenied {
                reason: "account registry cap reached".to_owned(),
            });
        }
        let r = slot.broker_ref.as_str();
        let rest = r
            .strip_prefix("aws://")
            .or_else(|| r.strip_prefix("op://"))
            .or_else(|| r.strip_prefix("keychain://"));
        let Some(rest) = rest else {
            return Err(AgentError::SecretBlocked);
        };
        if r.len() > MAX_BROKER_REF_BYTES
            || rest.is_empty()
            || rest.contains("..")
            || r.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || is_bidi_or_invisible(c)
                    || matches!(c, ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\')
            })
        {
            return Err(AgentError::SecretBlocked);
        }
        let matcher = cached_secret_matcher();
        if matches!(matcher.scan(r.as_bytes()), ScrubStatus::SecretFound { .. })
            || matches!(
                matcher.scan(slot.account_id.as_bytes()),
                ScrubStatus::SecretFound { .. }
            )
        {
            return Err(AgentError::SecretBlocked);
        }
        self.slots.insert(slot.account_id.clone(), slot);
        Ok(())
    }

    /// Lists all registered slots matching `provider`.
    pub fn accounts_for(&self, provider: AccountProvider) -> Vec<&AccountSlot> {
        self.slots
            .values()
            .filter(|s| s.provider == provider)
            .collect()
    }
}

fn header_u64(headers: &BTreeMap<String, String>, keys: &[&str]) -> Option<u64> {
    for &wanted in keys {
        if let Some((_, val)) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(wanted)) {
            let trimmed = val.trim();
            if !trimmed.is_empty()
                && trimmed.bytes().all(|b| b.is_ascii_digit())
                && let Ok(parsed) = trimmed.parse::<u64>()
            {
                return Some(parsed);
            }
        }
    }
    None
}

/// Parses rate-limit, token, and credit headers across all `13` supported providers (`FF-031`).
pub fn parse_provider_quota_headers(
    provider: AccountProvider,
    headers: &BTreeMap<String, String>,
    now_ns: i64,
) -> QuotaWindow {
    let remaining_requests = header_u64(
        headers,
        &[
            "anthropic-ratelimit-requests-remaining",
            "x-ratelimit-remaining-requests",
            "x-ratelimit-remaining",
        ],
    );
    let remaining_tokens = header_u64(
        headers,
        &[
            "anthropic-ratelimit-tokens-remaining",
            "x-ratelimit-remaining-tokens",
        ],
    );
    let reset_credits = header_u64(
        headers,
        &["x-credits-remaining", "x-ratelimit-credits-remaining"],
    );
    let retry_after_s =
        header_u64(headers, &["retry-after", "x-ratelimit-reset-seconds"]).unwrap_or(0);
    let reset_at_ns = now_ns.saturating_add(
        i64::try_from(retry_after_s.saturating_mul(1_000_000_000)).unwrap_or(i64::MAX),
    );
    QuotaWindow {
        provider_id: provider.as_str().to_owned(),
        remaining_requests,
        remaining_tokens,
        reset_credits,
        reset_at_ns,
    }
}

/// Policy enforced before managed external CLI updates (`FF-037`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliUpdatePolicy {
    pub min_release_age_secs: u64,
    pub require_provenance: bool,
    pub require_ignore_scripts: bool,
    pub require_user_opt_in: bool,
}

impl Default for CliUpdatePolicy {
    fn default() -> Self {
        Self {
            min_release_age_secs: DEFAULT_MIN_RELEASE_AGE_SECS,
            require_provenance: true,
            require_ignore_scripts: true,
            require_user_opt_in: true,
        }
    }
}

/// Candidate CLI release inspected by [`evaluate_cli_update`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliReleaseCandidate {
    pub cli_name: String,
    pub version: String,
    pub published_unix_secs: u64,
    pub provenance_verified: bool,
    pub ignore_scripts_enabled: bool,
    pub user_opted_in: bool,
}

/// Decision returned by [`evaluate_cli_update`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CliUpdateVerdict {
    Allowed,
    Denied { reason: String },
}

/// Evaluates a CLI update candidate against airgap, cooldown age, provenance, `--ignore-scripts`, and approval gates.
pub fn evaluate_cli_update(
    policy: &CliUpdatePolicy,
    candidate: &CliReleaseCandidate,
    now_unix_secs: u64,
    now_ns: i64,
    egress: EgressTier,
    approval: Option<&ApprovalReceipt>,
) -> CliUpdateVerdict {
    if egress == EgressTier::AirgapLocal {
        return CliUpdateVerdict::Denied {
            reason: "CLI updater downloads are blocked in AirgapLocal mode".to_owned(),
        };
    }
    for (label, val) in [
        ("cli_name", candidate.cli_name.as_str()),
        ("version", candidate.version.as_str()),
    ] {
        if val.trim().is_empty()
            || val.len() > MAX_CLI_FIELD_BYTES
            || val.starts_with('-')
            || val.contains("..")
            || val.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || is_bidi_or_invisible(c)
                    || matches!(
                        c,
                        '/' | '\\' | ';' | '|' | '&' | '$' | '`' | '\'' | '"' | '<' | '>'
                    )
            })
        {
            return CliUpdateVerdict::Denied {
                reason: format!("invalid CLI update {label}"),
            };
        }
    }
    if candidate.published_unix_secs == 0 {
        return CliUpdateVerdict::Denied {
            reason: "CLI release timestamp must be non-zero".to_owned(),
        };
    }
    if policy.require_user_opt_in && !candidate.user_opted_in {
        return CliUpdateVerdict::Denied {
            reason: "CLI update requires explicit user opt-in".to_owned(),
        };
    }
    if let Err(err) = verify_mutation_approval(approval, now_ns) {
        return CliUpdateVerdict::Denied {
            reason: err.to_string(),
        };
    }
    if policy.require_ignore_scripts && !candidate.ignore_scripts_enabled {
        return CliUpdateVerdict::Denied {
            reason: "CLI update requires --ignore-scripts".to_owned(),
        };
    }
    if policy.require_provenance && !candidate.provenance_verified {
        return CliUpdateVerdict::Denied {
            reason: "CLI update requires verified Sigstore or SSHSIG provenance".to_owned(),
        };
    }
    if candidate.published_unix_secs > now_unix_secs {
        return CliUpdateVerdict::Denied {
            reason: "CLI release timestamp is in the future".to_owned(),
        };
    }
    let age_secs = now_unix_secs.saturating_sub(candidate.published_unix_secs);
    if age_secs < policy.min_release_age_secs {
        return CliUpdateVerdict::Denied {
            reason: format!(
                "CLI release age {age_secs}s is below required cooldown {}s",
                policy.min_release_age_secs
            ),
        };
    }
    CliUpdateVerdict::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_proto::{ApprovalDecision, ContentDigest, HardwareSig, SessionId, Sha256Digest};

    fn dummy_approval(expires_ns: i64) -> ApprovalReceipt {
        ApprovalReceipt {
            receipt_id: [1u8; 16],
            host_node_id: [2u8; 32],
            device_id: [3u8; 16],
            session_id: SessionId([4u8; 16]),
            request_id: [5u8; 16],
            challenge_nonce: [6u8; 32],
            card_display_digest: Sha256Digest([7u8; 32]),
            action_digest: ContentDigest([8u8; 32]),
            decision: ApprovalDecision::ApproveOnce,
            expires_ns,
            signature: HardwareSig::Ed25519([9u8; 64]),
        }
    }

    #[test]
    fn account_registry_and_headers_reject_bidi_and_signed_counts() {
        let mut reg = MultiAccountRegistry::new();
        assert!(
            reg.register(AccountSlot {
                account_id: "acct\u{202E}1".to_owned(),
                provider: AccountProvider::Claude,
                broker_ref: "aws://us-east-1/acct#tok".to_owned(),
            })
            .is_err()
        );
        assert!(
            reg.register(AccountSlot {
                account_id: "acct-1".to_owned(),
                provider: AccountProvider::Claude,
                broker_ref: "aws://us-east-1/\u{200B}acct#tok".to_owned(),
            })
            .is_err()
        );

        let mut headers = BTreeMap::new();
        headers.insert("x-ratelimit-remaining".to_owned(), "+50".to_owned());
        headers.insert("retry-after".to_owned(), "+10".to_owned());
        let quota = parse_provider_quota_headers(AccountProvider::Claude, &headers, 1_000);
        assert_eq!(quota.remaining_requests, None);
        assert_eq!(quota.reset_at_ns, 1_000);
    }

    #[test]
    fn evaluate_cli_update_blocks_flag_shell_and_bidi_injection() {
        let policy = CliUpdatePolicy::default();
        let approval = dummy_approval(10_000);
        for (cli_name, version) in [
            ("--registry=https://evil.example", "1.0.0"),
            ("codex", "--preid=evil"),
            ("codex;rm", "1.0.0"),
            ("codex", "1.0.0\u{202E}"),
        ] {
            let cand = CliReleaseCandidate {
                cli_name: cli_name.to_owned(),
                version: version.to_owned(),
                published_unix_secs: 1_000,
                provenance_verified: true,
                ignore_scripts_enabled: true,
                user_opted_in: true,
            };
            assert!(
                matches!(
                    evaluate_cli_update(
                        &policy,
                        &cand,
                        1_000 + DEFAULT_MIN_RELEASE_AGE_SECS + 10,
                        5_000,
                        EgressTier::InternetRelay,
                        Some(&approval),
                    ),
                    CliUpdateVerdict::Denied { .. }
                ),
                "expected denied for cli_name={cli_name:?} version={version:?}"
            );
        }
    }
}
