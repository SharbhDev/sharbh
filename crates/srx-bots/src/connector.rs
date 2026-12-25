//! Local-direct connector isolation, iMessage `Interop` guards, `local_automations`
//! trigger rate-limiting, and `srx-relay bridge` codec (`FF-034`, `FF-102`, `FF-103`).

use crate::{
    BotError, WebhookConfig, WebhookVerifier, importer::scrub_bot_secrets, is_invisible_format,
    validate_ident, validate_no_symlink_ancestors,
};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{EgressTier, TrustRank};
use srx_store::{KernelStore, LocalAutomationRecord};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

/// Maximum distinct automation rate-limit buckets tracked in memory.
pub const MAX_AUTOMATION_BUCKETS: usize = 1_024;

/// Supported local-direct connectors whose tokens stay inside `srx-proxy --broker` (`FF-102`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalConnectorKind {
    Telegram,
    FeishuLark,
    GoogleWorkspace,
    IMessageInterop,
}

/// Supported self-hosted `srx-relay bridge` platforms (`FF-103`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayBridgeKind {
    Slack,
    Discord,
    GitHub,
    Linear,
}

/// Indirect credential reference resolved strictly inside `srx-proxy --broker`.
/// Plaintext tokens are refused by [`BrokerTokenRef::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerTokenRef {
    pub broker_socket: PathBuf,
    pub keychain_ref: String,
    pub allowed_host: String,
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    trimmed.split('.').all(|label| {
        if label.is_empty() {
            return false;
        }
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

impl BrokerTokenRef {
    /// Enforces `srx-proxy --broker` indirection and refuses literal secrets or local hosts.
    pub fn validate(&self, matcher: &LinearSecretMatcher) -> Result<(), BotError> {
        if self.broker_socket.as_os_str().is_empty()
            || !self.broker_socket.is_absolute()
            || self
                .broker_socket
                .components()
                .any(|c| matches!(c, Component::ParentDir))
            || self
                .broker_socket
                .to_string_lossy()
                .chars()
                .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            return Err(BotError::BrokerViolation(
                "broker_socket must be absolute without parent traversal, control, or BiDi chars"
                    .to_owned(),
            ));
        }
        validate_ident("keychain_ref", &self.keychain_ref, 256)?;
        let Some(keychain_suffix) = self.keychain_ref.strip_prefix("keychain:") else {
            return Err(BotError::BrokerViolation(
                "keychain_ref must start with 'keychain:'".to_owned(),
            ));
        };
        if keychain_suffix.trim().is_empty() || keychain_suffix.trim() != keychain_suffix {
            return Err(BotError::BrokerViolation(
                "keychain_ref must include a non-empty trimmed key identifier".to_owned(),
            ));
        }
        let cleaned_ref: String = self
            .keychain_ref
            .chars()
            .filter(|c| !crate::is_invisible_format(*c))
            .collect();
        if matches!(
            matcher.scan(cleaned_ref.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || scrub_bot_secrets(&self.keychain_ref, matcher).1 > 0
        {
            return Err(BotError::BrokerViolation(
                "literal secret refused in keychain_ref".to_owned(),
            ));
        }

        if self
            .allowed_host
            .chars()
            .any(|c| char::is_control(c) || is_invisible_format(c))
        {
            return Err(BotError::BrokerViolation(
                "allowed_host must not contain control or BiDi characters".to_owned(),
            ));
        }
        if self.allowed_host.trim() != self.allowed_host {
            return Err(BotError::BrokerViolation(
                "allowed_host must not have leading or trailing whitespace".to_owned(),
            ));
        }
        let host_trimmed = self.allowed_host.to_ascii_lowercase();
        let host = host_trimmed.trim_end_matches('.');
        let invalid_label = host.split('.').any(|lbl| {
            lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-')
        });
        let valid_chars = host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'));
        if host.is_empty() || host.len() > 253 || invalid_label || !valid_chars {
            return Err(BotError::BrokerViolation(
                "allowed_host must be an exact DNS hostname without wildcards or ports".to_owned(),
            ));
        }
        let numeric_tld = host
            .rsplit('.')
            .next()
            .is_some_and(|tld| !tld.is_empty() && tld.bytes().all(|b| b.is_ascii_digit()));
        if !host.contains('.')
            || host == "localhost"
            || host.ends_with(".localhost")
            || host.ends_with(".localdomain")
            || host.ends_with(".local")
            || host.ends_with(".internal")
            || host.ends_with(".home.arpa")
            || host.ends_with(".lan")
            || numeric_tld
            || host.parse::<IpAddr>().is_ok()
            || is_non_canonical_numeric_ipv4(host)
        {
            return Err(BotError::BrokerViolation(
                "allowed_host must be a public multi-label DNS hostname, not localhost, internal, or raw/numeric IP literal".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Opt-in macOS iMessage `Interop` transport. Direct `chat.db` reads are forbidden.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IMessageTransport {
    AppleScript,
    Shortcuts,
}

/// Opt-in iMessage `Interop` configuration. Disabled by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IMessageInteropConfig {
    pub opt_in_enabled: bool,
    pub transport: IMessageTransport,
}

impl Default for IMessageInteropConfig {
    fn default() -> Self {
        Self {
            opt_in_enabled: false,
            transport: IMessageTransport::AppleScript,
        }
    }
}

/// Always rejects `chat.db`, `Library/Messages`, and Full Disk Access requests.
pub fn validate_imessage_access(
    cfg: &IMessageInteropConfig,
    path: Option<&Path>,
    request_full_disk_access: bool,
) -> Result<(), BotError> {
    if request_full_disk_access {
        return Err(BotError::ForbiddenChatDb(
            "Full Disk Access is never requested or permitted".to_owned(),
        ));
    }
    if let Some(p) = path {
        let raw = p.to_string_lossy();
        if p.as_os_str().is_empty()
            || raw
                .chars()
                .any(|c| char::is_control(c) || is_invisible_format(c))
            || p.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(BotError::ForbiddenChatDb(format!(
                "unsafe path rejected for iMessage access '{}'",
                p.display()
            )));
        }
        let lower = raw.to_ascii_lowercase();
        if lower.contains("chat.db")
            || lower.contains("sms.db")
            || lower.contains("messages.db")
            || lower.contains("library/messages")
            || lower.contains("library\\messages")
        {
            return Err(BotError::ForbiddenChatDb(format!(
                "direct Messages DB access refused for '{}'",
                p.display()
            )));
        }
        validate_no_symlink_ancestors(p).map_err(|e| BotError::ForbiddenChatDb(e.to_string()))?;
        if let Ok(canon) = std::fs::canonicalize(p) {
            let canon_lower = canon.to_string_lossy().to_ascii_lowercase();
            if canon_lower.contains("chat.db")
                || canon_lower.contains("sms.db")
                || canon_lower.contains("messages.db")
                || canon_lower.contains("library/messages")
                || canon_lower.contains("library\\messages")
            {
                return Err(BotError::ForbiddenChatDb(format!(
                    "direct Messages DB access refused for '{}'",
                    p.display()
                )));
            }
        }
    }
    if !cfg.opt_in_enabled {
        return Err(BotError::PolicyDenied(
            "iMessage Interop is opt-in and disabled by default".to_owned(),
        ));
    }
    Ok(())
}

/// Outcome returned by [`AutomationTriggerGate::evaluate_and_record`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutomationDecision {
    pub automation_id: [u8; 16],
    pub allowed: bool,
    pub effective_egress: EgressTier,
    pub trust_rank: TrustRank,
}

/// Rate-limited gate over `local_automations` and `bot_triggers` in `KernelStore` (`FF-034`).
#[derive(Debug)]
pub struct AutomationTriggerGate {
    min_interval_ns: i64,
    max_fires_per_hour: u32,
    hourly_buckets: BTreeMap<[u8; 16], (i64, u32)>,
}

impl AutomationTriggerGate {
    pub fn new(min_interval_ns: i64, max_fires_per_hour: u32) -> Result<Self, BotError> {
        if min_interval_ns < 0 || max_fires_per_hour == 0 {
            return Err(BotError::InvalidInput(
                "min_interval_ns must be >= 0 and max_fires_per_hour >= 1".to_owned(),
            ));
        }
        Ok(Self {
            min_interval_ns,
            max_fires_per_hour,
            hourly_buckets: BTreeMap::new(),
        })
    }

    /// Checks enabled state, `AirgapLocal` ceiling, cooldown, and hourly cap, then records fire.
    pub fn evaluate_and_record(
        &mut self,
        store: &KernelStore,
        automation: &LocalAutomationRecord,
        host_egress: EgressTier,
        source_kind: &str,
        now_ns: i64,
    ) -> Result<AutomationDecision, BotError> {
        validate_ident("source_kind", source_kind, 64)?;
        if !automation.enabled {
            return Err(BotError::PolicyDenied(
                "automation trigger is disabled".to_owned(),
            ));
        }
        let rec_egress = match automation.egress_tier {
            0 => EgressTier::AirgapLocal,
            1 => EgressTier::LanVpnMesh,
            2 => EgressTier::InternetRelay,
            other => {
                return Err(BotError::InvalidInput(format!(
                    "invalid automation egress_tier {other}"
                )));
            }
        };
        let effective_egress = rec_egress.min(host_egress);
        let norm_source = source_kind.trim().to_ascii_lowercase();
        let is_local = matches!(
            norm_source.as_str(),
            "schedule" | "cron" | "timer" | "local" | "fs_watch" | "git_hook"
        );
        let is_network = !is_local;
        if is_network && effective_egress == EgressTier::AirgapLocal {
            return Err(BotError::AirgapBlocked(format!(
                "source '{source_kind}' blocked in AirgapLocal mode"
            )));
        }
        if let Some(last) = automation.last_run_ns
            && now_ns.saturating_sub(last) < self.min_interval_ns
        {
            return Err(BotError::RateLimited(
                "automation trigger within cooldown window".to_owned(),
            ));
        }
        let hour_ns = 3_600_000_000_000i64;
        self.hourly_buckets
            .retain(|_, (start, _)| now_ns.saturating_sub(*start) < hour_ns);
        if !self.hourly_buckets.contains_key(&automation.automation_id)
            && self.hourly_buckets.len() >= MAX_AUTOMATION_BUCKETS
        {
            return Err(BotError::RateLimited(format!(
                "automation rate-limit bucket capacity ({MAX_AUTOMATION_BUCKETS}) reached"
            )));
        }
        let bucket = self
            .hourly_buckets
            .entry(automation.automation_id)
            .or_insert((now_ns, 0));
        if now_ns.saturating_sub(bucket.0) >= hour_ns {
            *bucket = (now_ns, 0);
        }
        if bucket.1 >= self.max_fires_per_hour {
            return Err(BotError::RateLimited(format!(
                "automation exceeded {} fires/hour",
                self.max_fires_per_hour
            )));
        }
        bucket.1 = bucket.1.saturating_add(1);
        store
            .mark_local_automation_run(automation.automation_id, now_ns)
            .map_err(|e| BotError::Storage(e.to_string()))?;

        let trust_rank = if is_network {
            TrustRank::UntrustedExternal
        } else {
            TrustRank::ToolOutput
        };
        Ok(AutomationDecision {
            automation_id: automation.automation_id,
            allowed: true,
            effective_egress,
            trust_rank,
        })
    }
}

/// Verified, secret-scrubbed event received through `srx-relay bridge` (`FF-103`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBridgeEvent {
    pub event_id: String,
    pub platform: RelayBridgeKind,
    pub bot_id: String,
    pub channel_id: String,
    pub sender_id: String,
    pub timestamp_secs: i64,
    pub redacted_payload: String,
    pub secrets_scrubbed: u32,
    pub trust_rank: TrustRank,
}

/// Signs and verifies `srx-relay bridge` payloads using constant-time HMAC-SHA256.
#[derive(Debug)]
pub struct RelayBridgeCodec {
    verifier: WebhookVerifier,
}

impl RelayBridgeCodec {
    pub fn new(cfg: WebhookConfig) -> Self {
        Self {
            verifier: WebhookVerifier::new(cfg),
        }
    }

    /// Computes the HMAC-SHA256 signature for an outbound bridge payload.
    pub fn sign_payload(
        &self,
        timestamp_secs: i64,
        event_id: &str,
        payload_json: &str,
    ) -> Result<String, BotError> {
        self.verifier
            .compute_signature_hex(timestamp_secs, event_id, payload_json.as_bytes())
    }

    /// Verifies signature and replay window, scrubs secrets, and clamps to `UntrustedExternal`.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_inbound(
        &mut self,
        event_id: &str,
        platform: RelayBridgeKind,
        bot_id: &str,
        channel_id: &str,
        sender_id: &str,
        timestamp_secs: i64,
        payload_json: &str,
        hmac_hex: &str,
        now_secs: i64,
        matcher: &LinearSecretMatcher,
    ) -> Result<VerifiedBridgeEvent, BotError> {
        for (field, val) in [
            ("bot_id", bot_id),
            ("channel_id", channel_id),
            ("sender_id", sender_id),
        ] {
            validate_ident(field, val, 128)?;
            if matches!(
                matcher.scan(val.as_bytes()),
                ScrubStatus::SecretFound { .. }
            ) || scrub_bot_secrets(val, matcher).1 > 0
            {
                return Err(BotError::BrokerViolation(format!(
                    "literal secret refused in bridge {field}"
                )));
            }
        }
        let verified = self.verifier.verify(
            timestamp_secs,
            event_id,
            hmac_hex,
            payload_json.as_bytes(),
            now_secs,
        )?;
        let (redacted_payload, secrets_scrubbed) = scrub_bot_secrets(payload_json, matcher);
        Ok(VerifiedBridgeEvent {
            event_id: verified.nonce,
            platform,
            bot_id: bot_id.to_owned(),
            channel_id: channel_id.to_owned(),
            sender_id: sender_id.to_owned(),
            timestamp_secs: verified.timestamp_secs,
            redacted_payload,
            secrets_scrubbed,
            trust_rank: TrustRank::UntrustedExternal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broker_token_ref_rejects_empty_keychain_suffix_untrimmed_localdomain_and_numeric_tld() {
        let matcher = LinearSecretMatcher::new();
        for (kc, host) in [
            ("keychain:", "api.telegram.org"),
            ("keychain: ", "api.telegram.org"),
            ("keychain: tok", "api.telegram.org"),
            ("keychain:tok", " api.telegram.org "),
            ("keychain:tok", "host.localdomain"),
            ("keychain:tok", "evil.123"),
        ] {
            let token_ref = BrokerTokenRef {
                broker_socket: PathBuf::from("/run/srx-proxy.sock"),
                keychain_ref: kc.to_owned(),
                allowed_host: host.to_owned(),
            };
            assert!(
                matches!(
                    token_ref.validate(&matcher),
                    Err(BotError::BrokerViolation(_) | BotError::InvalidInput(_))
                ),
                "expected rejection for ({kc:?}, {host:?})"
            );
        }
    }

    #[test]
    fn relay_bridge_rejects_secret_embedded_in_metadata_identifiers() -> Result<(), BotError> {
        let matcher = LinearSecretMatcher::new();
        let cfg = WebhookConfig::new(b"bridge-test-secret".to_vec())?;
        let mut codec = RelayBridgeCodec::new(cfg);
        let payload = r#"{"text":"hello"}"#;
        let sig = codec.sign_payload(1_000, "evt-1", payload)?;
        let res = codec.verify_inbound(
            "evt-1",
            RelayBridgeKind::Slack,
            "bot-1",
            "chan-1",
            "ghp_1234567890abcdefghijklmnop",
            1_000,
            payload,
            &sig,
            1_005,
            &matcher,
        );
        assert!(matches!(res, Err(BotError::BrokerViolation(_))));
        Ok(())
    }
}
