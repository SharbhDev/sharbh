//! Proxy-side broker secret reference parser and resolver (`FF-012`).
//!
//! Keeps all credential values strictly inside the host broker boundary; only opaque
//! references (`aws://`, `op://`, `keychain://`) cross into configs or child planners.

use crate::SandboxError;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

/// Maximum byte length allowed for any raw broker reference URI.
pub const MAX_BROKER_REF_BYTES: usize = 512;

/// Maximum byte length allowed for one resolved broker secret value.
pub const MAX_BROKER_SECRET_BYTES: usize = 64 * 1024;

/// Returns `true` for ASCII C0/DEL, C1 controls, BiDi override/isolate markers, and zero-width chars.
pub(crate) const fn is_bidi_or_invisible_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{0000}'..='\u{001F}'
            | '\u{007F}'
            | '\u{0080}'..='\u{009F}'
            | '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Parsed opaque credential reference resolved strictly inside `srx-proxy --broker`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BrokerSecretRef {
    /// AWS Secrets Manager reference (`aws://<region>/<secret-id>[#<json-key>]`).
    AwsSecretsManager {
        region: String,
        secret_id: String,
        json_key: Option<String>,
    },
    /// 1Password reference (`op://<vault>/<item>/<field>`).
    OnePassword {
        vault: String,
        item: String,
        field: String,
    },
    /// OS Keychain reference (`keychain://<service>/<account>`).
    OsKeychain { service: String, account: String },
}

impl BrokerSecretRef {
    /// Returns a redacted opaque identifier string safe for audit logs and UI cards.
    pub fn redacted_label(&self) -> String {
        match self {
            Self::AwsSecretsManager {
                region,
                secret_id,
                json_key,
            } => match json_key {
                Some(key) => format!("aws://{region}/{secret_id}#{key}"),
                None => format!("aws://{region}/{secret_id}"),
            },
            Self::OnePassword { vault, item, field } => format!("op://{vault}/{item}/{field}"),
            Self::OsKeychain { service, account } => format!("keychain://{service}/{account}"),
        }
    }
}

fn validate_segment(label: &str, seg: &str) -> Result<(), SandboxError> {
    if seg.is_empty()
        || seg.len() > 128
        || seg == "."
        || seg == ".."
        || seg.starts_with('-')
        || seg.contains("..")
        || seg.chars().any(|c| {
            c.is_whitespace()
                || is_bidi_or_invisible_control(c)
                || matches!(
                    c,
                    ';' | '|'
                        | '&'
                        | '$'
                        | '`'
                        | '<'
                        | '>'
                        | '\\'
                        | '\''
                        | '"'
                        | '?'
                        | '#'
                        | '%'
                        | '*'
                        | '!'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                )
        })
    {
        return Err(SandboxError::PolicyDenied(format!(
            "invalid broker reference {label} segment"
        )));
    }
    Ok(())
}

fn validate_aws_region(region: &str) -> Result<(), SandboxError> {
    let bytes = region.as_bytes();
    if !(2..=32).contains(&bytes.len())
        || !bytes[0].is_ascii_lowercase()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !region.contains('-')
        || region.contains("--")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return Err(SandboxError::PolicyDenied(
            "invalid aws:// broker region identifier".to_owned(),
        ));
    }
    Ok(())
}

/// Parses and validates an opaque `aws://`, `op://`, or `keychain://` credential reference.
///
/// Rejects plaintext secrets, path traversal, shell metacharacters, whitespace, and control chars.
pub fn parse_broker_secret_ref(raw: &str) -> Result<BrokerSecretRef, SandboxError> {
    if raw.is_empty() || raw.len() > MAX_BROKER_REF_BYTES {
        return Err(SandboxError::PolicyDenied(
            "broker reference length out of bounds".to_owned(),
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(SandboxError::PolicyDenied(
            "broker reference must not contain whitespace or control characters".to_owned(),
        ));
    }
    let matcher = LinearSecretMatcher::new();
    if matches!(
        matcher.scan(raw.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(SandboxError::PolicyDenied(
            "broker reference must not contain a plaintext secret".to_owned(),
        ));
    }

    if let Some(rest) = raw.strip_prefix("aws://") {
        let (path_part, json_key) = match rest.split_once('#') {
            Some((p, k)) => {
                validate_segment("json_key", k)?;
                (p, Some(k.to_owned()))
            }
            None => (rest, None),
        };
        let (region, secret_id) = path_part.split_once('/').ok_or_else(|| {
            SandboxError::PolicyDenied(
                "aws:// broker reference requires <region>/<secret-id>".to_owned(),
            )
        })?;
        validate_segment("region", region)?;
        validate_aws_region(region)?;
        if secret_id.is_empty() {
            return Err(SandboxError::PolicyDenied(
                "aws:// broker reference requires non-empty secret-id".to_owned(),
            ));
        }
        for seg in secret_id.split('/') {
            validate_segment("secret_id", seg)?;
        }
        Ok(BrokerSecretRef::AwsSecretsManager {
            region: region.to_owned(),
            secret_id: secret_id.to_owned(),
            json_key,
        })
    } else if let Some(rest) = raw.strip_prefix("op://") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 3 {
            return Err(SandboxError::PolicyDenied(
                "op:// broker reference requires <vault>/<item>/<field>".to_owned(),
            ));
        }
        validate_segment("vault", parts[0])?;
        validate_segment("item", parts[1])?;
        validate_segment("field", parts[2])?;
        Ok(BrokerSecretRef::OnePassword {
            vault: parts[0].to_owned(),
            item: parts[1].to_owned(),
            field: parts[2].to_owned(),
        })
    } else if let Some(rest) = raw.strip_prefix("keychain://") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2 {
            return Err(SandboxError::PolicyDenied(
                "keychain:// broker reference requires <service>/<account>".to_owned(),
            ));
        }
        validate_segment("service", parts[0])?;
        validate_segment("account", parts[1])?;
        Ok(BrokerSecretRef::OsKeychain {
            service: parts[0].to_owned(),
            account: parts[1].to_owned(),
        })
    } else {
        Err(SandboxError::PolicyDenied(
            "unsupported broker reference scheme (expected aws://, op://, or keychain://)"
                .to_owned(),
        ))
    }
}

/// Resolves validated [`BrokerSecretRef`] values strictly inside the host broker process.
pub trait BrokerSecretResolver: Send + Sync {
    fn resolve(&self, reference: &BrokerSecretRef) -> Result<String, SandboxError>;
}

/// In-memory [`BrokerSecretResolver`] for tests and explicit broker fixture injection.
#[derive(Default)]
pub struct InMemoryBrokerResolver {
    secrets: BTreeMap<String, Zeroizing<String>>,
}

impl InMemoryBrokerResolver {
    /// Creates an empty broker secret map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret under a validated opaque reference without echoing the value in errors.
    pub fn insert(&mut self, raw_ref: &str, value: impl Into<String>) -> Result<(), SandboxError> {
        let parsed = parse_broker_secret_ref(raw_ref)?;
        let secret = Zeroizing::new(value.into());
        if secret.is_empty() || secret.len() > MAX_BROKER_SECRET_BYTES || secret.contains('\0') {
            return Err(SandboxError::PolicyDenied(
                "broker secret value must be non-empty, NUL-free, and within size limits"
                    .to_owned(),
            ));
        }
        self.secrets.insert(parsed.redacted_label(), secret);
        Ok(())
    }
}

impl BrokerSecretResolver for InMemoryBrokerResolver {
    fn resolve(&self, reference: &BrokerSecretRef) -> Result<String, SandboxError> {
        let label = reference.redacted_label();
        self.secrets
            .get(&label)
            .map(|v| v.as_str().to_owned())
            .ok_or_else(|| {
                SandboxError::PolicyDenied(format!("broker reference not found: {label}"))
            })
    }
}

#[cfg(test)]
mod broker_hardening_tests {
    use super::*;

    #[test]
    fn rejects_unicode_tags_hangul_fillers_and_numeric_aws_regions() {
        assert!(parse_broker_secret_ref("op://vault/item/field\u{E0001}").is_err());
        assert!(parse_broker_secret_ref("keychain://svc/acc\u{3164}").is_err());
        assert!(parse_broker_secret_ref("aws://12-34/my-secret").is_err());
        assert!(parse_broker_secret_ref("aws://us-east-1/my-secret").is_ok());
    }
}
