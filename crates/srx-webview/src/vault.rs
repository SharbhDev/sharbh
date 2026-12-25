//! Fail-closed password vault restricted strictly to trusted UI chrome (`FF-096`).
//!
//! Zero vault APIs exist on `WebviewHost` or the out-of-process agent IPC protocol.

use crate::types::{BrowserProfileId, WebviewError};
use srx_sandbox::LoopbackPreviewProxy;
use std::collections::BTreeMap;
use std::fmt;
use zeroize::Zeroizing;

/// Maximum lifetime of a single-use human autofill gesture token (`5 s`).
pub const MAX_GESTURE_TTL_MS: u64 = 5_000;
/// Maximum byte length allowed for one [`VaultOrigin`].
pub const MAX_VAULT_ORIGIN_BYTES: usize = 256;
/// Maximum credential entries retained inside one [`TrustedChromeVault`].
pub const MAX_VAULT_ENTRIES: usize = 1_024;
/// Maximum unexpired consumed gesture identifiers retained for replay protection.
pub const MAX_CONSUMED_GESTURES: usize = 4_096;
/// Maximum byte length allowed for one vault username or password.
pub const MAX_VAULT_CREDENTIAL_BYTES: usize = 4_096;

/// Password-manager vault domains automatically blocked from agent browser navigation.
pub const DEFAULT_VAULT_BLOCKED_DOMAINS: &[&str] = &[
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "passwords.google.com",
    "icloud.com",
    "proton.me",
];

/// Returns `true` when `url` resolves to a default or configured password-manager vault domain.
///
/// Fails closed with [`WebviewError::InvalidVaultOrigin`] on malformed URLs.
pub fn is_vault_domain_blocked(url: &str, extra_blocked: &[String]) -> Result<bool, WebviewError> {
    let host = crate::preview::extract_url_host(url)?;
    let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
    if lower_host.is_empty() {
        return Err(WebviewError::InvalidVaultOrigin(url.to_owned()));
    }
    let matches_domain = |domain: &str| -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        if lower_host == d {
            return true;
        }
        lower_host
            .strip_suffix(&d)
            .is_some_and(|prefix| prefix.ends_with('.'))
    };
    if DEFAULT_VAULT_BLOCKED_DOMAINS
        .iter()
        .copied()
        .any(matches_domain)
    {
        return Ok(true);
    }
    Ok(extra_blocked.iter().map(String::as_str).any(matches_domain))
}

/// Verified top-frame origin key (`https://host[:port]` or flat `.localhost`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VaultOrigin(String);

fn is_valid_vault_port(port: &str) -> bool {
    !port.is_empty()
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

impl VaultOrigin {
    /// Parses and normalizes an exact origin string (`scheme://host[:port]`).
    pub fn parse(raw: &str) -> Result<Self, WebviewError> {
        if raw.is_empty()
            || raw.len() > MAX_VAULT_ORIGIN_BYTES
            || raw.contains('@')
            || raw.contains('?')
            || raw.contains('#')
            || raw.contains('\\')
            || raw
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
        }
        let Some((scheme, rest)) = raw.split_once("://") else {
            return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
        };
        let lower_scheme = scheme.to_ascii_lowercase();
        if rest.contains('/') || rest.is_empty() {
            return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
        }
        let mut canonical_authority: Option<String> = None;
        let raw_host = if let Some(after_open) = rest.strip_prefix('[') {
            let Some((v6, trailing)) = after_open.split_once(']') else {
                return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
            };
            if v6.is_empty() || v6.contains('%') {
                return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
            }
            let Ok(parsed_v6) = v6.parse::<std::net::Ipv6Addr>() else {
                return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
            };
            if !trailing.is_empty() {
                let Some(port) = trailing.strip_prefix(':') else {
                    return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
                };
                if !is_valid_vault_port(port) {
                    return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
                }
                canonical_authority = Some(format!("[{parsed_v6}]:{port}"));
            } else {
                canonical_authority = Some(format!("[{parsed_v6}]"));
            }
            v6
        } else {
            let h = match rest.split_once(':') {
                Some((h, port)) => {
                    if h.is_empty() || port.contains(':') || !is_valid_vault_port(port) {
                        return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
                    }
                    h
                }
                None => rest,
            };
            if h.is_empty()
                || h.len() > 253
                || h.starts_with('.')
                || h.ends_with('.')
                || h.contains("..")
                || !h
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                || h.split('.')
                    .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
            {
                return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
            }
            h
        };
        let host = raw_host.to_ascii_lowercase();
        let is_flat_local = LoopbackPreviewProxy::is_valid_flat_localhost(&host);
        if lower_scheme != "https" && !(lower_scheme == "http" && is_flat_local) {
            return Err(WebviewError::InvalidVaultOrigin(format!(
                "insecure scheme '{scheme}' denied for {raw}"
            )));
        }
        if host.is_empty() {
            return Err(WebviewError::InvalidVaultOrigin(raw.to_owned()));
        }
        let authority = canonical_authority.unwrap_or_else(|| rest.to_ascii_lowercase());
        Ok(Self(format!("{lower_scheme}://{authority}")))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Frame nesting context required before autofill may execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameContext {
    TopFrame,
    Subframe,
}

/// Single-use human gesture proof issued exclusively by trusted UI chrome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HumanGestureToken {
    id: u64,
    issued_ms: u64,
}

impl HumanGestureToken {
    pub const fn new(id: u64, issued_ms: u64) -> Self {
        Self { id, issued_ms }
    }

    pub const fn id(self) -> u64 {
        self.id
    }

    pub const fn issued_ms(self) -> u64 {
        self.issued_ms
    }
}

/// Zeroizing credential lease handed exclusively to trusted UI chrome autofill.
pub struct AutofillLease {
    pub origin: VaultOrigin,
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl AutofillLease {
    pub fn username(&self) -> &str {
        self.username.as_str()
    }

    pub fn password(&self) -> &str {
        self.password.as_str()
    }
}

impl fmt::Debug for AutofillLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AutofillLease")
            .field("origin", &self.origin)
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

struct StoredCredential {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

/// Trusted-chrome-only in-memory password vault partitioned by `(BrowserProfileId, VaultOrigin)`.
#[derive(Default)]
pub struct TrustedChromeVault {
    entries: BTreeMap<(BrowserProfileId, VaultOrigin), StoredCredential>,
    consumed_gestures: BTreeMap<u64, u64>,
}

impl fmt::Debug for TrustedChromeVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrustedChromeVault")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl TrustedChromeVault {
    pub fn new() -> Self {
        Self::default()
    }

    /// Stores a credential scoped strictly to `(profile, origin)` using `Zeroizing<String>`.
    pub fn store_credential(
        &mut self,
        profile: BrowserProfileId,
        origin: VaultOrigin,
        username: String,
        password: String,
    ) -> Result<(), WebviewError> {
        let validated = BrowserProfileId::parse(profile.as_str())?;
        if username.len() > MAX_VAULT_CREDENTIAL_BYTES
            || username
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Storage(
                "vault username exceeds limit or contains control/BiDi chars".to_owned(),
            ));
        }
        if password.is_empty() || password.len() > MAX_VAULT_CREDENTIAL_BYTES {
            return Err(WebviewError::Storage(format!(
                "vault password must be 1..={MAX_VAULT_CREDENTIAL_BYTES} bytes"
            )));
        }
        if password.chars().any(char::is_control) {
            return Err(WebviewError::Storage(
                "vault password must not contain control characters".to_owned(),
            ));
        }
        let key = (validated, origin);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_VAULT_ENTRIES {
            return Err(WebviewError::Storage(format!(
                "vault entry limit reached ({MAX_VAULT_ENTRIES})"
            )));
        }
        self.entries.insert(
            key,
            StoredCredential {
                username: Zeroizing::new(username),
                password: Zeroizing::new(password),
            },
        );
        Ok(())
    }

    /// Returns a zeroizing [`AutofillLease`] only when frame is `TopFrame`, origin matches,
    /// and `gesture` is fresh and unused.
    pub fn autofill_for_trusted_chrome(
        &mut self,
        profile: &BrowserProfileId,
        top_frame_origin: &VaultOrigin,
        requested_origin: &VaultOrigin,
        frame_ctx: FrameContext,
        gesture: HumanGestureToken,
        now_ms: u64,
    ) -> Result<AutofillLease, WebviewError> {
        if frame_ctx != FrameContext::TopFrame {
            return Err(WebviewError::SubframeAutofillDenied);
        }
        if top_frame_origin != requested_origin {
            return Err(WebviewError::OriginMismatch {
                expected: top_frame_origin.as_str().to_owned(),
                got: requested_origin.as_str().to_owned(),
            });
        }
        if gesture.id == 0
            || now_ms < gesture.issued_ms
            || now_ms.saturating_sub(gesture.issued_ms) > MAX_GESTURE_TTL_MS
        {
            return Err(WebviewError::HumanGestureRequired);
        }
        self.consumed_gestures.retain(|_, exp| *exp >= now_ms);
        if self.consumed_gestures.contains_key(&gesture.id) {
            return Err(WebviewError::HumanGestureRequired);
        }
        let validated_profile = BrowserProfileId::parse(profile.as_str())?;
        let key = (validated_profile, top_frame_origin.clone());
        let entry = self.entries.get(&key).ok_or_else(|| {
            WebviewError::VaultEntryNotFound(top_frame_origin.as_str().to_owned())
        })?;
        if self.consumed_gestures.len() >= MAX_CONSUMED_GESTURES {
            return Err(WebviewError::HumanGestureRequired);
        }
        let expires_ms = gesture.issued_ms.saturating_add(MAX_GESTURE_TTL_MS);
        self.consumed_gestures.insert(gesture.id, expires_ms);
        Ok(AutofillLease {
            origin: top_frame_origin.clone(),
            username: Zeroizing::new(entry.username.as_str().to_owned()),
            password: Zeroizing::new(entry.password.as_str().to_owned()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_default_and_extra_vault_domains() {
        let extra = vec!["secrets.internal.example".to_owned()];
        assert_eq!(
            is_vault_domain_blocked("https://1password.com/app", &extra).ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_domain_blocked("https://sub.bitwarden.com/vault", &extra).ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_domain_blocked("https://secrets.internal.example/login", &extra).ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_domain_blocked("https://fake1password.com/", &extra).ok(),
            Some(false)
        );
        assert!(is_vault_domain_blocked("not-a-url", &extra).is_err());
    }

    #[test]
    fn vault_rejects_leading_zero_port_control_passwords_and_canonicalizes_ipv6()
    -> Result<(), WebviewError> {
        assert!(VaultOrigin::parse("https://example.com:0443").is_err());
        let a = VaultOrigin::parse("https://[0:0::1]:8443")?;
        let b = VaultOrigin::parse("https://[::1]:8443")?;
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "https://[::1]:8443");

        let mut vault = TrustedChromeVault::new();
        let profile = BrowserProfileId::parse("default")?;
        assert!(
            vault
                .store_credential(profile, a, "alice".to_owned(), "pass\r\nword".to_owned())
                .is_err()
        );
        Ok(())
    }
}
