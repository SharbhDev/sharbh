//! Normative `srx-webview` contracts from `specs/surfaces.md` Section 6.1.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use srx_kit::SurfaceError;
use thiserror::Error;

/// Maximum byte length of a validated [`BrowserProfileId`].
pub const MAX_PROFILE_ID_BYTES: usize = 64;
/// Maximum byte length of a `User-Agent` override string.
pub const MAX_USER_AGENT_BYTES: usize = 256;
/// Maximum length of an `ElementRef.accessible_name`.
pub const MAX_ACCESSIBLE_NAME_BYTES: usize = 256;
/// Maximum console or network log entries retained per browser profile.
pub const MAX_LOG_ENTRIES: usize = 256;

/// Bounded console log entry recorded per browser profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleLogEntry {
    pub level: String,
    pub message: String,
    pub timestamp_ns: i64,
}

/// Bounded network request summary recorded per browser profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRequestSummary {
    pub method: String,
    pub url_origin: String,
    pub status: u16,
    pub timestamp_ns: i64,
}

/// Console and network log snapshot returned by `InspectLogs`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserLogsSnapshot {
    pub profile: String,
    pub console: Vec<ConsoleLogEntry>,
    pub network: Vec<NetworkRequestSummary>,
}

/// Secret-scrubbed DOM element selection attached to chat (`Add to Chat`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddToChatSelection {
    pub profile_id: String,
    pub origin: String,
    pub frame_epoch: u64,
    pub element_handle: String,
    pub role: String,
    pub text_snippet: String,
    #[serde(default)]
    pub screenshot_digest: Option<String>,
}

/// Opaque isolated browser profile identifier (`1..=64` ASCII `[a-z0-9_-]`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct BrowserProfileId(pub String);

impl<'de> Deserialize<'de> for BrowserProfileId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

impl BrowserProfileId {
    /// Validates and constructs a [`BrowserProfileId`].
    pub fn parse(raw: &str) -> Result<Self, WebviewError> {
        if raw.is_empty() || raw.len() > MAX_PROFILE_ID_BYTES {
            return Err(WebviewError::InvalidProfileId(
                "profile id must be 1..=64 ASCII bytes".to_owned(),
            ));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(WebviewError::InvalidProfileId(
                "profile id must contain only lowercase [a-z0-9_-]".to_owned(),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Ephemeral accessibility handle (`@eN`) bound to a monotonic `frame_epoch` (`FF-097`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ElementRef {
    pub handle: String,
    pub frame_epoch: u64,
    pub role: String,
    pub accessible_name: String,
}

/// Validates an `@eN` handle string (`@e` followed by positive decimal digits).
pub fn parse_element_handle_index(handle: &str) -> Result<usize, WebviewError> {
    let Some(digits) = handle.strip_prefix("@e") else {
        return Err(WebviewError::InvalidElementHandle(handle.to_owned()));
    };
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WebviewError::InvalidElementHandle(handle.to_owned()));
    }
    let idx = digits
        .parse::<usize>()
        .map_err(|_| WebviewError::InvalidElementHandle(handle.to_owned()))?;
    if idx == 0 {
        return Err(WebviewError::InvalidElementHandle(handle.to_owned()));
    }
    Ok(idx)
}

/// Per-profile policy enforced by [`WebviewHost`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebviewPolicy {
    pub profile: BrowserProfileId,
    pub user_agent_override: Option<String>,
    pub allow_downloads: bool,
    /// When `true`, loopback routes must resolve through `PreviewProxy` (`INV-GUI-07`).
    pub preview_proxy_only: bool,
}

/// Typed agent-browser action dispatched against a validated [`ElementRef`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum WebviewAction {
    Click,
    TypeText {
        text: String,
    },
    SubmitForm {
        target_origin: String,
        #[serde(default)]
        user_approved: bool,
    },
    FileUpload {
        file_name: String,
        target_origin: String,
        #[serde(default)]
        user_approved: bool,
    },
    Navigate {
        url: String,
    },
}

/// Typed failures across `srx-webview`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WebviewError {
    #[error("invalid browser profile id: {0}")]
    InvalidProfileId(String),
    #[error("browser profile not found: {0}")]
    ProfileNotFound(String),
    #[error("invalid user agent override: {0}")]
    InvalidUserAgent(String),
    #[error("loopback preview requires a registered PreviewProxy flat .localhost host: {0}")]
    PreviewProxyRequired(String),
    #[error("SSRF policy denied target {target}: {rule}")]
    SsrfDenied { target: String, rule: String },
    #[error("stale element ref epoch: expected {expected}, got {got}")]
    StaleElementEpoch { expected: u64, got: u64 },
    #[error("invalid @eN element handle: {0}")]
    InvalidElementHandle(String),
    #[error("element ref not found: {0}")]
    ElementNotFound(String),
    #[error("user approval required: {0}")]
    ApprovalRequired(String),
    #[error("origin mismatch: expected {expected}, got {got}")]
    OriginMismatch { expected: String, got: String },
    #[error("password vault autofill denied inside subframe")]
    SubframeAutofillDenied,
    #[error("password vault autofill requires a valid unused human gesture")]
    HumanGestureRequired,
    #[error("password vault entry not found for origin: {0}")]
    VaultEntryNotFound(String),
    #[error("invalid vault origin: {0}")]
    InvalidVaultOrigin(String),
    #[error("navigation to password-manager vault domain blocked: {0}")]
    VaultDomainBlocked(String),
    #[error("PDF preview rejected: {0}")]
    PdfRejected(String),
    #[error("raster image preview rejected: {0}")]
    ImageRejected(String),
    #[error("plugin UI frame policy denied: {0}")]
    PluginFrameDenied(String),
    #[error("webview IPC error: {0}")]
    Ipc(String),
    #[error("operation '{op}' denied in srx-webview '{role}' role")]
    RoleDenied {
        role: &'static str,
        op: &'static str,
    },
    #[error("webview storage error: {0}")]
    Storage(String),
}

impl From<WebviewError> for SurfaceError {
    fn from(err: WebviewError) -> Self {
        match err {
            WebviewError::PreviewProxyRequired(url)
            | WebviewError::SsrfDenied { target: url, .. } => {
                SurfaceError::PreviewHostBlocked { url }
            }
            other => SurfaceError::Platform(other.to_string()),
        }
    }
}

/// Normative out-of-process browser engine trait (`specs/surfaces.md` §6.1).
///
/// Intentionally exposes zero password-vault read, list, or export methods to agents.
#[async_trait]
pub trait WebviewHost: Send + Sync {
    async fn open_profile(&self, policy: WebviewPolicy) -> Result<(), SurfaceError>;
    async fn snapshot_refs(
        &self,
        profile: &BrowserProfileId,
        max_tokens: u32,
    ) -> Result<Vec<ElementRef>, SurfaceError>;
    async fn invoke_ref(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
        action_json: &str,
    ) -> Result<(), SurfaceError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_element_handle_index_requires_canonical_positive_integer() -> Result<(), WebviewError>
    {
        assert_eq!(parse_element_handle_index("@e1")?, 1);
        assert_eq!(parse_element_handle_index("@e42")?, 42);
        for bad in ["@e", "@e0", "@e01", "@e0007", "@e-1", "@e+1", "e1", "@e1a"] {
            assert!(
                matches!(
                    parse_element_handle_index(bad),
                    Err(WebviewError::InvalidElementHandle(_))
                ),
                "expected InvalidElementHandle for {bad:?}"
            );
        }
        Ok(())
    }
}
