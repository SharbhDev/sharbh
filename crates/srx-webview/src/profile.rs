//! Profile isolation, `PreviewProxy` routing (`INV-GUI-07`), and `@eN` `frame_epoch` refs (`FF-095`, `FF-097`).

use crate::ipc::MAX_IPC_FRAME_BYTES;
use crate::preview::{
    LinkPreviewRequest, extract_url_host, extract_url_origin, is_loopback_host_or_ip,
    validate_link_preview_request,
};
use crate::types::{
    AddToChatSelection, BrowserLogsSnapshot, BrowserProfileId, ConsoleLogEntry, ElementRef,
    MAX_ACCESSIBLE_NAME_BYTES, MAX_LOG_ENTRIES, MAX_USER_AGENT_BYTES, NetworkRequestSummary,
    WebviewAction, WebviewError, WebviewHost, WebviewPolicy, parse_element_handle_index,
};
use crate::vault::is_vault_domain_blocked;
use async_trait::async_trait;
use srx_kit::SurfaceError;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::EgressTier;
use srx_sandbox::{LoopbackPreviewProxy, PreviewProxy};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Maximum `@eN` elements snapshotted in one request.
pub const MAX_SNAPSHOT_REFS: usize = 512;
/// Maximum isolated browser profiles retained inside one [`IsolatedWebviewEngine`].
pub const MAX_WEBVIEW_PROFILES: usize = 64;
/// Maximum cookie or storage entries retained per profile.
pub const MAX_PROFILE_KV_ENTRIES: usize = 512;
/// Maximum byte length for one profile cookie/storage key or value.
pub const MAX_PROFILE_KV_BYTES: usize = 4_096;

/// Partitioned on-disk directories for one isolated [`BrowserProfileId`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileStorageLayout {
    pub root_dir: PathBuf,
    pub cookies_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub storage_dir: PathBuf,
}

impl ProfileStorageLayout {
    /// Creates strictly isolated `0700` cookies, cache, and storage directories for `profile`.
    pub fn ensure(base_dir: &Path, profile: &BrowserProfileId) -> Result<Self, WebviewError> {
        let validated = BrowserProfileId::parse(profile.as_str())?;
        if base_dir.as_os_str().is_empty()
            || base_dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            || base_dir
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Storage(
                "invalid profile storage base directory".to_owned(),
            ));
        }
        reject_symlink_or_non_dir(base_dir)?;
        fs::create_dir_all(base_dir).map_err(|e| {
            WebviewError::Storage(format!(
                "create profile base dir {} failed: {e}",
                base_dir.display()
            ))
        })?;
        reject_symlink_or_non_dir(base_dir)?;
        let canon_base = fs::canonicalize(base_dir).map_err(|e| {
            WebviewError::Storage(format!(
                "canonicalize profile base dir {} failed: {e}",
                base_dir.display()
            ))
        })?;
        let root_dir = base_dir.join(validated.as_str());
        let cookies_dir = root_dir.join("cookies");
        let cache_dir = root_dir.join("cache");
        let storage_dir = root_dir.join("storage");
        for dir in [&root_dir, &cookies_dir, &cache_dir, &storage_dir] {
            reject_symlink_or_non_dir(dir)?;
            fs::create_dir_all(dir).map_err(|e| {
                WebviewError::Storage(format!("create profile dir {} failed: {e}", dir.display()))
            })?;
            reject_symlink_or_non_dir(dir)?;
            let canon_dir = fs::canonicalize(dir).map_err(|e| {
                WebviewError::Storage(format!(
                    "canonicalize profile dir {} failed: {e}",
                    dir.display()
                ))
            })?;
            if !canon_dir.starts_with(&canon_base) {
                return Err(WebviewError::Storage(format!(
                    "profile directory escaped base dir: {}",
                    dir.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let perms = fs::Permissions::from_mode(0o700);
                fs::set_permissions(dir, perms).map_err(|e| {
                    WebviewError::Storage(format!("chmod 0700 {} failed: {e}", dir.display()))
                })?;
            }
        }
        Ok(Self {
            root_dir,
            cookies_dir,
            cache_dir,
            storage_dir,
        })
    }
}

fn reject_symlink_or_non_dir(path: &Path) -> Result<(), WebviewError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(WebviewError::Storage(format!(
            "refusing symlink path: {}",
            path.display()
        ))),
        Ok(meta) if !meta.file_type().is_dir() => Err(WebviewError::Storage(format!(
            "refusing non-directory path: {}",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(WebviewError::Storage(format!(
            "stat {} failed: {e}",
            path.display()
        ))),
    }
}

fn sanitize_label(raw: &str, max_bytes: usize) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect();
    let matcher = LinearSecretMatcher::new();
    let (redacted, _) = matcher.redact(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

fn scrub_url_userinfo(raw: &str) -> String {
    let Some((scheme, rest)) = raw.split_once("://") else {
        return raw.to_owned();
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let suffix = &rest[auth_end..];
    if let Some((_, host_port)) = authority.rsplit_once('@') {
        format!("{scheme}://[REDACTED:SRX]@{host_port}{suffix}")
    } else {
        raw.to_owned()
    }
}

fn is_windows_reserved_filename(file_name: &str) -> bool {
    let base = file_name.split('.').next().unwrap_or(file_name).trim();
    matches!(
        base.to_ascii_lowercase().as_str(),
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

/// Seeded DOM element descriptor stored inside one profile frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameElementSpec {
    pub role: String,
    pub accessible_name: String,
}

#[derive(Debug)]
struct ProfileState {
    policy: WebviewPolicy,
    frame_epoch: u64,
    last_nav_ns: Option<i64>,
    active_url: Option<String>,
    active_origin: Option<String>,
    cookies: BTreeMap<String, String>,
    storage: BTreeMap<String, String>,
    elements: Vec<ElementRef>,
    console_logs: VecDeque<ConsoleLogEntry>,
    network_logs: VecDeque<NetworkRequestSummary>,
}

/// Pure-Rust isolated browser engine enforcing profile partitions, `PreviewProxy`, and `@eN` epochs.
pub struct IsolatedWebviewEngine {
    preview_proxy: Option<Arc<LoopbackPreviewProxy>>,
    profiles: Mutex<BTreeMap<String, ProfileState>>,
    egress_tier: EgressTier,
    allow_lan_rfc1918: bool,
    extra_vault_blocked: Vec<String>,
}

impl Default for IsolatedWebviewEngine {
    fn default() -> Self {
        Self::new(None, EgressTier::AirgapLocal, false)
    }
}

impl IsolatedWebviewEngine {
    /// Creates a new isolated engine wired to an optional [`LoopbackPreviewProxy`].
    pub fn new(
        preview_proxy: Option<Arc<LoopbackPreviewProxy>>,
        egress_tier: EgressTier,
        allow_lan_rfc1918: bool,
    ) -> Self {
        Self {
            preview_proxy,
            profiles: Mutex::new(BTreeMap::new()),
            egress_tier,
            allow_lan_rfc1918,
            extra_vault_blocked: Vec::new(),
        }
    }

    /// Configures additional password-manager vault domains blocked from agent navigation.
    pub fn with_extra_vault_blocked_domains(mut self, domains: Vec<String>) -> Self {
        self.extra_vault_blocked = domains;
        self
    }

    fn lock_profiles(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, ProfileState>>, WebviewError> {
        self.profiles
            .lock()
            .map_err(|_| WebviewError::Storage("profile map lock poisoned".to_owned()))
    }

    fn validate_policy(policy: &WebviewPolicy) -> Result<(), WebviewError> {
        let _ = BrowserProfileId::parse(policy.profile.as_str())?;
        if let Some(ref ua) = policy.user_agent_override
            && (ua.trim().is_empty()
                || ua.len() > MAX_USER_AGENT_BYTES
                || ua
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c)))
        {
            return Err(WebviewError::InvalidUserAgent(
                "user agent must be 1..=256 printable bytes".to_owned(),
            ));
        }
        Ok(())
    }

    fn validate_navigation_url(
        &self,
        policy: &WebviewPolicy,
        url: &str,
        resolved_ips: &[IpAddr],
        now_ns: i64,
    ) -> Result<String, WebviewError> {
        if is_vault_domain_blocked(url, &self.extra_vault_blocked)? {
            return Err(WebviewError::VaultDomainBlocked(url.to_owned()));
        }
        let origin = extract_url_origin(url)?;
        let host = extract_url_host(url)?;
        let lower_host = host.trim_end_matches('.').to_ascii_lowercase();

        if lower_host.ends_with(".localhost") || is_loopback_host_or_ip(&lower_host) {
            if !LoopbackPreviewProxy::is_valid_flat_localhost(&lower_host) {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            }
            let Some(ref proxy) = self.preview_proxy else {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            };
            let routes = proxy
                .list_routes(now_ns)
                .map_err(|e| WebviewError::Storage(e.to_string()))?;
            let registered = routes
                .iter()
                .any(|r| r.loopback_host.eq_ignore_ascii_case(&lower_host));
            if !registered {
                return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
            }
            return Ok(origin);
        }

        if policy.preview_proxy_only {
            return Err(WebviewError::PreviewProxyRequired(url.to_owned()));
        }

        if resolved_ips.len() > crate::preview::MAX_RESOLVED_IPS {
            return Err(WebviewError::SsrfDenied {
                target: url.to_owned(),
                rule: format!(
                    "resolved_ips_exceeded_max_{}",
                    crate::preview::MAX_RESOLVED_IPS
                ),
            });
        }
        let req = LinkPreviewRequest {
            url: url.to_owned(),
            resolved_ips: resolved_ips.to_vec(),
            egress_tier: self.egress_tier,
            allow_lan_rfc1918: self.allow_lan_rfc1918,
            redirect_hops: Vec::new(),
        };
        let _pinned = validate_link_preview_request(&req, self.preview_proxy.as_deref(), now_ns)?;
        Ok(origin)
    }

    /// Registers or updates an isolated profile.
    pub fn open_profile_sync(&self, policy: WebviewPolicy) -> Result<(), WebviewError> {
        Self::validate_policy(&policy)?;
        let mut profiles = self.lock_profiles()?;
        let key = policy.profile.as_str().to_owned();
        if let Some(existing) = profiles.get_mut(&key) {
            existing.policy = policy;
        } else {
            if profiles.len() >= MAX_WEBVIEW_PROFILES {
                return Err(WebviewError::Storage(format!(
                    "webview profile limit reached ({MAX_WEBVIEW_PROFILES})"
                )));
            }
            profiles.insert(
                key,
                ProfileState {
                    policy,
                    frame_epoch: 1,
                    last_nav_ns: None,
                    active_url: None,
                    active_origin: None,
                    cookies: BTreeMap::new(),
                    storage: BTreeMap::new(),
                    elements: Vec::new(),
                    console_logs: VecDeque::new(),
                    network_logs: VecDeque::new(),
                },
            );
        }
        Ok(())
    }

    /// Navigates `profile` to `url`, validates `PreviewProxy`/SSRF rules, increments `frame_epoch`,
    /// and binds new `@e1..@eN` elements to the new epoch.
    pub fn navigate(
        &self,
        profile: &BrowserProfileId,
        url: &str,
        resolved_ips: &[IpAddr],
        elements: &[FrameElementSpec],
        now_ns: i64,
    ) -> Result<u64, WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        let origin = self.validate_navigation_url(&state.policy, url, resolved_ips, now_ns)?;
        state.frame_epoch = state.frame_epoch.saturating_add(1);
        let epoch = state.frame_epoch;
        state.last_nav_ns = Some(now_ns);
        state.active_url = Some(url.to_owned());
        state.active_origin = Some(origin);
        state.elements = elements
            .iter()
            .take(MAX_SNAPSHOT_REFS)
            .enumerate()
            .map(|(i, spec)| ElementRef {
                handle: format!("@e{}", i + 1),
                frame_epoch: epoch,
                role: sanitize_label(&spec.role, 64),
                accessible_name: sanitize_label(&spec.accessible_name, MAX_ACCESSIBLE_NAME_BYTES),
            })
            .collect();
        Ok(epoch)
    }

    /// Sets one profile-local cookie without leaking to any other profile.
    pub fn set_cookie(
        &self,
        profile: &BrowserProfileId,
        name: &str,
        value: &str,
    ) -> Result<(), WebviewError> {
        if name.is_empty()
            || name.len() > MAX_PROFILE_KV_BYTES
            || value.len() > MAX_PROFILE_KV_BYTES
            || name.chars().any(|c| {
                c.is_control()
                    || c.is_whitespace()
                    || crate::is_invisible_format(c)
                    || matches!(c, ';' | '=')
            })
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c) || c == ';')
        {
            return Err(WebviewError::Storage(format!(
                "cookie name/value must be <= {MAX_PROFILE_KV_BYTES} bytes without control, BiDi, or delimiter chars"
            )));
        }
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if !state.cookies.contains_key(name) && state.cookies.len() >= MAX_PROFILE_KV_ENTRIES {
            return Err(WebviewError::Storage(format!(
                "profile cookie limit reached ({MAX_PROFILE_KV_ENTRIES})"
            )));
        }
        state.cookies.insert(name.to_owned(), value.to_owned());
        Ok(())
    }

    /// Reads one profile-local cookie.
    pub fn get_cookie(
        &self,
        profile: &BrowserProfileId,
        name: &str,
    ) -> Result<Option<String>, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(state.cookies.get(name).cloned())
    }

    /// Sets one profile-local storage entry without leaking to any other profile.
    pub fn set_storage(
        &self,
        profile: &BrowserProfileId,
        key: &str,
        value: &str,
    ) -> Result<(), WebviewError> {
        if key.trim().is_empty()
            || key.len() > MAX_PROFILE_KV_BYTES
            || value.len() > MAX_PROFILE_KV_BYTES
            || key
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            || value
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Storage(format!(
                "storage key/value must be <= {MAX_PROFILE_KV_BYTES} bytes without control or BiDi chars"
            )));
        }
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if !state.storage.contains_key(key) && state.storage.len() >= MAX_PROFILE_KV_ENTRIES {
            return Err(WebviewError::Storage(format!(
                "profile storage limit reached ({MAX_PROFILE_KV_ENTRIES})"
            )));
        }
        state.storage.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    /// Reads one profile-local storage entry.
    pub fn get_storage(
        &self,
        profile: &BrowserProfileId,
        key: &str,
    ) -> Result<Option<String>, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(state.storage.get(key).cloned())
    }

    /// Returns the current monotonic `frame_epoch` for `profile`.
    pub fn frame_epoch(&self, profile: &BrowserProfileId) -> Result<u64, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(state.frame_epoch)
    }

    /// Appends one sanitized console log entry into the bounded profile ring buffer.
    pub fn record_console_log(
        &self,
        profile: &BrowserProfileId,
        level: &str,
        message: &str,
        timestamp_ns: i64,
    ) -> Result<(), WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if state.console_logs.len() >= MAX_LOG_ENTRIES {
            state.console_logs.pop_front();
        }
        state.console_logs.push_back(ConsoleLogEntry {
            level: sanitize_label(level, 32),
            message: sanitize_label(message, MAX_ACCESSIBLE_NAME_BYTES),
            timestamp_ns,
        });
        Ok(())
    }

    /// Appends one sanitized network request summary into the bounded profile ring buffer.
    pub fn record_network_event(
        &self,
        profile: &BrowserProfileId,
        method: &str,
        url_origin: &str,
        status: u16,
        timestamp_ns: i64,
    ) -> Result<(), WebviewError> {
        let mut profiles = self.lock_profiles()?;
        let state = profiles
            .get_mut(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if state.network_logs.len() >= MAX_LOG_ENTRIES {
            state.network_logs.pop_front();
        }
        state.network_logs.push_back(NetworkRequestSummary {
            method: sanitize_label(method, 16),
            url_origin: sanitize_label(&scrub_url_userinfo(url_origin), 256),
            status,
            timestamp_ns,
        });
        Ok(())
    }

    /// Returns bounded console and network logs for `profile`.
    pub fn inspect_logs(
        &self,
        profile: &BrowserProfileId,
    ) -> Result<BrowserLogsSnapshot, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        Ok(BrowserLogsSnapshot {
            profile: profile.as_str().to_owned(),
            console: state.console_logs.iter().cloned().collect(),
            network: state.network_logs.iter().cloned().collect(),
        })
    }

    /// Builds a secret-scrubbed [`AddToChatSelection`] anchored to `frame_epoch` and `@eN`.
    pub fn pick_element_for_chat(
        &self,
        profile: &BrowserProfileId,
        handle: &str,
        frame_epoch: u64,
    ) -> Result<AddToChatSelection, WebviewError> {
        let _idx = parse_element_handle_index(handle)?;
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        if frame_epoch != state.frame_epoch {
            return Err(WebviewError::StaleElementEpoch {
                expected: state.frame_epoch,
                got: frame_epoch,
            });
        }
        let elem = state
            .elements
            .iter()
            .find(|e| e.handle == handle)
            .ok_or_else(|| WebviewError::ElementNotFound(handle.to_owned()))?;
        let origin = state
            .active_origin
            .clone()
            .unwrap_or_else(|| "about:blank".to_owned());
        Ok(AddToChatSelection {
            profile_id: profile.as_str().to_owned(),
            origin,
            frame_epoch: state.frame_epoch,
            element_handle: elem.handle.clone(),
            role: elem.role.clone(),
            text_snippet: sanitize_label(&elem.accessible_name, MAX_ACCESSIBLE_NAME_BYTES),
            screenshot_digest: None,
        })
    }

    /// Snapshots bounded `@eN` accessibility references for `profile`.
    pub fn snapshot_refs_sync(
        &self,
        profile: &BrowserProfileId,
        max_tokens: u32,
    ) -> Result<Vec<ElementRef>, WebviewError> {
        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;
        let budget = usize::try_from(max_tokens).unwrap_or(MAX_SNAPSHOT_REFS);
        let max_items = (budget / 8).clamp(1, MAX_SNAPSHOT_REFS);
        Ok(state.elements.iter().take(max_items).cloned().collect())
    }

    /// Validates `frame_epoch`, `@eN` handle, and cross-origin/upload approval gates before acting.
    pub fn invoke_ref_sync(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
        action_json: &str,
    ) -> Result<String, WebviewError> {
        let _idx = parse_element_handle_index(&target.handle)?;
        if action_json.len() > MAX_IPC_FRAME_BYTES {
            return Err(WebviewError::Ipc(format!(
                "action JSON exceeds {MAX_IPC_FRAME_BYTES} bytes"
            )));
        }
        crate::precheck_json_depth(action_json.as_bytes(), crate::MAX_JSON_NESTING_DEPTH)?;
        let action: WebviewAction = serde_json::from_str(action_json)
            .map_err(|e| WebviewError::Ipc(format!("invalid webview action JSON: {e}")))?;

        let profiles = self.lock_profiles()?;
        let state = profiles
            .get(profile.as_str())
            .ok_or_else(|| WebviewError::ProfileNotFound(profile.as_str().to_owned()))?;

        if target.frame_epoch != state.frame_epoch {
            return Err(WebviewError::StaleElementEpoch {
                expected: state.frame_epoch,
                got: target.frame_epoch,
            });
        }
        if !state.elements.iter().any(|e| e.handle == target.handle) {
            return Err(WebviewError::ElementNotFound(target.handle.clone()));
        }

        match action {
            WebviewAction::Click => Ok(format!("clicked {}@{}", target.handle, target.frame_epoch)),
            WebviewAction::TypeText { text } => {
                let sanitized = sanitize_label(&text, MAX_ACCESSIBLE_NAME_BYTES);
                Ok(format!(
                    "typed {} bytes into {}@{}",
                    sanitized.len(),
                    target.handle,
                    target.frame_epoch
                ))
            }
            WebviewAction::SubmitForm {
                target_origin,
                user_approved,
            } => {
                if is_vault_domain_blocked(&target_origin, &self.extra_vault_blocked)? {
                    return Err(WebviewError::VaultDomainBlocked(target_origin));
                }
                let normalized_target = extract_url_origin(&target_origin)?;
                let same_origin = state
                    .active_origin
                    .as_deref()
                    .is_some_and(|active| active.eq_ignore_ascii_case(&normalized_target));
                if !same_origin && !user_approved {
                    return Err(WebviewError::ApprovalRequired(format!(
                        "cross-origin form submit to {normalized_target}"
                    )));
                }
                Ok(format!(
                    "submitted {} to {normalized_target}",
                    target.handle
                ))
            }
            WebviewAction::FileUpload {
                file_name,
                target_origin,
                user_approved,
            } => {
                if file_name.is_empty()
                    || file_name.len() > 255
                    || file_name == "."
                    || file_name.ends_with('.')
                    || file_name.trim() != file_name
                    || file_name.contains('/')
                    || file_name.contains('\\')
                    || file_name.contains(':')
                    || file_name.contains("..")
                    || is_windows_reserved_filename(&file_name)
                    || file_name.chars().any(|c| {
                        c.is_control()
                            || crate::is_invisible_format(c)
                            || matches!(c, '<' | '>' | '"' | '|' | '?' | '*')
                    })
                {
                    return Err(WebviewError::Ipc(
                        "invalid file_name for FileUpload".to_owned(),
                    ));
                }
                if is_vault_domain_blocked(&target_origin, &self.extra_vault_blocked)? {
                    return Err(WebviewError::VaultDomainBlocked(target_origin));
                }
                let normalized_target = extract_url_origin(&target_origin)?;
                if !user_approved {
                    return Err(WebviewError::ApprovalRequired(format!(
                        "file upload '{file_name}' to {normalized_target}"
                    )));
                }
                Ok(format!(
                    "uploaded {} bytes name via {}",
                    file_name.len(),
                    target.handle
                ))
            }
            WebviewAction::Navigate { url } => {
                if is_vault_domain_blocked(&url, &self.extra_vault_blocked)? {
                    return Err(WebviewError::VaultDomainBlocked(url));
                }
                let _ = extract_url_origin(&url)?;
                let host = extract_url_host(&url)?;
                let lower_host = host.trim_end_matches('.').to_ascii_lowercase();
                let is_local =
                    lower_host.ends_with(".localhost") || is_loopback_host_or_ip(&lower_host);
                if is_local {
                    if !LoopbackPreviewProxy::is_valid_flat_localhost(&lower_host) {
                        return Err(WebviewError::PreviewProxyRequired(url));
                    }
                    let Some(ref proxy) = self.preview_proxy else {
                        return Err(WebviewError::PreviewProxyRequired(url));
                    };
                    let routes = proxy
                        .list_routes(state.last_nav_ns.unwrap_or(0))
                        .map_err(|e| WebviewError::Storage(e.to_string()))?;
                    if !routes
                        .iter()
                        .any(|r| r.loopback_host.eq_ignore_ascii_case(&lower_host))
                    {
                        return Err(WebviewError::PreviewProxyRequired(url));
                    }
                    return Ok(format!("navigate requested via {}", target.handle));
                }
                if state.policy.preview_proxy_only {
                    return Err(WebviewError::PreviewProxyRequired(url));
                }
                if self.egress_tier == EgressTier::AirgapLocal {
                    return Err(WebviewError::SsrfDenied {
                        target: url,
                        rule: "airgap_local_denied".to_owned(),
                    });
                }
                if let Ok(literal_ip) = lower_host.parse::<IpAddr>() {
                    srx_sandbox::check_ip_allowed(
                        literal_ip,
                        self.egress_tier,
                        self.allow_lan_rfc1918,
                    )
                    .map_err(|e| WebviewError::SsrfDenied {
                        target: literal_ip.to_string(),
                        rule: e.to_string(),
                    })?;
                }
                Ok(format!("navigate requested via {}", target.handle))
            }
        }
    }
}

#[async_trait]
impl WebviewHost for IsolatedWebviewEngine {
    async fn open_profile(&self, policy: WebviewPolicy) -> Result<(), SurfaceError> {
        self.open_profile_sync(policy).map_err(SurfaceError::from)
    }

    async fn snapshot_refs(
        &self,
        profile: &BrowserProfileId,
        max_tokens: u32,
    ) -> Result<Vec<ElementRef>, SurfaceError> {
        self.snapshot_refs_sync(profile, max_tokens)
            .map_err(SurfaceError::from)
    }

    async fn invoke_ref(
        &self,
        profile: &BrowserProfileId,
        target: &ElementRef,
        action_json: &str,
    ) -> Result<(), SurfaceError> {
        let _ = self
            .invoke_ref_sync(profile, target, action_json)
            .map_err(SurfaceError::from)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn add_to_chat_scrubs_secrets_and_rejects_stale_epoch() -> Result<(), WebviewError> {
        let engine = IsolatedWebviewEngine::new(None, EgressTier::InternetRelay, false);
        let profile = BrowserProfileId::parse("chat-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let epoch = engine.navigate(
            &profile,
            "https://example.com/docs",
            &[public_ip],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Token sk-1234567890abcdefghijklmnop".to_owned(),
            }],
            100,
        )?;

        let picked = engine.pick_element_for_chat(&profile, "@e1", epoch)?;
        assert_eq!(picked.element_handle, "@e1");
        assert_eq!(picked.origin, "https://example.com");
        assert!(
            !picked
                .text_snippet
                .contains("sk-1234567890abcdefghijklmnop")
        );

        let stale = engine.pick_element_for_chat(&profile, "@e1", epoch.saturating_sub(1));
        assert!(matches!(stale, Err(WebviewError::StaleElementEpoch { .. })));

        let blocked = engine.navigate(
            &profile,
            "https://vault.1password.com/",
            &[public_ip],
            &[],
            200,
        );
        assert!(matches!(blocked, Err(WebviewError::VaultDomainBlocked(_))));
        Ok(())
    }

    #[test]
    fn logs_ring_buffer_is_bounded_and_sanitized() -> Result<(), WebviewError> {
        let engine = IsolatedWebviewEngine::default();
        let profile = BrowserProfileId::parse("log-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        for i in 0..(MAX_LOG_ENTRIES + 10) {
            engine.record_console_log(&profile, "info", &format!("msg-{i}"), i as i64)?;
            engine.record_network_event(&profile, "GET", "https://example.com", 200, i as i64)?;
        }
        let snap = engine.inspect_logs(&profile)?;
        assert_eq!(snap.console.len(), MAX_LOG_ENTRIES);
        assert_eq!(snap.network.len(), MAX_LOG_ENTRIES);
        assert_eq!(
            snap.console.first().map(|e| e.message.as_str()),
            Some("msg-10")
        );
        Ok(())
    }

    #[test]
    fn cookie_delimiters_storage_keys_network_userinfo_and_upload_reserved_names_are_guarded()
    -> Result<(), WebviewError> {
        let engine = IsolatedWebviewEngine::new(None, EgressTier::InternetRelay, false);
        let profile = BrowserProfileId::parse("guard-test")?;
        engine.open_profile_sync(WebviewPolicy {
            profile: profile.clone(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;

        assert!(matches!(
            engine.set_cookie(&profile, "sid", "ok; admin=true"),
            Err(WebviewError::Storage(_))
        ));
        assert!(matches!(
            engine.set_storage(&profile, "   ", "val"),
            Err(WebviewError::Storage(_))
        ));

        engine.record_network_event(
            &profile,
            "GET",
            "https://alice:hunter2@example.com/api",
            200,
            42,
        )?;
        let snap = engine.inspect_logs(&profile)?;
        let logged_url = snap
            .network
            .first()
            .map(|e| e.url_origin.as_str())
            .unwrap_or("");
        assert!(!logged_url.contains("hunter2"));
        assert!(logged_url.contains("[REDACTED:SRX]@example.com"));

        let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        let epoch = engine.navigate(
            &profile,
            "https://example.com/",
            &[public_ip],
            &[FrameElementSpec {
                role: "button".to_owned(),
                accessible_name: "Upload".to_owned(),
            }],
            100,
        )?;
        let target = ElementRef {
            handle: "@e1".to_owned(),
            frame_epoch: epoch,
            role: "button".to_owned(),
            accessible_name: "Upload".to_owned(),
        };
        for bad_name in ["NUL.txt", "con", "LPT1.pdf", "bad|name.txt", "a?b.md"] {
            let payload = format!(
                r#"{{"kind":"FileUpload","file_name":"{bad_name}","target_origin":"https://example.com","user_approved":true}}"#
            );
            assert!(
                matches!(
                    engine.invoke_ref_sync(&profile, &target, &payload),
                    Err(WebviewError::Ipc(_))
                ),
                "expected Ipc error for {bad_name}"
            );
        }
        Ok(())
    }
}
