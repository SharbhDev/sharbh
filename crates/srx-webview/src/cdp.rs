//! Split-tier browser takeover state machine, `L4` `--remote-debugging-pipe` CDP allowlist
//! mediator, ephemeral `0700` profile confinement, and `Mandrh` Tier B viewport validation
//! (`ADR-0037`, `design/browser.md`).

use crate::preview::extract_url_origin;
use crate::types::{ElementRef, WebviewError};
use crate::vault::is_vault_domain_blocked;
use serde::{Deserialize, Serialize};
use srx_proto::{CapFlags, EXT_TAG_MANDRH_ATTEST};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

/// TTL for an unanswered `HumanTakeoverRequested` transition (`300 s`).
pub const TAKEOVER_REQUEST_TTL_NS: i64 = 300 * 1_000_000_000;
/// Maximum concurrent Tier A Chromium sessions per host.
pub const MAX_TIER_A_SESSIONS: usize = 2;
/// Maximum concurrent Tier B `Mandrh` microVM sessions per host.
pub const MAX_TIER_B_SESSIONS: usize = 2;
/// Idle reap timeout for Tier A Chromium sessions (`120 s`).
pub const TIER_A_IDLE_REAP_NS: i64 = 120 * 1_000_000_000;
/// Ephemeral `0700` Tier A profile disk cap (`256 MiB`).
pub const TIER_A_PROFILE_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum viewport width or height accepted on Tier B `virtio-vsock` streams.
pub const MAX_VIEWPORT_DIM: u32 = 4096;
/// Maximum dirty rects permitted in one Tier B frame.
pub const MAX_DIRTY_RECTS_PER_FRAME: usize = 64;
/// Maximum Tier B viewport frame rate (`FPS`).
pub const MAX_VIEWPORT_FPS: u32 = 30;
/// Maximum Tier B `virtio-vsock` throughput (`32 MiB/s`).
pub const MAX_VSOCK_BPS: u64 = 32 * 1024 * 1024;
/// Maximum byte length of a single NUL-delimited CDP pipe JSON-RPC frame (`2 MiB`).
pub const MAX_CDP_FRAME_BYTES: usize = 2 * 1024 * 1024;
/// Maximum consecutive CDP frames read while waiting for a matching command `"id"`.
pub const MAX_CDP_READ_FRAMES: usize = 64;
/// Maximum bytes discarded to reach the next NUL after an oversized CDP frame (`64 MiB`).
const MAX_CDP_DRAIN_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum interactive element refs extracted from one CDP AX/DOM snapshot.
pub const MAX_CDP_SNAPSHOT_REFS: usize = 256;
/// Maximum byte length of a sanitized role extracted from a CDP AX/DOM node.
pub const MAX_CDP_NODE_ROLE_BYTES: usize = 64;
/// Maximum byte length of a sanitized accessible name extracted from a CDP AX/DOM node.
pub const MAX_CDP_NODE_NAME_BYTES: usize = 256;
/// Maximum total nodes scanned when parsing a single CDP AX/DOM snapshot response.
pub const MAX_CDP_SNAPSHOT_NODES_SCANNED: usize = 8_192;
/// Maximum traversal depth when walking a CDP `DOM.getDocument` node tree.
pub const MAX_CDP_DOM_DEPTH: usize = 64;
/// Default root directory under `temp_dir` for ephemeral `0700` Tier A profile directories.
const DEFAULT_TIER_A_PROFILE_SUBDIR: &str = "srx-tier-a-profiles";

/// Strictly allowlisted CDP methods permitted over `--remote-debugging-pipe` (`ADR-0037`).
pub const ALLOWED_CDP_METHODS: &[&str] = &[
    "Page.navigate",
    "Page.reload",
    "Page.captureScreenshot",
    "Accessibility.getFullAXTree",
    "DOM.getDocument",
    "Input.dispatchMouseEvent",
    "Input.dispatchKeyEvent",
    "Emulation.setDeviceMetricsOverride",
];

/// Execution tier selected for a target origin (`ADR-0037`, `ADR-0057`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BrowserExecutionTier {
    /// Default pure-Rust zero-JS static rasterizers.
    Static,
    /// First-party CSS-only HTML engine for operator-allowlisted origins.
    Html,
    /// Opt-in out-of-process external Chromium `Interop` for operator-allowlisted origins only.
    TierA,
    /// Hostile-origin isolation inside `Mandrh` `Tier1MicroVm` (`Firecracker`).
    TierB,
}

impl BrowserExecutionTier {
    pub const fn as_cedar_str(self) -> &'static str {
        match self {
            Self::Static => "Static",
            Self::Html => "Html",
            Self::TierA => "TierA",
            Self::TierB => "TierB",
        }
    }
}

/// Interactive human takeover state machine (`ADR-0037`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TakeoverState {
    AgentActive,
    HumanTakeoverRequested { requested_ns: i64, expires_ns: i64 },
    HumanTakeoverActive,
    Closed,
}

/// One bounded interactive browser takeover session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TakeoverSession {
    pub session_id: String,
    pub tier: BrowserExecutionTier,
    pub origin: String,
    pub state: TakeoverState,
    pub last_activity_ns: i64,
}

impl TakeoverSession {
    /// Creates a new `AgentActive` takeover session.
    pub fn new(
        session_id: String,
        tier: BrowserExecutionTier,
        origin: String,
        now_ns: i64,
    ) -> Result<Self, WebviewError> {
        if session_id.is_empty()
            || session_id.len() > 64
            || !session_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(WebviewError::Ipc("invalid takeover session id".to_owned()));
        }
        let norm_origin = extract_url_origin(&origin)?;
        Ok(Self {
            session_id,
            tier,
            origin: norm_origin,
            state: TakeoverState::AgentActive,
            last_activity_ns: now_ns,
        })
    }

    /// Transitions `AgentActive` -> `HumanTakeoverRequested` with a `300 s` TTL.
    pub fn request_takeover(&mut self, now_ns: i64) -> Result<(), WebviewError> {
        if self.state != TakeoverState::AgentActive {
            return Err(WebviewError::Ipc(
                "takeover can only be requested from AgentActive".to_owned(),
            ));
        }
        self.state = TakeoverState::HumanTakeoverRequested {
            requested_ns: now_ns,
            expires_ns: now_ns.saturating_add(TAKEOVER_REQUEST_TTL_NS),
        };
        self.last_activity_ns = now_ns;
        Ok(())
    }

    /// Transitions `HumanTakeoverRequested` -> `HumanTakeoverActive` if unexpired.
    pub fn accept_takeover(&mut self, now_ns: i64) -> Result<(), WebviewError> {
        match self.state {
            TakeoverState::HumanTakeoverRequested { expires_ns, .. } => {
                if now_ns > expires_ns {
                    self.state = TakeoverState::AgentActive;
                    return Err(WebviewError::ApprovalRequired(
                        "takeover request expired after 300 s TTL".to_owned(),
                    ));
                }
                self.state = TakeoverState::HumanTakeoverActive;
                self.last_activity_ns = now_ns;
                Ok(())
            }
            _ => Err(WebviewError::Ipc(
                "no pending HumanTakeoverRequested transition".to_owned(),
            )),
        }
    }

    /// Transitions `HumanTakeoverActive` (or expired request) back to `AgentActive`.
    pub fn resume_agent(&mut self, now_ns: i64) -> Result<(), WebviewError> {
        match self.state {
            TakeoverState::HumanTakeoverActive | TakeoverState::HumanTakeoverRequested { .. } => {
                self.state = TakeoverState::AgentActive;
                self.last_activity_ns = now_ns;
                Ok(())
            }
            _ => Err(WebviewError::Ipc(
                "cannot resume agent from current takeover state".to_owned(),
            )),
        }
    }

    /// Closes the session and returns `true` when reaped due to `120 s` idle TTL.
    pub fn reap_if_idle(&mut self, now_ns: i64) -> bool {
        if self.state == TakeoverState::Closed {
            return false;
        }
        if now_ns.saturating_sub(self.last_activity_ns) >= TIER_A_IDLE_REAP_NS {
            self.state = TakeoverState::Closed;
            return true;
        }
        false
    }

    /// Transitions the session unconditionally to `Closed`.
    pub fn close(&mut self) {
        self.state = TakeoverState::Closed;
    }
}

/// Default-hostile origin router: unlisted origins ALWAYS escalate to `TierB` (`Mandrh`).
#[derive(Clone, Debug, Default)]
pub struct OriginTierRouter {
    html_allowlist: BTreeSet<String>,
    tier_a_allowlist: BTreeSet<String>,
    extra_vault_blocked: Vec<String>,
}

fn normalize_allowlist(origins: &[&str]) -> Result<BTreeSet<String>, WebviewError> {
    let mut out = BTreeSet::new();
    for raw in origins {
        if raw
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(
                "allowlisted origin contains control or invisible chars".to_owned(),
            ));
        }
        let norm = extract_url_origin(raw)?;
        out.insert(norm.to_ascii_lowercase());
    }
    Ok(out)
}

impl OriginTierRouter {
    /// Builds a router from normalized operator-signed `TierA` origins.
    pub fn new(
        allowlist_origins: &[&str],
        extra_vault_blocked: Vec<String>,
    ) -> Result<Self, WebviewError> {
        Self::with_html_allowlist(&[], allowlist_origins, extra_vault_blocked)
    }

    /// Builds a router with separate `Html` and `TierA` origin allowlists (`ADR-0057`).
    pub fn with_html_allowlist(
        html_origins: &[&str],
        tier_a_origins: &[&str],
        extra_vault_blocked: Vec<String>,
    ) -> Result<Self, WebviewError> {
        Ok(Self {
            html_allowlist: normalize_allowlist(html_origins)?,
            tier_a_allowlist: normalize_allowlist(tier_a_origins)?,
            extra_vault_blocked,
        })
    }

    /// Classifies `url` as `Html` or `TierA` when allowlisted, else default-hostile `TierB`.
    pub fn route(&self, url: &str) -> Result<BrowserExecutionTier, WebviewError> {
        if url
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(
                "browser URL contains control or invisible chars".to_owned(),
            ));
        }
        if is_vault_domain_blocked(url, &self.extra_vault_blocked)? {
            return Err(WebviewError::VaultDomainBlocked(url.to_owned()));
        }
        let norm = extract_url_origin(url)?.to_ascii_lowercase();
        if self.html_allowlist.contains(&norm) {
            Ok(BrowserExecutionTier::Html)
        } else if self.tier_a_allowlist.contains(&norm) {
            Ok(BrowserExecutionTier::TierA)
        } else {
            Ok(BrowserExecutionTier::TierB)
        }
    }
}

/// Default-deny per-method CDP allowlist mediator for `L4` Tier A Chromium (`ADR-0037`).
#[derive(Clone, Debug, Default)]
pub struct CdpAllowlistMediator;

impl CdpAllowlistMediator {
    /// Validates a single CDP method name against [`ALLOWED_CDP_METHODS`].
    pub fn validate_method(method: &str) -> Result<(), WebviewError> {
        if method
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(
                "CDP method contains control or invisible chars".to_owned(),
            ));
        }
        if ALLOWED_CDP_METHODS.contains(&method) {
            Ok(())
        } else {
            Err(WebviewError::PluginFrameDenied(format!(
                "CDP method '{method}' denied by default-deny allowlist"
            )))
        }
    }
}

fn is_env_truthy(name: &str) -> bool {
    std::env::var(name)
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

/// Validates that `path` is a safe absolute, regular, non-symlink, executable Tier A CDP binary.
fn is_safe_tier_a_cdp_binary(path: &Path) -> bool {
    if path.as_os_str().is_empty()
        || !path.is_absolute()
        || path
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return false;
    }
    srx_sys::is_safe_helper_file(path)
}

fn standard_tier_a_cdp_candidates() -> Vec<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        let mut paths = vec![
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            PathBuf::from("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            PathBuf::from("/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            PathBuf::from("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        ];
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            let apps = PathBuf::from(home).join("Applications");
            paths.push(apps.join("Google Chrome.app/Contents/MacOS/Google Chrome"));
            paths.push(apps.join("Chromium.app/Contents/MacOS/Chromium"));
            paths.push(apps.join("Brave Browser.app/Contents/MacOS/Brave Browser"));
            paths.push(apps.join("Microsoft Edge.app/Contents/MacOS/Microsoft Edge"));
        }
        paths
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        vec![
            PathBuf::from("/usr/bin/google-chrome"),
            PathBuf::from("/usr/bin/google-chrome-stable"),
            PathBuf::from("/usr/bin/chromium"),
            PathBuf::from("/usr/bin/chromium-browser"),
            PathBuf::from("/usr/bin/brave-browser"),
            PathBuf::from("/usr/bin/microsoft-edge"),
            PathBuf::from("/usr/bin/microsoft-edge-stable"),
        ]
    }
    #[cfg(windows)]
    {
        let mut paths = Vec::new();
        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LocalAppData"] {
            if let Some(base) = std::env::var_os(env_key).filter(|v| !v.is_empty()) {
                let root = PathBuf::from(base);
                paths.push(root.join(r"Google\Chrome\Application\chrome.exe"));
                paths.push(root.join(r"Chromium\Application\chrome.exe"));
                paths.push(root.join(r"BraveSoftware\Brave-Browser\Application\brave.exe"));
                paths.push(root.join(r"Microsoft\Edge\Application\msedge.exe"));
            }
        }
        paths
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

fn discover_tier_a_cdp_binary_from_inputs(
    explicit_env: Option<&Path>,
    disable_auto: bool,
    allow_auto: bool,
    candidates: &[PathBuf],
) -> Option<PathBuf> {
    if let Some(explicit) = explicit_env {
        // Explicit override fails closed: never fall back to auto-discovery.
        return is_safe_tier_a_cdp_binary(explicit).then(|| explicit.to_path_buf());
    }
    if !allow_auto || disable_auto {
        return None;
    }
    for cand in candidates {
        if is_safe_tier_a_cdp_binary(cand) {
            return Some(cand.clone());
        }
    }
    None
}

/// Discovers a safe Tier A CDP browser binary with explicit control over auto-discovery.
///
/// Checks `SRX_TIER_A_CDP_BIN` first (validating regular non-symlink executable file).
/// When unset and `allow_auto` is `true` and `SRX_TIER_A_DISABLE_AUTO_CDP` is not truthy,
/// probes standard local Chrome, Chromium, Brave, and Edge install paths.
#[must_use]
pub fn discover_tier_a_cdp_binary_with_auto(allow_auto: bool) -> Option<PathBuf> {
    let explicit = std::env::var_os("SRX_TIER_A_CDP_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let disable_auto = is_env_truthy("SRX_TIER_A_DISABLE_AUTO_CDP");
    let candidates = if explicit.is_none() && allow_auto && !disable_auto {
        standard_tier_a_cdp_candidates()
    } else {
        Vec::new()
    };
    discover_tier_a_cdp_binary_from_inputs(
        explicit.as_deref(),
        disable_auto,
        allow_auto,
        &candidates,
    )
}

/// Discovers a safe Tier A CDP browser binary.
///
/// Uses `SRX_TIER_A_CDP_BIN` when set. Outside unit tests, enables safe auto-discovery
/// unless `SRX_TIER_A_DISABLE_AUTO_CDP` is truthy (`1`/`true`). Inside unit tests, stays
/// deterministic (`cdp-staged`) unless `SRX_TIER_A_AUTO_DISCOVER` is truthy.
#[must_use]
pub fn discover_tier_a_cdp_binary() -> Option<PathBuf> {
    let allow_auto = !cfg!(test) || is_env_truthy("SRX_TIER_A_AUTO_DISCOVER");
    discover_tier_a_cdp_binary_with_auto(allow_auto)
}

fn sanitize_cdp_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut pending_space = false;
    for ch in raw.chars() {
        if (ch.is_control() && !ch.is_whitespace()) || crate::is_invisible_format(ch) {
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if out.len() + 1 > max_bytes {
                break;
            }
            out.push(' ');
            pending_space = false;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

fn is_interactive_ax_role(role_lower: &str) -> bool {
    matches!(
        role_lower,
        "button"
            | "link"
            | "textbox"
            | "searchbox"
            | "combobox"
            | "listbox"
            | "option"
            | "checkbox"
            | "radio"
            | "switch"
            | "slider"
            | "spinbutton"
            | "tab"
            | "menuitem"
            | "menuitemcheckbox"
            | "menuitemradio"
            | "treeitem"
            | "gridcell"
            | "summary"
            | "disclosuretriangle"
            | "fileinput"
    )
}

fn extract_ax_string_field<'a>(node: &'a serde_json::Value, key: &str) -> Option<&'a str> {
    let field = node.get(key)?;
    if let Some(s) = field.as_str() {
        return Some(s);
    }
    field.get("value").and_then(serde_json::Value::as_str)
}

/// Parses an `Accessibility.getFullAXTree` CDP result into capped, sanitized `@e1..@eN` refs.
#[must_use]
pub fn parse_ax_tree_element_refs(
    ax_tree: &serde_json::Value,
    frame_epoch: u64,
    max_refs: usize,
) -> Vec<ElementRef> {
    let cap = max_refs.min(MAX_CDP_SNAPSHOT_REFS);
    if cap == 0 {
        return Vec::new();
    }
    let Some(nodes) = ax_tree.get("nodes").and_then(serde_json::Value::as_array) else {
        return Vec::new();
    };
    let mut refs = Vec::with_capacity(cap.min(nodes.len()));
    for node in nodes.iter().take(MAX_CDP_SNAPSHOT_NODES_SCANNED) {
        if refs.len() >= cap {
            break;
        }
        if node
            .get("ignored")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        {
            continue;
        }
        let Some(raw_role) = extract_ax_string_field(node, "role") else {
            continue;
        };
        let role = sanitize_cdp_text(raw_role, MAX_CDP_NODE_ROLE_BYTES);
        let role_lower = role.to_ascii_lowercase();
        if !is_interactive_ax_role(&role_lower) {
            continue;
        }
        // Only read accessible name labels; never pull field `value` contents.
        let accessible_name = extract_ax_string_field(node, "name")
            .map(|s| sanitize_cdp_text(s, MAX_CDP_NODE_NAME_BYTES))
            .unwrap_or_default();
        refs.push(ElementRef {
            handle: format!("@e{}", refs.len() + 1),
            frame_epoch,
            role: role_lower,
            accessible_name,
        });
    }
    refs
}

fn find_dom_attr<'a>(attrs: &'a [serde_json::Value], name: &str) -> Option<&'a str> {
    let mut idx = 0usize;
    while idx + 1 < attrs.len() {
        if let Some(k) = attrs[idx].as_str()
            && k.eq_ignore_ascii_case(name)
        {
            return attrs[idx + 1].as_str();
        }
        idx += 2;
    }
    None
}

fn interactive_dom_role(tag_lower: &str, attrs: &[serde_json::Value]) -> Option<String> {
    if let Some(raw_role) = find_dom_attr(attrs, "role") {
        let role = sanitize_cdp_text(raw_role, MAX_CDP_NODE_ROLE_BYTES).to_ascii_lowercase();
        if is_interactive_ax_role(&role) {
            return Some(role);
        }
    }
    match tag_lower {
        "button" => Some("button".to_owned()),
        "a" if find_dom_attr(attrs, "href").is_some()
            || find_dom_attr(attrs, "onclick").is_some() =>
        {
            Some("link".to_owned())
        }
        "input" => {
            let input_type = find_dom_attr(attrs, "type")
                .map(|t| t.trim().to_ascii_lowercase())
                .unwrap_or_else(|| "text".to_owned());
            match input_type.as_str() {
                "hidden" => None,
                "checkbox" => Some("checkbox".to_owned()),
                "radio" => Some("radio".to_owned()),
                "submit" | "button" | "reset" | "image" => Some("button".to_owned()),
                "search" => Some("searchbox".to_owned()),
                "range" => Some("slider".to_owned()),
                "number" => Some("spinbutton".to_owned()),
                "file" => Some("fileinput".to_owned()),
                _ => Some("textbox".to_owned()),
            }
        }
        "textarea" => Some("textbox".to_owned()),
        "select" => Some("combobox".to_owned()),
        "summary" => Some("summary".to_owned()),
        "option" => Some("option".to_owned()),
        _ => None,
    }
}

fn collect_dom_text(node: &serde_json::Value, max_bytes: usize) -> String {
    let mut parts = Vec::new();
    let mut stack = vec![node];
    let mut visited = 0usize;
    let mut total_bytes = 0usize;
    while let Some(cur) = stack.pop() {
        if visited >= 64 || total_bytes >= max_bytes {
            break;
        }
        visited += 1;
        if cur.get("nodeType").and_then(serde_json::Value::as_u64) == Some(3)
            && let Some(raw) = cur.get("nodeValue").and_then(serde_json::Value::as_str)
        {
            let cleaned = sanitize_cdp_text(raw, max_bytes.saturating_sub(total_bytes));
            if !cleaned.is_empty() {
                total_bytes = total_bytes.saturating_add(cleaned.len() + 1);
                parts.push(cleaned);
            }
            continue;
        }
        if let Some(children) = cur.get("children").and_then(serde_json::Value::as_array) {
            for child in children.iter().rev() {
                stack.push(child);
            }
        }
    }
    sanitize_cdp_text(&parts.join(" "), max_bytes)
}

fn extract_dom_accessible_name(
    node: &serde_json::Value,
    tag_lower: &str,
    attrs: &[serde_json::Value],
) -> String {
    let is_password = tag_lower == "input"
        && find_dom_attr(attrs, "type").is_some_and(|t| t.trim().eq_ignore_ascii_case("password"));
    for attr in ["aria-label", "alt", "title", "placeholder"] {
        if let Some(raw) = find_dom_attr(attrs, attr) {
            let cleaned = sanitize_cdp_text(raw, MAX_CDP_NODE_NAME_BYTES);
            if !cleaned.is_empty() {
                return cleaned;
            }
        }
    }
    if !is_password
        && tag_lower == "input"
        && let Some(input_type) = find_dom_attr(attrs, "type")
        && matches!(
            input_type.trim().to_ascii_lowercase().as_str(),
            "submit" | "button" | "reset"
        )
        && let Some(raw) = find_dom_attr(attrs, "value")
    {
        let cleaned = sanitize_cdp_text(raw, MAX_CDP_NODE_NAME_BYTES);
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    if matches!(tag_lower, "button" | "a" | "summary" | "option") {
        return collect_dom_text(node, MAX_CDP_NODE_NAME_BYTES);
    }
    String::new()
}

/// Parses a `DOM.getDocument` CDP result into capped, sanitized interactive `@e1..@eN` refs.
#[must_use]
pub fn parse_dom_document_element_refs(
    dom_doc: &serde_json::Value,
    frame_epoch: u64,
    max_refs: usize,
) -> Vec<ElementRef> {
    let cap = max_refs.min(MAX_CDP_SNAPSHOT_REFS);
    if cap == 0 {
        return Vec::new();
    }
    let root = dom_doc.get("root").unwrap_or(dom_doc);
    let mut stack = vec![(root, 0usize)];
    let mut visited = 0usize;
    let mut refs = Vec::with_capacity(cap.min(64));

    while let Some((node, depth)) = stack.pop() {
        if refs.len() >= cap || visited >= MAX_CDP_SNAPSHOT_NODES_SCANNED {
            break;
        }
        visited += 1;
        if depth > MAX_CDP_DOM_DEPTH {
            continue;
        }
        let tag_lower = node
            .get("localName")
            .or_else(|| node.get("nodeName"))
            .and_then(serde_json::Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(
            tag_lower.as_str(),
            "script" | "style" | "meta" | "link" | "noscript" | "template"
        ) {
            continue;
        }
        let attrs = node
            .get("attributes")
            .and_then(serde_json::Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if let Some(role) = interactive_dom_role(&tag_lower, attrs) {
            let accessible_name = extract_dom_accessible_name(node, &tag_lower, attrs);
            refs.push(ElementRef {
                handle: format!("@e{}", refs.len() + 1),
                frame_epoch,
                role,
                accessible_name,
            });
            if refs.len() >= cap {
                break;
            }
        }
        if depth < MAX_CDP_DOM_DEPTH
            && let Some(children) = node.get("children").and_then(serde_json::Value::as_array)
        {
            for child in children.iter().rev() {
                stack.push((child, depth + 1));
            }
        }
    }
    refs
}

fn matches_flag_or_eq(arg: &str, flag: &str) -> bool {
    arg == flag || (arg.starts_with(flag) && arg.as_bytes().get(flag.len()) == Some(&b'='))
}

fn is_loopback_proxy_spec(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains(';')
        || trimmed.contains(',')
    {
        return false;
    }
    let Ok(origin) = extract_url_origin(trimmed) else {
        return false;
    };
    let Some(rest) = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
    else {
        return false;
    };
    let (host, port_str) = if let Some(after) = rest.strip_prefix("[::1]:") {
        ("[::1]", after)
    } else if let Some((h, p)) = rest.rsplit_once(':') {
        (h, p)
    } else {
        return false;
    };
    let valid_host = matches!(host, "127.0.0.1" | "[::1]" | "localhost");
    let valid_port = !port_str.starts_with('0')
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().is_ok_and(|p| p > 0);
    valid_host && valid_port
}

/// Validates Chromium launch arguments for `TierA` (`--remote-debugging-pipe` required).
pub fn validate_tier_a_launch_args(
    args: &[&str],
    confined_profile_dir: &Path,
) -> Result<(), WebviewError> {
    const FORBIDDEN_FLAGS: &[&str] = &[
        "--remote-debugging-port",
        "--remote-debugging-address",
        "--no-sandbox",
        "--disable-setuid-sandbox",
        "--disable-gpu-sandbox",
        "--disable-seccomp-filter-sandbox",
        "--disable-web-security",
        "--allow-file-access-from-files",
        "--allow-running-insecure-content",
        "--ignore-certificate-errors",
        "--proxy-pac-url",
        "--host-resolver-rules",
        "--load-extension",
        "--disable-extensions-except",
    ];
    let mut has_pipe = false;
    let mut has_confined_profile = false;
    let expected_prefix = format!("--user-data-dir={}", confined_profile_dir.display());
    for &arg in args {
        if arg
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(
                "Chromium launch arg contains control or invisible chars".to_owned(),
            ));
        }
        if arg == "--remote-debugging-pipe" {
            has_pipe = true;
        }
        if FORBIDDEN_FLAGS.iter().any(|f| matches_flag_or_eq(arg, f)) {
            return Err(WebviewError::PluginFrameDenied(format!(
                "forbidden Tier A Chromium flag '{}'",
                sanitize_cdp_text(arg, 96)
            )));
        }
        if arg == "--proxy-server" {
            return Err(WebviewError::PluginFrameDenied(
                "Tier A --proxy-server must use inline loopback URL form".to_owned(),
            ));
        }
        if let Some(proxy_val) = arg.strip_prefix("--proxy-server=")
            && !is_loopback_proxy_spec(proxy_val)
        {
            return Err(WebviewError::PluginFrameDenied(format!(
                "forbidden non-loopback Tier A proxy '{}'",
                sanitize_cdp_text(proxy_val, 96)
            )));
        }
        if arg == expected_prefix {
            has_confined_profile = true;
        } else if arg == "--user-data-dir" || arg.starts_with("--user-data-dir=") {
            return Err(WebviewError::PluginFrameDenied(
                "Tier A --user-data-dir must match the confined ephemeral 0700 directory"
                    .to_owned(),
            ));
        }
    }
    if !has_pipe {
        return Err(WebviewError::PluginFrameDenied(
            "Tier A Chromium requires --remote-debugging-pipe".to_owned(),
        ));
    }
    if !has_confined_profile {
        return Err(WebviewError::PluginFrameDenied(
            "Tier A Chromium requires confined --user-data-dir".to_owned(),
        ));
    }
    Ok(())
}

/// Confined `0700` ephemeral profile directory for a single `TierA` Chromium session.
pub struct EphemeralTierAProfileDir {
    path: PathBuf,
    max_bytes: u64,
}

impl EphemeralTierAProfileDir {
    /// Creates `<root>/<session_id>` with mode `0700`, rejecting symlinks.
    pub fn create(root: &Path, session_id: &str) -> Result<Self, WebviewError> {
        if session_id.is_empty()
            || session_id.len() > 64
            || !session_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(WebviewError::InvalidProfileId(
                "invalid ephemeral Tier A session_id".to_owned(),
            ));
        }
        ensure_dir_0700_nosymlink(root, "tier-a profile root")?;
        let path = root.join(session_id);
        ensure_dir_0700_nosymlink(&path, "tier-a profile dir")?;
        Ok(Self {
            path,
            max_bytes: TIER_A_PROFILE_MAX_BYTES,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Checks whether current bytes in the profile directory stay within `256 MiB`.
    pub fn check_quota(&self, current_bytes: u64) -> Result<(), WebviewError> {
        if current_bytes > self.max_bytes {
            return Err(WebviewError::Storage(format!(
                "Tier A profile exceeded {} byte quota",
                self.max_bytes
            )));
        }
        Ok(())
    }
}

impl Drop for EphemeralTierAProfileDir {
    fn drop(&mut self) {
        let _ = srx_sys::remove_dir_all_nofollow(&self.path, "tier-a-profile");
    }
}

fn ensure_dir_0700_nosymlink(path: &Path, label: &str) -> Result<(), WebviewError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err(WebviewError::Storage(format!(
            "{label} must be a real non-symlink directory"
        )));
    }
    srx_sys::ensure_private_dir(path, label)
        .map_err(|err| WebviewError::Storage(format!("prepare {label}: {err}")))?;
    Ok(())
}

/// Removes orphaned ephemeral `TierA` profile dirs left after `SIGKILL` or crash.
pub fn sweep_orphaned_tier_a_profiles(
    root: &Path,
    active_session_ids: &BTreeSet<String>,
) -> Result<usize, WebviewError> {
    if !root.exists() {
        return Ok(0);
    }
    let meta = fs::symlink_metadata(root)
        .map_err(|e| WebviewError::Storage(format!("stat tier-a root: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(WebviewError::Storage(
            "tier-a root must be a real non-symlink directory".to_owned(),
        ));
    }
    let mut removed = 0usize;
    for entry in
        fs::read_dir(root).map_err(|e| WebviewError::Storage(format!("read tier-a root: {e}")))?
    {
        let entry = entry.map_err(|e| WebviewError::Storage(format!("read entry: {e}")))?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if active_session_ids.contains(&name) {
            continue;
        }
        let path = entry.path();
        if let Ok(emeta) = fs::symlink_metadata(&path)
            && !emeta.file_type().is_symlink()
            && emeta.is_dir()
        {
            srx_sys::remove_dir_all_nofollow(&path, "tier-a-profile")
                .map_err(|e| WebviewError::Storage(format!("remove orphan dir: {e}")))?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Attestation and capability descriptor for an optional `Mandrh` `TierB` viewport endpoint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandrhViewportEndpoint {
    pub endpoint_id: String,
    pub negotiated_caps: u64,
    pub attest_tlv_tag: Option<u16>,
    pub attest_verified: bool,
    pub mandrh_available: bool,
}

/// Fail-closed check for `TierB` `Mandrh` viewport sessions (never downgrades to `TierA`).
pub fn validate_tier_b_endpoint(ep: &MandrhViewportEndpoint) -> Result<(), WebviewError> {
    if !ep.mandrh_available {
        return Err(WebviewError::PluginFrameDenied(
            "Tier B refused: Mandrh/KVM unavailable (no silent Tier A downgrade)".to_owned(),
        ));
    }
    let required = CapFlags::MANDRH_HOST_V1.bits() | CapFlags::BROWSER_VIEWPORT_V1.bits();
    if ep.negotiated_caps & required != required {
        return Err(WebviewError::PluginFrameDenied(
            "Tier B refused: missing MANDRH_HOST_V1 or BROWSER_VIEWPORT_V1".to_owned(),
        ));
    }
    if ep.attest_tlv_tag != Some(EXT_TAG_MANDRH_ATTEST) || !ep.attest_verified {
        return Err(WebviewError::PluginFrameDenied(
            "Tier B refused: unattested Mandrh endpoint".to_owned(),
        ));
    }
    Ok(())
}

/// One bounded dirty rectangle transferred over `virtio-vsock` into `SHM_VIEWPORT_V1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirtyRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub byte_len: u64,
}

/// One Tier B dirty-rect frame envelope validated before copy into host-owned SHM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirtyRectFrame {
    pub viewport_width: u32,
    pub viewport_height: u32,
    pub fps: u32,
    pub rects: Vec<DirtyRect>,
}

impl DirtyRectFrame {
    /// Validates pixel dimensions, rect count, rect bounds, FPS, and `32 MiB/s` budget.
    pub fn validate(&self) -> Result<u64, WebviewError> {
        if self.viewport_width == 0
            || self.viewport_height == 0
            || self.viewport_width > MAX_VIEWPORT_DIM
            || self.viewport_height > MAX_VIEWPORT_DIM
        {
            return Err(WebviewError::ImageRejected(format!(
                "viewport {}x{} outside 1..={MAX_VIEWPORT_DIM}",
                self.viewport_width, self.viewport_height
            )));
        }
        if self.fps == 0 || self.fps > MAX_VIEWPORT_FPS {
            return Err(WebviewError::ImageRejected(format!(
                "viewport fps {} outside 1..={MAX_VIEWPORT_FPS}",
                self.fps
            )));
        }
        if self.rects.len() > MAX_DIRTY_RECTS_PER_FRAME {
            return Err(WebviewError::ImageRejected(format!(
                "dirty rect count {} exceeds {MAX_DIRTY_RECTS_PER_FRAME}",
                self.rects.len()
            )));
        }
        let mut frame_bytes = 0u64;
        for rect in &self.rects {
            if rect.width == 0
                || rect.height == 0
                || rect.x.saturating_add(rect.width) > self.viewport_width
                || rect.y.saturating_add(rect.height) > self.viewport_height
            {
                return Err(WebviewError::ImageRejected(
                    "dirty rect exceeds viewport bounds".to_owned(),
                ));
            }
            frame_bytes = frame_bytes.saturating_add(rect.byte_len);
        }
        let projected_bps = frame_bytes.saturating_mul(u64::from(self.fps));
        if projected_bps > MAX_VSOCK_BPS {
            return Err(WebviewError::ImageRejected(format!(
                "dirty-rect stream {projected_bps} B/s exceeds {MAX_VSOCK_BPS} B/s cap"
            )));
        }
        Ok(frame_bytes)
    }
}

/// Pure-Rust bounded RFC 4648 base64 decoder (rejects whitespace-free malformed input and overflow).
fn decode_base64_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, WebviewError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }

    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err(WebviewError::Ipc(
            "invalid base64 length in CDP screenshot payload".to_owned(),
        ));
    }
    let estimated = (bytes.len() / 4) * 3;
    if estimated > max_bytes.saturating_add(2) {
        return Err(WebviewError::Ipc(format!(
            "base64 CDP payload exceeds {max_bytes} bytes"
        )));
    }
    let mut out = Vec::with_capacity(estimated.min(max_bytes));
    let mut idx = 0usize;
    while idx < bytes.len() {
        let c0 = bytes[idx];
        let c1 = bytes[idx + 1];
        let c2 = bytes[idx + 2];
        let c3 = bytes[idx + 3];
        let v0 = val(c0).ok_or_else(|| WebviewError::Ipc("invalid base64 char".to_owned()))?;
        let v1 = val(c1).ok_or_else(|| WebviewError::Ipc("invalid base64 char".to_owned()))?;
        let b0 = (v0 << 2) | (v1 >> 4);
        out.push(b0);
        if c2 == b'=' {
            if c3 != b'=' || idx + 4 != bytes.len() {
                return Err(WebviewError::Ipc("invalid base64 padding".to_owned()));
            }
            if (v1 & 0x0f) != 0 {
                return Err(WebviewError::Ipc(
                    "non-canonical base64 padding bits".to_owned(),
                ));
            }
            break;
        }
        let v2 = val(c2).ok_or_else(|| WebviewError::Ipc("invalid base64 char".to_owned()))?;
        let b1 = (v1 << 4) | (v2 >> 2);
        out.push(b1);
        if c3 == b'=' {
            if idx + 4 != bytes.len() {
                return Err(WebviewError::Ipc("invalid base64 padding".to_owned()));
            }
            if (v2 & 0x03) != 0 {
                return Err(WebviewError::Ipc(
                    "non-canonical base64 padding bits".to_owned(),
                ));
            }
            break;
        }
        let v3 = val(c3).ok_or_else(|| WebviewError::Ipc("invalid base64 char".to_owned()))?;
        let b2 = (v2 << 6) | v3;
        out.push(b2);
        if out.len() > max_bytes {
            return Err(WebviewError::Ipc(format!(
                "decoded CDP payload exceeds {max_bytes} bytes"
            )));
        }
        idx += 4;
    }
    if out.len() > max_bytes {
        return Err(WebviewError::Ipc(format!(
            "decoded CDP payload exceeds {max_bytes} bytes"
        )));
    }
    Ok(out)
}

fn validate_tier_a_navigation_url(url: &str) -> Result<String, WebviewError> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > crate::preview::MAX_URL_BYTES
        || trimmed
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::Ipc(
            "CDP navigate URL is empty, oversized, or contains control/BiDi chars".to_owned(),
        ));
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        return Err(WebviewError::PluginFrameDenied(
            "CDP navigate URL must use http:// or https://".to_owned(),
        ));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(WebviewError::PluginFrameDenied(
            "CDP navigate URL authority is empty or contains userinfo".to_owned(),
        ));
    }
    if is_vault_domain_blocked(trimmed, &[])? {
        return Err(WebviewError::VaultDomainBlocked(trimmed.to_owned()));
    }
    extract_url_origin(trimmed)
}

fn read_nul_frame_bounded<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Vec<u8>, WebviewError> {
    let mut buf = Vec::new();
    let read = reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\0', &mut buf)
        .map_err(|e| WebviewError::Ipc(format!("CDP pipe read failed: {e}")))?;
    if read == 0 {
        return Err(WebviewError::Ipc("CDP pipe closed (EOF)".to_owned()));
    }
    if buf.last() != Some(&b'\0') {
        if read > max_bytes {
            // Discard the oversized frame tail so the next read starts at a frame boundary.
            reader
                .take(MAX_CDP_DRAIN_BYTES)
                .skip_until(b'\0')
                .map_err(|e| WebviewError::Ipc(format!("CDP pipe read failed: {e}")))?;
        }
        return Err(WebviewError::Ipc(format!(
            "CDP pipe frame exceeded {max_bytes} bytes or lacked NUL terminator"
        )));
    }
    buf.pop();
    if buf.len() > max_bytes {
        return Err(WebviewError::Ipc(format!(
            "CDP pipe frame exceeded {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

fn check_forbidden_key_input(payload: &serde_json::Value) -> Result<(), WebviewError> {
    let key_raw = payload
        .get("key")
        .or_else(|| payload.get("code"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim();
    if key_raw
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(WebviewError::Ipc(
            "CDP key input contains control or invisible chars".to_owned(),
        ));
    }
    let key_lower = key_raw.to_ascii_lowercase();
    if key_lower == "f12" {
        return Err(WebviewError::PluginFrameDenied(
            "CDP input blocked: F12 devtools shortcut forbidden".to_owned(),
        ));
    }

    let mut has_ctrl_or_meta = payload
        .get("ctrl")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || payload
            .get("ctrlKey")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        || payload
            .get("meta")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
        || payload
            .get("metaKey")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
    let mut has_alt = payload
        .get("alt")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
        || payload
            .get("altKey")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

    if let Some(mods_num) = payload.get("modifiers").and_then(serde_json::Value::as_u64) {
        if mods_num & 1 != 0 {
            has_alt = true;
        }
        if mods_num & (2 | 4) != 0 {
            has_ctrl_or_meta = true;
        }
    }
    if let Some(mods_arr) = payload
        .get("modifiers")
        .and_then(serde_json::Value::as_array)
    {
        for item in mods_arr {
            if let Some(m) = item.as_str() {
                let ml = m.trim().to_ascii_lowercase();
                if matches!(ml.as_str(), "control" | "ctrl" | "meta" | "command" | "cmd") {
                    has_ctrl_or_meta = true;
                } else if ml == "alt" {
                    has_alt = true;
                }
            }
        }
    }

    if has_alt && key_lower == "f4" {
        return Err(WebviewError::PluginFrameDenied(
            "CDP input blocked: Alt+F4 shortcut forbidden".to_owned(),
        ));
    }
    if has_ctrl_or_meta && matches!(key_lower.as_str(), "c" | "v" | "x" | "l" | "t" | "n" | "w") {
        return Err(WebviewError::PluginFrameDenied(format!(
            "CDP input blocked: clipboard/omnibox/window shortcut '{key_raw}' forbidden"
        )));
    }
    // Also reject compact chord strings like "Ctrl+C", "Meta+L", "Command+V".
    if key_lower.contains('+') {
        let mut parts = key_lower.split('+').map(str::trim);
        let mut chord_ctrl_meta = false;
        let mut chord_alt = false;
        let mut final_key = "";
        for part in parts.by_ref() {
            if matches!(part, "control" | "ctrl" | "meta" | "command" | "cmd") {
                chord_ctrl_meta = true;
            } else if part == "alt" {
                chord_alt = true;
            } else {
                final_key = part;
            }
        }
        if chord_alt && final_key == "f4" {
            return Err(WebviewError::PluginFrameDenied(
                "CDP input blocked: Alt+F4 shortcut forbidden".to_owned(),
            ));
        }
        if chord_ctrl_meta && matches!(final_key, "c" | "v" | "x" | "l" | "t" | "n" | "w" | "f12") {
            return Err(WebviewError::PluginFrameDenied(format!(
                "CDP input blocked: forbidden shortcut chord '{key_raw}'"
            )));
        }
    }
    Ok(())
}

/// Pure-Rust NUL-delimited `--remote-debugging-pipe` CDP JSON-RPC transport (`ADR-0037`).
pub struct CdpPipeTransport<R: Read, W: Write> {
    reader: BufReader<R>,
    writer: W,
    next_id: u64,
    session_id: Option<String>,
}

impl<R: Read, W: Write> CdpPipeTransport<R, W> {
    /// Creates a new CDP pipe transport with command IDs starting at `1`.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
            next_id: 1,
            session_id: None,
        }
    }

    /// Exchanges one NUL-delimited CDP JSON-RPC frame, optionally scoped to the attached page session.
    fn exchange_frame(
        &mut self,
        method: &str,
        params: serde_json::Value,
        attach_session: bool,
    ) -> Result<serde_json::Value, WebviewError> {
        if self.next_id == u64::MAX {
            return Err(WebviewError::Ipc(
                "CDP command id space exhausted".to_owned(),
            ));
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let mut req = serde_json::json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if attach_session
            && let Some(sid) = self.session_id.as_deref()
            && let Some(obj) = req.as_object_mut()
        {
            obj.insert("sessionId".to_owned(), serde_json::json!(sid));
        }
        let mut encoded = serde_json::to_vec(&req)
            .map_err(|e| WebviewError::Ipc(format!("encode CDP request failed: {e}")))?;
        crate::precheck_json_depth(&encoded, crate::MAX_JSON_NESTING_DEPTH)?;
        if encoded.len() > MAX_CDP_FRAME_BYTES {
            return Err(WebviewError::Ipc(format!(
                "CDP request exceeds {MAX_CDP_FRAME_BYTES} bytes"
            )));
        }
        encoded.push(b'\0');
        self.writer
            .write_all(&encoded)
            .map_err(|e| WebviewError::Ipc(format!("CDP pipe write failed: {e}")))?;
        self.writer
            .flush()
            .map_err(|e| WebviewError::Ipc(format!("CDP pipe flush failed: {e}")))?;

        for _ in 0..MAX_CDP_READ_FRAMES {
            let raw = read_nul_frame_bounded(&mut self.reader, MAX_CDP_FRAME_BYTES)?;
            crate::precheck_json_depth(&raw, crate::MAX_JSON_NESTING_DEPTH)?;
            let val: serde_json::Value = serde_json::from_slice(&raw)
                .map_err(|e| WebviewError::Ipc(format!("invalid CDP JSON response: {e}")))?;
            if val.get("id").and_then(serde_json::Value::as_u64) != Some(id) {
                // Skip unsolicited async CDP events without matching command id.
                continue;
            }
            if let Some(err_obj) = val.get("error") {
                return Err(WebviewError::Ipc(format!(
                    "CDP command error: {}",
                    sanitize_cdp_text(&err_obj.to_string(), 256)
                )));
            }
            return Ok(val
                .get("result")
                .cloned()
                .unwrap_or(serde_json::Value::Null));
        }
        Err(WebviewError::Ipc(format!(
            "CDP response id {id} not received within {MAX_CDP_READ_FRAMES} frames"
        )))
    }

    fn has_session(&self) -> bool {
        self.session_id.is_some()
    }

    /// Attaches this transport to the initial Chromium page target (creating one if absent).
    ///
    /// Prefers an active `http://` or `https://` page target when re-attaching after a
    /// cross-origin / COOP navigation swap. `Target.*` remains excluded from
    /// [`ALLOWED_CDP_METHODS`] so callers cannot switch targets.
    fn bootstrap_initial_page_session(&mut self) -> Result<String, WebviewError> {
        let targets = self.exchange_frame("Target.getTargets", serde_json::json!({}), false)?;
        let existing_target = targets
            .get("targetInfos")
            .and_then(serde_json::Value::as_array)
            .and_then(|infos| {
                let mut fallback = None;
                for info in infos {
                    if info.get("type").and_then(serde_json::Value::as_str) != Some("page") {
                        continue;
                    }
                    let Some(id) = info.get("targetId").and_then(serde_json::Value::as_str) else {
                        continue;
                    };
                    let url = info
                        .get("url")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("");
                    if url.starts_with("http://") || url.starts_with("https://") {
                        return Some(id.to_owned());
                    }
                    if fallback.is_none() {
                        fallback = Some(id.to_owned());
                    }
                }
                fallback
            });
        let target_id = match existing_target {
            Some(id) => id,
            None => {
                let created = self.exchange_frame(
                    "Target.createTarget",
                    serde_json::json!({ "url": "about:blank" }),
                    false,
                )?;
                created
                    .get("targetId")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| {
                        WebviewError::Ipc("CDP Target.createTarget missing targetId".to_owned())
                    })?
            }
        };
        let attached = self.exchange_frame(
            "Target.attachToTarget",
            serde_json::json!({ "targetId": target_id, "flatten": true }),
            false,
        )?;
        let session_id = attached
            .get("sessionId")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned)
            .ok_or_else(|| {
                WebviewError::Ipc("CDP Target.attachToTarget missing sessionId".to_owned())
            })?;
        self.session_id = Some(session_id.clone());
        Ok(session_id)
    }

    /// Validates `method` against the default-deny allowlist and exchanges one NUL-delimited frame.
    pub fn send_command(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, WebviewError> {
        CdpAllowlistMediator::validate_method(method)?;
        self.exchange_frame(method, params, true)
    }

    /// Validates origin and vault policy, then sends allowlisted `Page.navigate`.
    pub fn navigate(&mut self, url: &str) -> Result<serde_json::Value, WebviewError> {
        let _ = validate_tier_a_navigation_url(url)?;
        self.send_command("Page.navigate", serde_json::json!({ "url": url.trim() }))
    }

    /// Sends allowlisted `Emulation.setDeviceMetricsOverride` after dimension validation.
    pub fn set_viewport(&mut self, width: u32, height: u32) -> Result<(), WebviewError> {
        if width == 0 || height == 0 || width > MAX_VIEWPORT_DIM || height > MAX_VIEWPORT_DIM {
            return Err(WebviewError::ImageRejected(format!(
                "viewport {width}x{height} outside 1..={MAX_VIEWPORT_DIM}"
            )));
        }
        let _ = self.send_command(
            "Emulation.setDeviceMetricsOverride",
            serde_json::json!({
                "width": width,
                "height": height,
                "deviceScaleFactor": 1,
                "mobile": false,
            }),
        )?;
        Ok(())
    }

    /// Captures one PNG screenshot via `Page.captureScreenshot` and base64-decodes it.
    pub fn capture_screenshot(&mut self) -> Result<Vec<u8>, WebviewError> {
        let res = self.send_command(
            "Page.captureScreenshot",
            serde_json::json!({ "format": "png" }),
        )?;
        let data = res
            .get("data")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                WebviewError::Ipc("CDP captureScreenshot missing string 'data'".to_owned())
            })?;
        decode_base64_bounded(data, MAX_CDP_FRAME_BYTES)
    }

    /// Fetches the accessibility tree via allowlisted `Accessibility.getFullAXTree`.
    pub fn get_ax_tree(&mut self) -> Result<serde_json::Value, WebviewError> {
        self.send_command("Accessibility.getFullAXTree", serde_json::json!({}))
    }

    /// Fetches a bounded read-only DOM document via allowlisted `DOM.getDocument`.
    pub fn get_dom_document(&mut self) -> Result<serde_json::Value, WebviewError> {
        self.send_command(
            "DOM.getDocument",
            serde_json::json!({ "depth": 16, "pierce": false }),
        )
    }

    /// Fetches and parses sanitized interactive `@e1..@eN` refs from `Accessibility.getFullAXTree`.
    pub fn snapshot_element_refs(
        &mut self,
        frame_epoch: u64,
        max_refs: usize,
    ) -> Result<Vec<ElementRef>, WebviewError> {
        let tree = self.get_ax_tree()?;
        Ok(parse_ax_tree_element_refs(&tree, frame_epoch, max_refs))
    }

    /// Maps validated input actions onto allowlisted `Input.*` CDP commands with shortcut lockdown.
    pub fn dispatch_input(
        &mut self,
        kind: &str,
        payload: &serde_json::Value,
    ) -> Result<(), WebviewError> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "click" => {
                let x = payload
                    .get("x")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let y = payload
                    .get("y")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let button = payload
                    .get("button")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("left");
                let _ = self.send_command(
                    "Input.dispatchMouseEvent",
                    serde_json::json!({
                        "type": "mousePressed",
                        "x": x,
                        "y": y,
                        "button": button,
                        "clickCount": 1,
                    }),
                )?;
                let _ = self.send_command(
                    "Input.dispatchMouseEvent",
                    serde_json::json!({
                        "type": "mouseReleased",
                        "x": x,
                        "y": y,
                        "button": button,
                        "clickCount": 1,
                    }),
                )?;
                Ok(())
            }
            "scroll" => {
                let x = payload
                    .get("x")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let y = payload
                    .get("y")
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let dx = payload
                    .get("deltaX")
                    .or_else(|| payload.get("dx"))
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let dy = payload
                    .get("deltaY")
                    .or_else(|| payload.get("dy"))
                    .and_then(serde_json::Value::as_f64)
                    .unwrap_or(0.0);
                let _ = self.send_command(
                    "Input.dispatchMouseEvent",
                    serde_json::json!({
                        "type": "mouseWheel",
                        "x": x,
                        "y": y,
                        "deltaX": dx,
                        "deltaY": dy,
                    }),
                )?;
                Ok(())
            }
            "key" | "type" => {
                check_forbidden_key_input(payload)?;
                let key = payload
                    .get("key")
                    .or_else(|| payload.get("text"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if key
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
                {
                    return Err(WebviewError::Ipc(
                        "CDP key/type input contains control or invisible chars".to_owned(),
                    ));
                }
                let _ = self.send_command(
                    "Input.dispatchKeyEvent",
                    serde_json::json!({
                        "type": if kind.eq_ignore_ascii_case("type") { "char" } else { "keyDown" },
                        "key": key,
                        "text": key,
                    }),
                )?;
                Ok(())
            }
            "pinch" => Ok(()),
            other => Err(WebviewError::PluginFrameDenied(format!(
                "unsupported CDP input kind '{other}'"
            ))),
        }
    }
}

/// Builder for hardened Tier A Chromium `--remote-debugging-pipe` launch arguments (`ADR-0037`).
#[derive(Clone, Debug)]
pub struct TierACdpLaunchSpec;

impl TierACdpLaunchSpec {
    /// Builds and self-validates Chromium launch arguments confined to `profile_dir`.
    pub fn build_args(
        profile_dir: &EphemeralTierAProfileDir,
        width: u32,
        height: u32,
        proxy_addr: Option<&str>,
    ) -> Result<Vec<String>, WebviewError> {
        if width == 0 || height == 0 || width > MAX_VIEWPORT_DIM || height > MAX_VIEWPORT_DIM {
            return Err(WebviewError::ImageRejected(format!(
                "viewport {width}x{height} outside 1..={MAX_VIEWPORT_DIM}"
            )));
        }
        let mut args = vec![
            "--headless=new".to_owned(),
            "--remote-debugging-pipe".to_owned(),
            format!("--user-data-dir={}", profile_dir.path().display()),
            "--no-first-run".to_owned(),
            "--no-default-browser-check".to_owned(),
            "--disable-quic".to_owned(),
            "--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_owned(),
            format!("--window-size={width},{height}"),
        ];
        if let Some(proxy) = proxy_addr {
            let trimmed = proxy.trim();
            if trimmed.is_empty()
                || trimmed
                    .chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c))
            {
                return Err(WebviewError::Ipc(
                    "Tier A proxy address is empty or contains control/BiDi chars".to_owned(),
                ));
            }
            args.push(format!("--proxy-server={trimmed}"));
        }
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        validate_tier_a_launch_args(&refs, profile_dir.path())?;
        Ok(args)
    }
}

/// Live out-of-process Tier A Chromium (FD 3/4 pipe) or `srx-webview cdp-mock` (stdin/stdout) session.
pub struct TierACdpChildSession {
    child: Child,
    transport: CdpPipeTransport<Box<dyn Read + Send>, Box<dyn Write + Send>>,
    profile_dir: EphemeralTierAProfileDir,
    pub width: u32,
    pub height: u32,
    pub origin: String,
    pub frame_epoch: u64,
    pub last_activity_ns: i64,
}

impl TierACdpChildSession {
    /// Spawns a confined helper binary over `--remote-debugging-pipe` with scrubbed environment.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        bin_path: &Path,
        use_cdp_mock: bool,
        profile_root: &Path,
        session_id: &str,
        width: u32,
        height: u32,
        proxy_addr: Option<&str>,
        now_ns: i64,
    ) -> Result<Self, WebviewError> {
        if !is_safe_tier_a_cdp_binary(bin_path) {
            return Err(WebviewError::PluginFrameDenied(format!(
                "refusing unsafe Tier A CDP helper binary: {}",
                bin_path.display()
            )));
        }
        let profile_dir = EphemeralTierAProfileDir::create(profile_root, session_id)?;
        let launch_args = TierACdpLaunchSpec::build_args(&profile_dir, width, height, proxy_addr)?;

        let mut cmd = Command::new(bin_path);
        cmd.env_clear();
        for key in ["PATH", "HOME", "TMPDIR"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        let is_mock = use_cdp_mock && bin_path.file_name() == Some(OsStr::new("srx-webview"));
        if is_mock {
            cmd.arg("cdp-mock");
        }
        cmd.args(&launch_args);

        let (mut child, mut transport) = if is_mock {
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            let mut child = cmd
                .spawn()
                .map_err(|e| WebviewError::Ipc(format!("spawn Tier A CDP child failed: {e}")))?;
            let Some(stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(WebviewError::Ipc(
                    "Tier A CDP child missing piped stdin".to_owned(),
                ));
            };
            let Some(stdout) = child.stdout.take() else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(WebviewError::Ipc(
                    "Tier A CDP child missing piped stdout".to_owned(),
                ));
            };
            let transport = CdpPipeTransport::new(
                Box::new(stdout) as Box<dyn Read + Send>,
                Box::new(stdin) as Box<dyn Write + Send>,
            );
            (child, transport)
        } else {
            #[cfg(unix)]
            {
                let spawned = srx_sandbox::spawn_with_cdp_pipes(&mut cmd).map_err(|e| {
                    WebviewError::Ipc(format!("spawn Tier A Chromium FD 3/4 pipe failed: {e}"))
                })?;
                let child = spawned.child;
                let transport = CdpPipeTransport::new(
                    Box::new(spawned.from_child) as Box<dyn Read + Send>,
                    Box::new(spawned.to_child) as Box<dyn Write + Send>,
                );
                (child, transport)
            }
            #[cfg(not(unix))]
            {
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null());
                let mut child = cmd.spawn().map_err(|e| {
                    WebviewError::Ipc(format!("spawn Tier A CDP child failed: {e}"))
                })?;
                let Some(stdin) = child.stdin.take() else {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(WebviewError::Ipc(
                        "Tier A CDP child missing piped stdin".to_owned(),
                    ));
                };
                let Some(stdout) = child.stdout.take() else {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(WebviewError::Ipc(
                        "Tier A CDP child missing piped stdout".to_owned(),
                    ));
                };
                let transport = CdpPipeTransport::new(
                    Box::new(stdout) as Box<dyn Read + Send>,
                    Box::new(stdin) as Box<dyn Write + Send>,
                );
                (child, transport)
            }
        };

        if !is_mock && let Err(err) = transport.bootstrap_initial_page_session() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }
        if let Err(err) = transport.set_viewport(width, height) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }

        Ok(Self {
            child,
            transport,
            profile_dir,
            width,
            height,
            origin: String::new(),
            frame_epoch: 0,
            last_activity_ns: now_ns,
        })
    }

    /// Navigates the live child session after origin and vault validation.
    pub fn navigate(&mut self, url: &str, now_ns: i64) -> Result<serde_json::Value, WebviewError> {
        let origin = validate_tier_a_navigation_url(url)?;
        let res = self.transport.navigate(url)?;
        self.origin = origin;
        self.frame_epoch = self.frame_epoch.saturating_add(1);
        self.last_activity_ns = now_ns;
        Ok(res)
    }

    fn reattach_after_page_swap(&mut self, err: &WebviewError) -> Result<bool, WebviewError> {
        if self.transport.has_session()
            && err.to_string().contains("Not attached to an active page")
        {
            std::thread::sleep(std::time::Duration::from_millis(150));
            let _ = self.transport.bootstrap_initial_page_session()?;
            self.transport.set_viewport(self.width, self.height)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Captures a PNG screenshot over the live CDP pipe, re-attaching once per swap on COOP navigation.
    pub fn capture_screenshot(&mut self, now_ns: i64) -> Result<Vec<u8>, WebviewError> {
        let mut last_err = None;
        for attempt in 0..3 {
            match self.transport.capture_screenshot() {
                Ok(bytes) => {
                    self.last_activity_ns = now_ns;
                    return Ok(bytes);
                }
                Err(err) if attempt < 2 && self.reattach_after_page_swap(&err)? => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err
            .unwrap_or_else(|| WebviewError::Ipc("CDP captureScreenshot failed".to_owned())))
    }

    /// Fetches the accessibility tree over the live CDP pipe.
    pub fn get_ax_tree(&mut self, now_ns: i64) -> Result<serde_json::Value, WebviewError> {
        let tree = self.transport.get_ax_tree()?;
        self.last_activity_ns = now_ns;
        Ok(tree)
    }

    /// Fetches a bounded read-only DOM document over the live CDP pipe.
    pub fn get_dom_document(&mut self, now_ns: i64) -> Result<serde_json::Value, WebviewError> {
        let doc = self.transport.get_dom_document()?;
        self.last_activity_ns = now_ns;
        Ok(doc)
    }

    /// Fetches capped, sanitized interactive `@e1..@eN` refs over the live CDP pipe.
    pub fn snapshot_element_refs(
        &mut self,
        frame_epoch: u64,
        max_refs: usize,
        now_ns: i64,
    ) -> Result<Vec<ElementRef>, WebviewError> {
        let mut last_err = None;
        for attempt in 0..2 {
            match self.transport.snapshot_element_refs(frame_epoch, max_refs) {
                Ok(refs) => {
                    self.last_activity_ns = now_ns;
                    return Ok(refs);
                }
                Err(err) if attempt == 0 && self.reattach_after_page_swap(&err)? => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or_else(|| WebviewError::Ipc("CDP snapshot failed".to_owned())))
    }

    /// Dispatches validated input over the live CDP pipe with shortcut lockdown.
    pub fn dispatch_input(
        &mut self,
        kind: &str,
        payload: &serde_json::Value,
        now_ns: i64,
    ) -> Result<(), WebviewError> {
        self.transport.dispatch_input(kind, payload)?;
        self.last_activity_ns = now_ns;
        Ok(())
    }

    /// Returns the confined `0700` ephemeral profile path.
    pub fn profile_path(&self) -> &Path {
        self.profile_dir.path()
    }
}

impl Drop for TierACdpChildSession {
    fn drop(&mut self) {
        // Kill and reap child BEFORE `profile_dir` drops and removes the 0700 directory.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Outcome returned when opening a Tier A session in [`TierACdpSessionPool`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierAOpenOutcome {
    pub session_id: String,
    pub origin: String,
    pub width: u32,
    pub height: u32,
    pub transport: String,
}

/// Maximum accepted Tier A PNG screenshot payload size (`2 MiB`).
const MAX_TIER_A_PNG_BYTES: usize = 2 * 1024 * 1024;

/// Outcome returned when pulling a frame from [`TierACdpSessionPool`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierAFrameOutcome {
    pub session_id: String,
    pub dirty_rect_count: usize,
    pub byte_len: u64,
    pub transport: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub png_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub element_refs: Vec<ElementRef>,
}

enum TierASessionSlot {
    Live(Box<TierACdpChildSession>),
    Staged {
        _profile_dir: EphemeralTierAProfileDir,
        last_activity_ns: i64,
    },
}

impl TierASessionSlot {
    fn last_activity_ns(&self) -> i64 {
        match self {
            Self::Live(s) => s.last_activity_ns,
            Self::Staged {
                last_activity_ns, ..
            } => *last_activity_ns,
        }
    }

    fn touch(&mut self, now_ns: i64) {
        match self {
            Self::Live(s) => s.last_activity_ns = now_ns,
            Self::Staged {
                last_activity_ns, ..
            } => *last_activity_ns = now_ns,
        }
    }
}

/// Pool managing up to [`MAX_TIER_A_SESSIONS`] concurrent Tier A CDP sessions with idle reap.
pub struct TierACdpSessionPool {
    sessions: BTreeMap<String, TierASessionSlot>,
    profile_root: PathBuf,
}

impl Default for TierACdpSessionPool {
    fn default() -> Self {
        Self::new(std::env::temp_dir().join(DEFAULT_TIER_A_PROFILE_SUBDIR))
    }
}

impl TierACdpSessionPool {
    /// Creates a new pool storing ephemeral `0700` profiles beneath `profile_root`.
    pub fn new(profile_root: PathBuf) -> Self {
        Self {
            sessions: BTreeMap::new(),
            profile_root,
        }
    }

    /// Reaps any session idle for at least [`TIER_A_IDLE_REAP_NS`].
    pub fn reap_idle(&mut self, now_ns: i64) {
        self.sessions
            .retain(|_, slot| now_ns.saturating_sub(slot.last_activity_ns()) < TIER_A_IDLE_REAP_NS);
    }

    /// Opens a Tier A session (live CDP pipe when `SRX_TIER_A_CDP_BIN` is set, else confined staged mode).
    pub fn open_session(
        &mut self,
        session_id: &str,
        url: &str,
        width: u32,
        height: u32,
        now_ns: i64,
    ) -> Result<TierAOpenOutcome, WebviewError> {
        self.reap_idle(now_ns);
        let origin = validate_tier_a_navigation_url(url)?;
        if width == 0 || height == 0 || width > MAX_VIEWPORT_DIM || height > MAX_VIEWPORT_DIM {
            return Err(WebviewError::ImageRejected(format!(
                "viewport {width}x{height} outside 1..={MAX_VIEWPORT_DIM}"
            )));
        }
        if !self.sessions.contains_key(session_id) && self.sessions.len() >= MAX_TIER_A_SESSIONS {
            return Err(WebviewError::PluginFrameDenied(format!(
                "Tier A session cap ({MAX_TIER_A_SESSIONS}) reached"
            )));
        }
        // Drop any prior slot with the same id before recreating its ephemeral profile dir.
        let _ = self.sessions.remove(session_id);

        let explicit_bin = std::env::var_os("SRX_TIER_A_CDP_BIN")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let cdp_bin = match explicit_bin {
            Some(bin) => Some(bin),
            None => discover_tier_a_cdp_binary(),
        };
        let use_mock = is_env_truthy("SRX_TIER_A_CDP_USE_MOCK");

        if let Some(bin) = cdp_bin {
            let mut live = TierACdpChildSession::spawn(
                &bin,
                use_mock,
                &self.profile_root,
                session_id,
                width,
                height,
                None,
                now_ns,
            )?;
            let _ = live.navigate(url, now_ns)?;
            self.sessions.insert(
                session_id.to_owned(),
                TierASessionSlot::Live(Box::new(live)),
            );
            return Ok(TierAOpenOutcome {
                session_id: session_id.to_owned(),
                origin,
                width,
                height,
                transport: "cdp-pipe".to_owned(),
            });
        }

        let profile_dir = EphemeralTierAProfileDir::create(&self.profile_root, session_id)?;
        let _ = profile_dir.path();
        self.sessions.insert(
            session_id.to_owned(),
            TierASessionSlot::Staged {
                _profile_dir: profile_dir,
                last_activity_ns: now_ns,
            },
        );
        Ok(TierAOpenOutcome {
            session_id: session_id.to_owned(),
            origin,
            width,
            height,
            transport: "cdp-staged".to_owned(),
        })
    }

    /// Captures a live PNG frame over CDP pipe, or returns zero-byte metadata in staged mode.
    pub fn pull_frame(
        &mut self,
        session_id: &str,
        now_ns: i64,
    ) -> Result<TierAFrameOutcome, WebviewError> {
        self.reap_idle(now_ns);
        let slot = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| WebviewError::Ipc(format!("Tier A session '{session_id}' not found")))?;
        match slot {
            TierASessionSlot::Live(child) => {
                let png = child.capture_screenshot(now_ns)?;
                if png.len() > MAX_TIER_A_PNG_BYTES {
                    return Err(WebviewError::ImageRejected(format!(
                        "Tier A screenshot ({} bytes) exceeds {MAX_TIER_A_PNG_BYTES} byte cap",
                        png.len()
                    )));
                }
                let element_refs = child
                    .snapshot_element_refs(child.frame_epoch, MAX_CDP_SNAPSHOT_REFS, now_ns)
                    .unwrap_or_default();
                Ok(TierAFrameOutcome {
                    session_id: session_id.to_owned(),
                    dirty_rect_count: 1,
                    byte_len: png.len() as u64,
                    transport: "cdp-pipe".to_owned(),
                    png_bytes: Some(png),
                    element_refs,
                })
            }
            TierASessionSlot::Staged {
                last_activity_ns, ..
            } => {
                *last_activity_ns = now_ns;
                Ok(TierAFrameOutcome {
                    session_id: session_id.to_owned(),
                    dirty_rect_count: 0,
                    byte_len: 0,
                    transport: "cdp-staged".to_owned(),
                    png_bytes: None,
                    element_refs: Vec::new(),
                })
            }
        }
    }

    /// Validates input against shortcut lockdown and forwards to the live CDP child if present.
    pub fn dispatch_input(
        &mut self,
        session_id: &str,
        kind: &str,
        payload_json: &str,
        now_ns: i64,
    ) -> Result<(), WebviewError> {
        self.reap_idle(now_ns);
        if payload_json.len() > srx_proto::MAX_VIEWPORT_INPUT_PAYLOAD_BYTES
            || payload_json
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(WebviewError::Ipc(
                "Tier A input payload exceeds cap or contains control/invisible chars".to_owned(),
            ));
        }
        let payload: serde_json::Value = serde_json::from_str(payload_json)
            .map_err(|e| WebviewError::Ipc(format!("invalid Tier A input payload JSON: {e}")))?;
        if matches!(kind.trim().to_ascii_lowercase().as_str(), "key" | "type") {
            check_forbidden_key_input(&payload)?;
        }
        let slot = self
            .sessions
            .get_mut(session_id)
            .ok_or_else(|| WebviewError::Ipc(format!("Tier A session '{session_id}' not found")))?;
        match slot {
            TierASessionSlot::Live(child) => child.dispatch_input(kind, &payload, now_ns),
            TierASessionSlot::Staged { .. } => {
                slot.touch(now_ns);
                Ok(())
            }
        }
    }

    /// Closes a Tier A session, killing any child process and deleting its ephemeral `0700` dir.
    pub fn close_session(&mut self, session_id: &str) -> bool {
        self.sessions.remove(session_id).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_router_defaults_unlisted_to_tier_b_and_blocks_vaults() {
        let router = OriginTierRouter::new(&["https://portal.example.com"], vec![])
            .unwrap_or_else(|e| panic!("router init: {e}"));
        assert_eq!(
            router.route("https://portal.example.com/login").ok(),
            Some(BrowserExecutionTier::TierA)
        );
        assert_eq!(
            router.route("https://unknown.example.org/").ok(),
            Some(BrowserExecutionTier::TierB)
        );
        let html_router = OriginTierRouter::with_html_allowlist(
            &["https://docs.example.com"],
            &["https://portal.example.com"],
            vec![],
        )
        .unwrap_or_else(|e| panic!("html router init: {e}"));
        assert_eq!(
            html_router.route("https://docs.example.com/guide").ok(),
            Some(BrowserExecutionTier::Html)
        );
        assert_eq!(
            html_router.route("https://portal.example.com/login").ok(),
            Some(BrowserExecutionTier::TierA)
        );
        assert_eq!(BrowserExecutionTier::Html.as_cedar_str(), "Html");
        assert!(matches!(
            router.route("https://vault.1password.com/"),
            Err(WebviewError::VaultDomainBlocked(_))
        ));
    }

    #[test]
    fn cdp_allowlist_and_launch_args_enforce_lockdown() {
        for ok in ALLOWED_CDP_METHODS {
            assert!(CdpAllowlistMediator::validate_method(ok).is_ok());
        }
        for bad in [
            "Page.addScriptToEvaluateOnNewDocument",
            "Browser.setDownloadBehavior",
            "Page.setDownloadBehavior",
            "Target.attachToTarget",
            "Runtime.evaluate",
            "Network.getAllCookies",
            "Storage.getCookies",
        ] {
            assert!(CdpAllowlistMediator::validate_method(bad).is_err());
        }

        let dir = Path::new("/tmp/srx-tier-a-prof-1");
        let ud = format!("--user-data-dir={}", dir.display());
        assert!(validate_tier_a_launch_args(&["--remote-debugging-pipe", &ud], dir).is_ok());
        assert!(validate_tier_a_launch_args(&["--remote-debugging-port=9222", &ud], dir).is_err());
        assert!(
            validate_tier_a_launch_args(&["--remote-debugging-pipe", "--no-sandbox", &ud], dir)
                .is_err()
        );
        assert!(validate_tier_a_launch_args(&["--remote-debugging-pipe"], dir).is_err());
    }

    #[test]
    fn takeover_state_machine_enforces_300s_ttl_and_120s_idle_reap() {
        let mut s = TakeoverSession::new(
            "sess-1".to_owned(),
            BrowserExecutionTier::TierA,
            "https://portal.example.com".to_owned(),
            1_000,
        )
        .unwrap_or_else(|e| panic!("new session: {e}"));
        assert!(s.request_takeover(1_000).is_ok());
        assert!(
            s.accept_takeover(1_000 + TAKEOVER_REQUEST_TTL_NS + 1)
                .is_err()
        );
        assert_eq!(s.state, TakeoverState::AgentActive);

        assert!(s.request_takeover(2_000).is_ok());
        assert!(s.accept_takeover(3_000).is_ok());
        assert_eq!(s.state, TakeoverState::HumanTakeoverActive);
        assert!(s.resume_agent(4_000).is_ok());
        assert_eq!(s.state, TakeoverState::AgentActive);
        assert!(!s.reap_if_idle(4_000 + TIER_A_IDLE_REAP_NS - 1));
        assert!(s.reap_if_idle(4_000 + TIER_A_IDLE_REAP_NS));
        assert_eq!(s.state, TakeoverState::Closed);
    }

    #[test]
    fn ephemeral_profile_dir_enforces_0700_and_sweeps_orphans() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-ta-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let prof = EphemeralTierAProfileDir::create(&root, "active-1")
            .unwrap_or_else(|e| panic!("create prof: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(prof.path())
                .unwrap_or_else(|e| panic!("stat prof: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700);
        }
        assert!(prof.check_quota(TIER_A_PROFILE_MAX_BYTES).is_ok());
        assert!(prof.check_quota(TIER_A_PROFILE_MAX_BYTES + 1).is_err());

        // Create simulated orphan dir left after SIGKILL.
        let orphan = root.join("orphan-99");
        fs::create_dir_all(&orphan).unwrap_or_else(|e| panic!("mkdir orphan: {e}"));
        let mut active = BTreeSet::new();
        active.insert("active-1".to_owned());
        assert_eq!(sweep_orphaned_tier_a_profiles(&root, &active).ok(), Some(1));
        assert!(!orphan.exists());
        assert!(prof.path().exists());

        let prof_path = prof.path().to_path_buf();
        drop(prof);
        assert!(!prof_path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tier_b_endpoint_fails_closed_and_validates_dirty_rect_frames() {
        let req_caps = CapFlags::MANDRH_HOST_V1.bits() | CapFlags::BROWSER_VIEWPORT_V1.bits();
        let good = MandrhViewportEndpoint {
            endpoint_id: "mn-1".to_owned(),
            negotiated_caps: req_caps,
            attest_tlv_tag: Some(EXT_TAG_MANDRH_ATTEST),
            attest_verified: true,
            mandrh_available: true,
        };
        assert!(validate_tier_b_endpoint(&good).is_ok());
        assert!(
            validate_tier_b_endpoint(&MandrhViewportEndpoint {
                mandrh_available: false,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            validate_tier_b_endpoint(&MandrhViewportEndpoint {
                attest_verified: false,
                ..good.clone()
            })
            .is_err()
        );
        assert!(
            validate_tier_b_endpoint(&MandrhViewportEndpoint {
                negotiated_caps: CapFlags::MANDRH_HOST_V1.bits(),
                ..good
            })
            .is_err()
        );

        let valid_frame = DirtyRectFrame {
            viewport_width: 1280,
            viewport_height: 720,
            fps: 30,
            rects: vec![DirtyRect {
                x: 0,
                y: 0,
                width: 100,
                height: 100,
                byte_len: 40_000,
            }],
        };
        assert_eq!(valid_frame.validate().ok(), Some(40_000));
        assert!(
            DirtyRectFrame {
                rects: vec![DirtyRect {
                    x: 1200,
                    y: 0,
                    width: 100,
                    height: 100,
                    byte_len: 40_000,
                }],
                ..valid_frame.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            DirtyRectFrame {
                rects: vec![DirtyRect {
                    x: 0,
                    y: 0,
                    width: 100,
                    height: 100,
                    byte_len: MAX_VSOCK_BPS,
                }],
                ..valid_frame
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn cdp_pipe_transport_roundtrips_skips_events_and_enforces_lockdown() {
        // Unsolicited async event followed by matching id=1 response.
        let mut rx = Vec::new();
        rx.extend_from_slice(br#"{"method":"Page.loadEventFired","params":{}}"#);
        rx.push(b'\0');
        rx.extend_from_slice(br#"{"id":1,"result":{"frameId":"f-1"}}"#);
        rx.push(b'\0');
        let mut tx = Vec::new();
        let mut tr = CdpPipeTransport::new(std::io::Cursor::new(rx), &mut tx);
        let nav = tr
            .navigate("https://portal.example.com/app")
            .unwrap_or_else(|e| panic!("navigate: {e}"));
        assert_eq!(nav.get("frameId").and_then(|v| v.as_str()), Some("f-1"));
        assert!(tx.ends_with(b"\0"));

        // Rejects vault domains and non-allowlisted CDP methods without writing.
        let tx_len_before = tx.len();
        let mut tr2 = CdpPipeTransport::new(std::io::Cursor::new(Vec::<u8>::new()), &mut tx);
        assert!(tr2.navigate("https://vault.1password.com/").is_err());
        assert!(
            tr2.send_command("Runtime.evaluate", serde_json::json!({}))
                .is_err()
        );
        assert!(
            tr2.send_command(
                "Page.addScriptToEvaluateOnNewDocument",
                serde_json::json!({})
            )
            .is_err()
        );
        // Rejects forbidden shortcuts (Ctrl+C, Meta+L, F12, Alt+F4).
        for bad in [
            serde_json::json!({"key": "c", "modifiers": ["Control"]}),
            serde_json::json!({"key": "l", "metaKey": true}),
            serde_json::json!({"key": "F12"}),
            serde_json::json!({"key": "F4", "altKey": true}),
            serde_json::json!({"key": "Ctrl+V"}),
        ] {
            assert!(
                tr2.dispatch_input("key", &bad).is_err(),
                "expected shortcut rejection for {bad}"
            );
        }
        assert_eq!(tx.len(), tx_len_before);

        // Rejects oversized frame (> MAX_CDP_FRAME_BYTES) lacking NUL terminator.
        let oversized = vec![b'x'; MAX_CDP_FRAME_BYTES + 16];
        let mut dummy_tx = Vec::new();
        let mut tr_big = CdpPipeTransport::new(std::io::Cursor::new(oversized), &mut dummy_tx);
        assert!(
            tr_big
                .send_command("Page.reload", serde_json::json!({}))
                .is_err()
        );

        // TierACdpLaunchSpec self-validates generated args.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-spec-{}-{nanos}", std::process::id()));
        let prof = EphemeralTierAProfileDir::create(&root, "spec-1")
            .unwrap_or_else(|e| panic!("prof: {e}"));
        let built = TierACdpLaunchSpec::build_args(&prof, 1280, 720, Some("http://127.0.0.1:8080"))
            .unwrap_or_else(|e| panic!("build_args: {e}"));
        assert!(built.iter().any(|a| a == "--remote-debugging-pipe"));
        assert!(built.iter().any(|a| a == "--disable-quic"));
        assert!(
            built
                .iter()
                .any(|a| a == "--proxy-server=http://127.0.0.1:8080")
        );
        drop(prof);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cdp_pipe_transport_drains_oversized_frame_before_next_command() {
        let mut rx = Vec::new();
        for frame in [
            serde_json::json!({"id": 1, "result": {"data": "AQID"}}),
            serde_json::json!({"id": 2, "result": {"pad": "x".repeat(MAX_CDP_FRAME_BYTES + 64)}}),
            serde_json::json!({"id": 3, "result": {"data": "BAUG"}}),
        ] {
            rx.extend(serde_json::to_vec(&frame).unwrap_or_else(|e| panic!("encode: {e}")));
            rx.push(b'\0');
        }
        let mut tx = Vec::new();
        let mut tr = CdpPipeTransport::new(std::io::Cursor::new(rx), &mut tx);
        let first = tr.capture_screenshot().map_err(|e| e.to_string());
        assert_eq!(first, Ok(vec![1, 2, 3]));
        assert!(tr.get_ax_tree().is_err());
        let third = tr.capture_screenshot().map_err(|e| e.to_string());
        assert_eq!(third, Ok(vec![4, 5, 6]));
    }

    #[test]
    fn base64_decoder_roundtrips_1x1_png_and_rejects_bad_input() {
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
        let decoded =
            decode_base64_bounded(png_b64, 1024).unwrap_or_else(|e| panic!("decode png: {e}"));
        assert_eq!(decoded.len(), 68);
        assert_eq!(&decoded[..8], b"\x89PNG\r\n\x1a\n");
        assert!(decode_base64_bounded(png_b64, 16).is_err());
        assert!(decode_base64_bounded("abc", 16).is_err());
        assert!(decode_base64_bounded("ab!=", 16).is_err());
    }

    #[test]
    fn discover_tier_a_cdp_binary_validates_explicit_auto_symlink_and_dir() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!("srx-disc-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        srx_sys::ensure_private_dir(&root, "disc-root").unwrap_or_else(|e| panic!("mkdir: {e}"));

        let fake_bin = root.join("chrome-fake");
        fs::write(&fake_bin, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write bin: {e}"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|e| panic!("chmod bin: {e}"));
        }

        let sub_dir = root.join("not-a-file");
        fs::create_dir_all(&sub_dir).unwrap_or_else(|e| panic!("mkdir sub: {e}"));

        #[cfg(unix)]
        let symlink_bin = {
            let link = root.join("chrome-link");
            std::os::unix::fs::symlink(&fake_bin, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            link
        };

        // Explicit valid regular executable succeeds even when auto is disabled.
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(Some(&fake_bin), true, false, &[]),
            Some(fake_bin.clone())
        );

        // Explicit directory fails closed and does NOT fall back to valid candidates.
        let candidates = vec![fake_bin.clone()];
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(Some(&sub_dir), false, true, &candidates),
            None
        );

        // Explicit symlink fails closed and does NOT fall back to valid candidates.
        #[cfg(unix)]
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(Some(&symlink_bin), false, true, &candidates),
            None
        );

        // Explicit path with control char fails closed.
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(
                Some(Path::new("/tmp/chrome\n--bad")),
                false,
                true,
                &candidates
            ),
            None
        );

        // Non-executable file on Unix is rejected.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let non_exec = root.join("chrome-noexec");
            fs::write(&non_exec, b"data").unwrap_or_else(|e| panic!("write noexec: {e}"));
            fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644))
                .unwrap_or_else(|e| panic!("chmod noexec: {e}"));
            assert_eq!(
                discover_tier_a_cdp_binary_from_inputs(Some(&non_exec), false, true, &candidates),
                None
            );
        }

        // Disabled auto mode returns None when explicit env is unset.
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(None, false, false, &candidates),
            None
        );
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(None, true, true, &candidates),
            None
        );

        // Enabled auto mode skips invalid symlink/dir candidates and picks regular executable.
        #[cfg(unix)]
        let mixed = vec![symlink_bin, sub_dir, fake_bin.clone()];
        #[cfg(not(unix))]
        let mixed = vec![sub_dir, fake_bin.clone()];
        assert_eq!(
            discover_tier_a_cdp_binary_from_inputs(None, false, true, &mixed),
            Some(fake_bin)
        );

        // Default wrapper stays deterministic inside unit tests (returns None when env unset).
        if std::env::var_os("SRX_TIER_A_CDP_BIN").is_none()
            && !is_env_truthy("SRX_TIER_A_AUTO_DISCOVER")
        {
            assert_eq!(discover_tier_a_cdp_binary(), None);
        }
        assert_eq!(
            discover_tier_a_cdp_binary_with_auto(false),
            std::env::var_os("SRX_TIER_A_CDP_BIN")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .filter(|p| is_safe_tier_a_cdp_binary(p))
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn vault_domain_blocking_covers_cdp_navigation_and_router() {
        let router = OriginTierRouter::new(
            &["https://1password.com", "https://portal.example.com"],
            vec!["vault.internal.example".to_owned()],
        )
        .unwrap_or_else(|e| panic!("router init: {e}"));
        for blocked in [
            "https://1password.com/",
            "https://vault.1password.com/signin",
            "https://bitwarden.com/",
            "https://vault.internal.example/login",
        ] {
            assert!(
                matches!(
                    router.route(blocked),
                    Err(WebviewError::VaultDomainBlocked(_))
                ),
                "router must block vault URL {blocked}"
            );
        }

        let mut tx = Vec::new();
        let mut tr = CdpPipeTransport::new(std::io::Cursor::new(Vec::<u8>::new()), &mut tx);
        for blocked in [
            "https://1password.com/",
            "https://my.1password.com/vaults",
            "https://bitwarden.com/app",
        ] {
            assert!(
                matches!(
                    tr.navigate(blocked),
                    Err(WebviewError::VaultDomainBlocked(_))
                ),
                "CDP navigate must block vault URL {blocked}"
            );
        }
        assert!(
            tx.is_empty(),
            "blocked vault navigation must not emit CDP bytes"
        );
    }

    #[test]
    fn ax_tree_parser_filters_caps_and_sanitizes_element_refs() {
        let long_name = "Save\u{202E}\u{200B}\x1b\n   ".to_owned() + &"X".repeat(400);
        let ax = serde_json::json!({
            "nodes": [
                { "nodeId": "1", "role": { "value": "RootWebArea" }, "name": { "value": "Docs" } },
                { "nodeId": "2", "ignored": true, "role": { "value": "button" }, "name": { "value": "Hidden" } },
                { "nodeId": "3", "role": { "value": "button" }, "name": { "value": long_name } },
                { "nodeId": "4", "role": { "value": "link" }, "name": { "value": "Home\u{3164}  Page" } },
                { "nodeId": "5", "role": { "value": "textbox" }, "name": { "value": "Email" }, "value": { "value": "secret@example.com" } },
                { "nodeId": "6", "role": { "value": "checkbox" }, "name": { "value": "Accept" } },
                { "nodeId": "7", "role": { "value": "staticText" }, "name": { "value": "Paragraph" } }
            ]
        });

        let refs = parse_ax_tree_element_refs(&ax, 7, 10);
        assert_eq!(refs.len(), 4);
        assert_eq!(refs[0].handle, "@e1");
        assert_eq!(refs[0].frame_epoch, 7);
        assert_eq!(refs[0].role, "button");
        assert!(refs[0].accessible_name.starts_with("Save "));
        assert!(refs[0].accessible_name.len() <= MAX_CDP_NODE_NAME_BYTES);
        assert!(!refs[0].accessible_name.contains('\u{202E}'));
        assert!(!refs[0].accessible_name.contains('\u{200B}'));
        assert!(!refs[0].accessible_name.contains('\x1b'));
        assert!(!refs[0].accessible_name.contains('\n'));

        assert_eq!(refs[1].handle, "@e2");
        assert_eq!(refs[1].role, "link");
        assert_eq!(refs[1].accessible_name, "Home Page");

        assert_eq!(refs[2].handle, "@e3");
        assert_eq!(refs[2].role, "textbox");
        assert_eq!(refs[2].accessible_name, "Email");

        // Enforce explicit cap and hard MAX_CDP_SNAPSHOT_REFS ceiling.
        assert_eq!(parse_ax_tree_element_refs(&ax, 7, 2).len(), 2);
        let many_nodes: Vec<serde_json::Value> = (0..(MAX_CDP_SNAPSHOT_REFS + 50))
            .map(|i| {
                serde_json::json!({
                    "nodeId": i.to_string(),
                    "role": { "value": "button" },
                    "name": { "value": format!("Btn {i}") }
                })
            })
            .collect();
        let big_ax = serde_json::json!({ "nodes": many_nodes });
        let capped = parse_ax_tree_element_refs(&big_ax, 3, 9999);
        assert_eq!(capped.len(), MAX_CDP_SNAPSHOT_REFS);
        assert_eq!(
            capped.last().map(|r| r.handle.as_str()),
            Some(format!("@e{MAX_CDP_SNAPSHOT_REFS}").as_str())
        );
    }

    #[test]
    fn dom_document_parser_extracts_interactive_refs_without_password_values() {
        let dom = serde_json::json!({
            "root": {
                "nodeName": "#document",
                "children": [
                    {
                        "localName": "script",
                        "children": [
                            { "localName": "button", "attributes": ["aria-label", "IgnoreMe"] }
                        ]
                    },
                    {
                        "localName": "div",
                        "children": [
                            {
                                "localName": "a",
                                "attributes": ["href", "/docs"],
                                "children": [
                                    { "nodeType": 3, "nodeValue": "Read\u{200B} Docs" }
                                ]
                            },
                            {
                                "localName": "input",
                                "attributes": ["type", "password", "placeholder", "Password", "value", "hunter2"]
                            },
                            {
                                "localName": "input",
                                "attributes": ["type", "hidden", "value", "csrf-token"]
                            },
                            {
                                "localName": "button",
                                "children": [
                                    {
                                        "localName": "span",
                                        "children": [
                                            { "nodeType": 3, "nodeValue": "Submit\u{202E} Form" }
                                        ]
                                    }
                                ]
                            },
                            {
                                "localName": "input",
                                "attributes": ["type", "submit", "value", "Go"]
                            }
                        ]
                    }
                ]
            }
        });

        let refs = parse_dom_document_element_refs(&dom, 9, 50);
        assert_eq!(refs.len(), 4);
        assert_eq!(refs[0].handle, "@e1");
        assert_eq!(refs[0].role, "link");
        assert_eq!(refs[0].accessible_name, "Read Docs");
        assert_eq!(refs[1].handle, "@e2");
        assert_eq!(refs[1].role, "textbox");
        assert_eq!(refs[1].accessible_name, "Password");
        assert!(!refs[1].accessible_name.contains("hunter2"));
        assert_eq!(refs[2].handle, "@e3");
        assert_eq!(refs[2].role, "button");
        assert_eq!(refs[2].accessible_name, "Submit Form");
        assert_eq!(refs[3].handle, "@e4");
        assert_eq!(refs[3].role, "button");
        assert_eq!(refs[3].accessible_name, "Go");

        // DOM.getDocument is allowlisted while DOM mutations/eval remain denied.
        assert!(CdpAllowlistMediator::validate_method("DOM.getDocument").is_ok());
        assert!(CdpAllowlistMediator::validate_method("DOM.setOuterHTML").is_err());
        assert!(CdpAllowlistMediator::validate_method("Runtime.evaluate").is_err());
    }

    #[test]
    fn tier_a_cdp_hardening_blocks_split_user_data_dir_bypass_flags_relative_bins_and_dirty_errors()
    {
        let safe_dir = Path::new("/tmp/srx-safe-tier-a");
        assert!(
            validate_tier_a_launch_args(
                &[
                    "--remote-debugging-pipe",
                    "--user-data-dir=/tmp/srx-safe-tier-a",
                    "--user-data-dir",
                    "/tmp/evil",
                ],
                safe_dir,
            )
            .is_err()
        );
        for bad_flag in [
            "--proxy-server=http://1.2.3.4:80",
            "--disable-gpu-sandbox",
            "--ignore-certificate-errors",
            "--remote-debugging-address=0.0.0.0",
            "--no-sandbox=true",
        ] {
            assert!(
                validate_tier_a_launch_args(
                    &[
                        "--remote-debugging-pipe",
                        "--user-data-dir=/tmp/srx-safe-tier-a",
                        bad_flag,
                    ],
                    safe_dir,
                )
                .is_err(),
                "must reject {bad_flag}"
            );
        }

        assert!(!is_safe_tier_a_cdp_binary(Path::new("chrome")));

        assert!(matches!(
            decode_base64_bounded("AB==", 16),
            Err(WebviewError::Ipc(_))
        ));
        assert!(matches!(
            decode_base64_bounded("AAB=", 16),
            Err(WebviewError::Ipc(_))
        ));

        let dirty_msg = format!("err\x1b[31m\u{202E}{}", "x".repeat(400));
        let mut resp = serde_json::to_vec(&serde_json::json!({
            "id": 1,
            "error": { "code": -32000, "message": dirty_msg }
        }))
        .unwrap_or_else(|e| panic!("encode resp: {e}"));
        resp.push(b'\0');
        let mut tx = Vec::new();
        let mut tr = CdpPipeTransport::new(std::io::Cursor::new(resp), &mut tx);
        let err = tr
            .send_command("Page.reload", serde_json::json!({}))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(!err.contains('\x1b'));
        assert!(!err.contains('\u{202E}'));
        assert!(err.len() <= 300);
    }

    #[test]
    fn sanitize_cdp_text_collapses_whitespace_controls_to_one_space() {
        assert_eq!(sanitize_cdp_text("Sign\nin", 64), "Sign in");
        assert_eq!(sanitize_cdp_text("Name\tValue", 64), "Name Value");
        assert_eq!(sanitize_cdp_text("a\r\nb", 64), "a b");
        assert_eq!(sanitize_cdp_text("Next\u{85}Page", 64), "Next Page");
        assert_eq!(sanitize_cdp_text("\n\tLead\n", 64), "Lead");
        assert_eq!(sanitize_cdp_text("Be\u{7}ll", 64), "Bell");
        assert_eq!(sanitize_cdp_text("Es\u{1b}c", 64), "Esc");

        let ax = serde_json::json!({
            "nodes": [
                { "nodeId": "1", "role": { "value": "button" }, "name": { "value": "Sign\nin" } }
            ]
        });
        let ax_refs = parse_ax_tree_element_refs(&ax, 1, 10);
        assert_eq!(ax_refs.len(), 1);
        assert_eq!(ax_refs[0].accessible_name, "Sign in");

        let dom = serde_json::json!({
            "root": {
                "nodeName": "#document",
                "children": [
                    {
                        "localName": "a",
                        "attributes": ["href", "/more"],
                        "children": [ { "nodeType": 3, "nodeValue": "Read\nmore" } ]
                    }
                ]
            }
        });
        let dom_refs = parse_dom_document_element_refs(&dom, 1, 10);
        assert_eq!(dom_refs.len(), 1);
        assert_eq!(dom_refs[0].accessible_name, "Read more");
    }
}
