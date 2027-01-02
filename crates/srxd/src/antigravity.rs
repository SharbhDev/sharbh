//! Antigravity ADE, browser-proxy IPC, `/schedule`, usage, customization, and fork RPC handlers.
//!
//! Keeps zero `libwebkit*`, `libgtk*`, `WebView2`, or `rustls` linkage inside `srxd`.

use crate::{DaemonError, DaemonRuntime};
use srx_kernel::{AuditCategory, AuditOutboxEntry, BreakerStatus, OutboxSeq};
use srx_policy::hub::sha256_hex_lower;
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    AntigravitySettingsDto, AntigravitySettingsUpdateReq, BrowserActReq, BrowserAddToChatReq,
    BrowserCloseReq, BrowserCloseResp, BrowserConsoleLogDto, BrowserElementRefDto,
    BrowserHistoryReq, BrowserHistoryResp, BrowserInputReq, BrowserInputResp, BrowserLogsPayload,
    BrowserLogsReq, BrowserNavigateReq, BrowserNetworkEventDto, BrowserOpenReq, BrowserResizeReq,
    BrowserSelectionPayload, BrowserSnapshotPayload, BrowserSnapshotReq, BrowserViewportResp,
    CustomizationEntryDto, CustomizationListResp, DesignOverlayStateResp, DesignOverlayToggleReq,
    DesignSourcemapResolveReq, DesignSourcemapResolveResp, LearnApplyReq, LearnApplyResp,
    LearnDraftReq, LearnDraftResp, LlmEngineMode, ScheduleCreateReq, ScheduleIdReq, ScheduleRecord,
    ScheduleToggleReq, SessionForkReq, SessionForkResp, SubagentDto, SubagentKillReq,
    SubagentKillResp, SubagentMessageReq, SubagentMessageResp, SubagentSpawnReq, TrustRank,
    UsageSummaryResp, WorktreeCreateReq,
};
use srx_store::LocalAutomationRecord;
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Idle duration after which `srxd` reaps the lazy `srx-webview` browser worker (`60 s`).
pub(crate) const WEBVIEW_IDLE_REAP: Duration = Duration::from_secs(60);
/// Idle duration after which `srxd` reaps the stateless `srx-webview --mode media` worker (`30 s`).
pub(crate) const WEBVIEW_MEDIA_IDLE_REAP: Duration = Duration::from_secs(30);
/// Resident-memory watchdog cap for `srx-webview --mode media` (`256 MiB`).
pub(crate) const WEBVIEW_MEDIA_RSS_CAP_BYTES: u64 = 256 * 1024 * 1024;
/// Resident-memory watchdog cap for `srx-webview --mode browser` (`512 MiB`).
pub(crate) const WEBVIEW_BROWSER_RSS_CAP_BYTES: u64 = 512 * 1024 * 1024;
/// Binary IPC frame tag for UTF-8 JSON metadata (`0x01`).
#[cfg(unix)]
const WEBVIEW_IPC_TAG_JSON: u8 = 0x01;
/// Binary IPC frame tag for raw PNG/WebP media payloads (`0x02`).
#[cfg(unix)]
const WEBVIEW_IPC_TAG_BINARY_MEDIA: u8 = 0x02;
/// Maximum tagged binary IPC payload size (`1 MiB`).
#[cfg(unix)]
const MAX_TAGGED_IPC_BYTES: usize = 1_048_576;
/// Read/write timeout for stateless `srx-webview --mode media` IPC calls (`500 ms`).
#[cfg(unix)]
pub(crate) const WEBVIEW_MEDIA_IPC_TIMEOUT: Duration = Duration::from_millis(500);
/// Maximum startup socket poll iterations for freshly spawned `srx-webview` workers (`3 s` total).
#[cfg(unix)]
const WEBVIEW_STARTUP_POLL_ATTEMPTS: usize = 120;
/// Delay between startup socket poll checks for freshly spawned `srx-webview` workers (`25 ms`).
#[cfg(unix)]
const WEBVIEW_STARTUP_POLL_INTERVAL_MS: u64 = 25;
/// Rolling window for the `srx-webview` crash circuit breaker (`60 s`).
pub(crate) const WEBVIEW_CRASH_WINDOW: Duration = Duration::from_secs(60);
/// Tagged IPC reply pairing JSON metadata (`0x01`) with optional binary media bytes (`0x02`).
pub(crate) type TaggedWebviewReply = (serde_json::Value, Option<Vec<u8>>);

/// Maximum `srx-webview` crashes inside [`WEBVIEW_CRASH_WINDOW`] before opening the breaker.
pub(crate) const WEBVIEW_MAX_CRASHES: usize = 3;

/// Supervised lazy `srx-webview` child handle, configurable idle reaper, RSS cap, and `3`-crash breaker.
pub(crate) struct WebviewSupervisor {
    child: Option<std::process::Child>,
    last_activity: Option<Instant>,
    crash_times: VecDeque<Instant>,
    circuit_open_until: Option<Instant>,
    total_trips: u32,
    idle_reap: Duration,
    rss_cap_bytes: u64,
}

impl Default for WebviewSupervisor {
    fn default() -> Self {
        Self::with_limits(WEBVIEW_IDLE_REAP, WEBVIEW_BROWSER_RSS_CAP_BYTES)
    }
}

impl WebviewSupervisor {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub(crate) fn with_idle_reap(idle_reap: Duration) -> Self {
        Self::with_limits(idle_reap, WEBVIEW_MEDIA_RSS_CAP_BYTES)
    }

    pub(crate) fn with_limits(idle_reap: Duration, rss_cap_bytes: u64) -> Self {
        Self {
            child: None,
            last_activity: None,
            crash_times: VecDeque::new(),
            circuit_open_until: None,
            total_trips: 0,
            idle_reap,
            rss_cap_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) const fn idle_reap(&self) -> Duration {
        self.idle_reap
    }

    #[cfg(unix)]
    pub(crate) fn sample_child_rss_bytes(&self) -> Option<u64> {
        self.child
            .as_ref()
            .and_then(|c| srx_sys::detect_pid_rss_bytes(c.id()))
    }

    /// Kills the worker and records a crash if sampled RSS exceeds `self.rss_cap_bytes`.
    pub(crate) fn enforce_rss_cap(&mut self, now: Instant, sampled_rss_bytes: Option<u64>) -> bool {
        if self.child.is_some() && sampled_rss_bytes.is_some_and(|rss| rss > self.rss_cap_bytes) {
            self.kill_child();
            let _ = self.record_crash(now);
            return true;
        }
        false
    }

    pub(crate) fn has_child_or_trip(&self) -> bool {
        self.child.is_some() || self.circuit_open_until.is_some()
    }

    pub(crate) fn is_circuit_open(&mut self, now: Instant) -> bool {
        if let Some(until) = self.circuit_open_until {
            if now < until {
                return true;
            }
            self.circuit_open_until = None;
        }
        false
    }

    pub(crate) fn reset_circuit_breaker(&mut self) {
        self.crash_times.clear();
        self.circuit_open_until = None;
    }

    pub(crate) fn touch(&mut self, now: Instant) {
        self.last_activity = Some(now);
    }

    pub(crate) fn set_child(&mut self, child: std::process::Child, now: Instant) {
        self.kill_child();
        self.child = Some(child);
        self.last_activity = Some(now);
    }

    pub(crate) fn kill_child(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.last_activity = None;
    }

    /// Reaps the worker if idle for at least `self.idle_reap`.
    pub(crate) fn reap_if_idle(&mut self, now: Instant) -> bool {
        if let Some(last) = self.last_activity
            && self.child.is_some()
            && now.saturating_duration_since(last) >= self.idle_reap
        {
            self.kill_child();
            return true;
        }
        false
    }

    /// Records a worker crash and returns `true` when the `3`-crash/`60 s` circuit breaker opens.
    pub(crate) fn record_crash(&mut self, now: Instant) -> bool {
        self.child = None;
        self.last_activity = None;
        while let Some(&front) = self.crash_times.front() {
            if now.saturating_duration_since(front) > WEBVIEW_CRASH_WINDOW {
                self.crash_times.pop_front();
            } else {
                break;
            }
        }
        self.crash_times.push_back(now);
        if self.crash_times.len() >= WEBVIEW_MAX_CRASHES {
            self.circuit_open_until = Some(now + WEBVIEW_CRASH_WINDOW);
            self.total_trips = self.total_trips.saturating_add(1);
            return true;
        }
        false
    }

    /// Checks live child status (recording unexpected exits) and returns health metadata.
    pub(crate) fn health_snapshot(
        &mut self,
        now: Instant,
    ) -> (srx_proto::WebviewHealthState, Option<u32>, u32, bool) {
        if let Some(c) = self.child.as_mut() {
            match c.try_wait() {
                Ok(None) => {
                    return (
                        srx_proto::WebviewHealthState::Ready,
                        Some(c.id()),
                        self.total_trips,
                        true,
                    );
                }
                Ok(Some(_)) | Err(_) => {
                    let _ = self.record_crash(now);
                }
            }
        }
        if self.is_circuit_open(now) {
            (
                srx_proto::WebviewHealthState::Failed,
                None,
                self.total_trips,
                false,
            )
        } else {
            (
                srx_proto::WebviewHealthState::Dormant,
                None,
                self.total_trips,
                false,
            )
        }
    }

    pub(crate) fn state_label(&mut self, now: Instant) -> &'static str {
        match self.health_snapshot(now).0 {
            srx_proto::WebviewHealthState::Dormant => "dormant",
            srx_proto::WebviewHealthState::Spawning => "spawning",
            srx_proto::WebviewHealthState::Ready => "ready",
            srx_proto::WebviewHealthState::Stalled => "stalled",
            srx_proto::WebviewHealthState::Reaping => "reaping",
            srx_proto::WebviewHealthState::Failed => "failed",
        }
    }
}

impl Drop for WebviewSupervisor {
    fn drop(&mut self) {
        self.kill_child();
    }
}

/// Hard cap on active concurrent subagents per `DaemonRuntime`.
const MAX_ACTIVE_SUBAGENTS: usize = 16;
/// Hard cap on buffered inbox messages per subagent.
const MAX_SUBAGENT_INBOX: usize = 64;
/// Hard cap on `/learn` Markdown payload written to disk (`64 KiB`).
const MAX_LEARN_MARKDOWN_BYTES: usize = 64 * 1024;
/// Hard cap on entries per settings allowlist/denylist.
const MAX_SETTINGS_LIST_ENTRIES: usize = 64;
/// Hard cap on each settings list entry byte length.
const MAX_SETTINGS_ITEM_BYTES: usize = 128;
/// Hard cap on declared customization JSON manifests (`rules.json`, `skills.json`, `plugins.json`).
const MAX_CUSTOMIZATION_MANIFEST_BYTES: u64 = 64 * 1024;
/// Hard cap on `srx-webview` IPC JSON response lines (`4 MiB`).
#[cfg(unix)]
const MAX_WEBVIEW_IPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Filename for persisted Antigravity ADE settings under `state_dir`.
const SETTINGS_FILENAME: &str = "antigravity_settings.yaml";

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn is_regular_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

fn read_regular_text_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let pre_meta = fs::symlink_metadata(path).ok()?;
    if pre_meta.file_type().is_symlink()
        || !pre_meta.file_type().is_file()
        || pre_meta.len() > max_bytes
    {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre_meta.dev(), pre_meta.ino()) {
            return None;
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), DaemonError> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| DaemonError::Io("Missing parent directory for atomic write.".to_owned()))?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("srxd-file");
    let tmp = parent.join(format!("{name}.tmp.{}", uuid::Uuid::now_v7().simple()));
    let mut opts = fs::OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    if let Err(err) = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| DaemonError::Io(e.to_string()))
    {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DaemonError::Io(err.to_string()));
    }
    Ok(())
}

fn settings_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SETTINGS_FILENAME)
}

fn preset_rank(preset: &str) -> Option<u8> {
    match preset {
        "strict" => Some(0),
        "request_review" => Some(1),
        "proceed_in_sandbox" => Some(2),
        "auto" => Some(3),
        _ => None,
    }
}

fn access_rank(mode: &str) -> Option<u8> {
    match mode {
        "deny" => Some(0),
        "ask" => Some(1),
        "allow" => Some(2),
        _ => None,
    }
}

fn is_valid_thinking(level: &str) -> bool {
    matches!(level, "low" | "medium" | "high" | "xhigh")
}

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn validate_printable_field(val: &str, max_len: usize, label: &str) -> Result<String, DaemonError> {
    if val
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(DaemonError::BadRequest(format!(
            "Invalid {label}: must not contain control or invisible characters."
        )));
    }
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(DaemonError::BadRequest(format!(
            "Invalid {label}: must be 1..={max_len} printable bytes."
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_browser_profile(raw: &str) -> Result<String, DaemonError> {
    let profile = validate_printable_field(raw, 64, "profile")?;
    if profile.starts_with('-')
        || profile.contains('/')
        || profile.contains('\\')
        || profile.contains("..")
        || profile.chars().any(char::is_whitespace)
    {
        return Err(DaemonError::BadRequest(
            "Invalid profile: must be a safe single identifier.".to_owned(),
        ));
    }
    Ok(profile)
}

fn has_unsafe_multiline_char(s: &str) -> bool {
    s.chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t' && c != '\r') || is_invisible_or_bidi(c))
}

fn validate_subagent_conversation_id(raw: &str) -> Result<String, DaemonError> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(DaemonError::BadRequest(
            "Invalid conversation_id: contains control or invisible characters.".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('-')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(DaemonError::BadRequest(
            "Invalid conversation_id: must be a safe single identifier.".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_settings_list(items: &[String], label: &str) -> Result<Vec<String>, DaemonError> {
    if items.len() > MAX_SETTINGS_LIST_ENTRIES {
        return Err(DaemonError::BadRequest(format!(
            "Too many entries in {label} (max {MAX_SETTINGS_LIST_ENTRIES})."
        )));
    }
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let s = validate_printable_field(raw, MAX_SETTINGS_ITEM_BYTES, label)?;
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn encode_yaml_scalar(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() || is_invisible_or_bidi(c) => {}
            c => escaped.push(c),
        }
    }
    format!("\"{escaped}\"")
}

fn decode_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        trimmed.to_owned()
    }
}

fn normalize_agent_mode(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "build" => Some("Build"),
        "plan" => Some("Plan"),
        "general" => Some("General"),
        "explore" => Some("Explore"),
        "orchestrator" | "orch" => Some("Orchestrator"),
        _ => None,
    }
}

fn is_valid_theme_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn serialize_settings_yaml(s: &AntigravitySettingsDto) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "active_model: {}\n",
        encode_yaml_scalar(&s.active_model)
    ));
    out.push_str(&format!("thinking_level: {}\n", s.thinking_level));
    out.push_str(&format!("preset: {}\n", s.preset));
    out.push_str(&format!("sandbox_enabled: {}\n", s.sandbox_enabled));
    out.push_str(&format!(
        "non_workspace_file_access: {}\n",
        s.non_workspace_file_access
    ));
    out.push_str(&format!("internet_access: {}\n", s.internet_access));
    out.push_str(&format!(
        "notifications_enabled: {}\n",
        s.notifications_enabled
    ));
    out.push_str(&format!("keep_awake: {}\n", s.keep_awake));
    out.push_str(&format!(
        "default_thread_provider: {}\n",
        encode_yaml_scalar(&s.default_thread_provider)
    ));
    out.push_str(&format!(
        "default_thread_env_mode: {}\n",
        s.default_thread_env_mode
    ));
    out.push_str(&format!(
        "default_prompt_delivery: {}\n",
        s.default_prompt_delivery
    ));
    out.push_str(&format!(
        "auto_checkpoint_per_turn: {}\n",
        s.auto_checkpoint_per_turn
    ));
    out.push_str(&format!(
        "default_pr_base_branch: {}\n",
        encode_yaml_scalar(&s.default_pr_base_branch)
    ));
    out.push_str(&format!("control_plane_port: {}\n", s.control_plane_port));
    out.push_str(&format!(
        "control_plane_port_offset: {}\n",
        s.control_plane_port_offset
    ));
    out.push_str(&format!(
        "t3_untrusted_hooks_blocked: {}\n",
        s.t3_untrusted_hooks_blocked
    ));
    out.push_str(&format!(
        "require_approval_for_new_devices: {}\n",
        s.require_approval_for_new_devices
    ));
    out.push_str(&format!(
        "show_byo_quota_telemetry: {}\n",
        s.show_byo_quota_telemetry
    ));
    out.push_str(&format!("default_agent_mode: {}\n", s.default_agent_mode));
    out.push_str(&format!(
        "compaction_buffer_pct: {}\n",
        s.compaction_buffer_pct
    ));
    out.push_str(&format!("theme_slug: {}\n", s.theme_slug));
    out.push_str(&format!("diff_mode: {}\n", s.diff_mode));
    out.push_str(&format!("show_thinking: {}\n", s.show_thinking));
    out.push_str(&format!("keymap_mode: {}\n", s.keymap_mode));
    out.push_str(&format!("two_phase_revert: {}\n", s.two_phase_revert));
    out.push_str(&format!("voice_safety_gate: {}\n", s.voice_safety_gate));
    out.push_str(&format!(
        "roam_start_app: {}\n",
        encode_yaml_scalar(&s.roam_start_app)
    ));
    out.push_str(&format!(
        "roam_chat_mode_default: {}\n",
        encode_yaml_scalar(&s.roam_chat_mode_default)
    ));
    out.push_str(&format!(
        "roam_transcript_detail_level: {}\n",
        s.roam_transcript_detail_level
    ));
    out.push_str(&format!("roam_text_zoom_pct: {}\n", s.roam_text_zoom_pct));
    out.push_str(&format!(
        "roam_show_all_things: {}\n",
        s.roam_show_all_things
    ));
    out.push_str(&format!(
        "roam_place_inherit_default: {}\n",
        s.roam_place_inherit_default
    ));
    out.push_str(&format!(
        "roam_public_hosts: {}\n",
        encode_yaml_scalar(&s.roam_public_hosts.join(","))
    ));
    out.push_str(&format!("roam_a2a_enabled: {}\n", s.roam_a2a_enabled));
    out.push_str(&format!(
        "roam_canvas_follow_enabled: {}\n",
        s.roam_canvas_follow_enabled
    ));
    out.push_str(&format!(
        "roam_widgets_sandbox_only: {}\n",
        s.roam_widgets_sandbox_only
    ));
    out.push_str(&format!(
        "roam_backup_target: {}\n",
        encode_yaml_scalar(&s.roam_backup_target)
    ));
    out.push_str(&format!(
        "roam_onboarding_completed: {}\n",
        s.roam_onboarding_completed
    ));
    out.push_str(&format!("work_mode: {}\n", s.work_mode));
    out.push_str(&format!("browser_tab_muted: {}\n", s.browser_tab_muted));
    for (key, list) in [
        ("command_allowlist", &s.command_allowlist),
        ("command_denylist", &s.command_denylist),
        ("browser_allowlist", &s.browser_allowlist),
    ] {
        if list.is_empty() {
            out.push_str(&format!("{key}: []\n"));
        } else {
            out.push_str(&format!("{key}:\n"));
            for item in list {
                out.push_str(&format!("  - {}\n", encode_yaml_scalar(item)));
            }
        }
    }
    out
}

fn parse_settings_yaml(raw: &str) -> AntigravitySettingsDto {
    let mut dto = AntigravitySettingsDto::default();
    let mut active_list: Option<&'static str> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(item_raw) = trimmed.strip_prefix("- ") {
            let item = decode_yaml_scalar(item_raw);
            if !item.is_empty()
                && item.len() <= MAX_SETTINGS_ITEM_BYTES
                && !item.chars().any(char::is_control)
            {
                let target = match active_list {
                    Some("command_allowlist") => Some(&mut dto.command_allowlist),
                    Some("command_denylist") => Some(&mut dto.command_denylist),
                    Some("browser_allowlist") => Some(&mut dto.browser_allowlist),
                    _ => None,
                };
                if let Some(list) = target
                    && list.len() < MAX_SETTINGS_LIST_ENTRIES
                    && !list.contains(&item)
                {
                    list.push(item);
                }
            }
            continue;
        }
        active_list = None;
        let Some((key, val_raw)) = trimmed.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let val = val_raw.trim();
        match key {
            "active_model" => {
                let decoded = decode_yaml_scalar(val);
                if !decoded.is_empty()
                    && decoded.len() <= 96
                    && !decoded.chars().any(char::is_control)
                {
                    dto.active_model = decoded;
                }
            }
            "thinking_level" if is_valid_thinking(val) => dto.thinking_level = val.to_owned(),
            "preset" if preset_rank(val).is_some() => dto.preset = val.to_owned(),
            "sandbox_enabled" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.sandbox_enabled = b;
                }
            }
            "non_workspace_file_access" if access_rank(val).is_some() => {
                dto.non_workspace_file_access = val.to_owned();
            }
            "internet_access" if access_rank(val).is_some() => {
                dto.internet_access = val.to_owned();
            }
            "notifications_enabled" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.notifications_enabled = b;
                }
            }
            "keep_awake" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.keep_awake = b;
                }
            }
            "default_thread_provider" => {
                let decoded = decode_yaml_scalar(val);
                if !decoded.is_empty()
                    && decoded.len() <= 64
                    && !decoded.chars().any(char::is_control)
                {
                    dto.default_thread_provider = decoded;
                }
            }
            "default_thread_env_mode" if matches!(val, "worktree" | "local") => {
                dto.default_thread_env_mode = val.to_owned();
            }
            "default_prompt_delivery" if matches!(val, "steer" | "queue") => {
                dto.default_prompt_delivery = val.to_owned();
            }
            "auto_checkpoint_per_turn" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.auto_checkpoint_per_turn = b;
                }
            }
            "default_pr_base_branch" => {
                let decoded = decode_yaml_scalar(val);
                if !decoded.is_empty()
                    && decoded.len() <= 96
                    && !decoded.chars().any(|c| c.is_control() || c.is_whitespace())
                    && !decoded.contains("..")
                {
                    dto.default_pr_base_branch = decoded;
                }
            }
            "control_plane_port" => {
                if let Ok(port) = val.parse::<u16>()
                    && port >= 1
                {
                    dto.control_plane_port = port;
                }
            }
            "control_plane_port_offset" => {
                if let Ok(offset) = val.parse::<u16>()
                    && offset <= 1000
                {
                    dto.control_plane_port_offset = offset;
                }
            }
            "t3_untrusted_hooks_blocked" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.t3_untrusted_hooks_blocked = b;
                }
            }
            "require_approval_for_new_devices" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.require_approval_for_new_devices = b;
                }
            }
            "show_byo_quota_telemetry" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.show_byo_quota_telemetry = b;
                }
            }
            "roam_start_app" => {
                if matches!(val, "home" | "coding") {
                    dto.roam_start_app = val.to_owned();
                }
            }
            "roam_chat_mode_default" => {
                if matches!(val, "auto" | "people" | "agent") {
                    dto.roam_chat_mode_default = val.to_owned();
                }
            }
            "roam_transcript_detail_level" => {
                if let Ok(v) = val.parse::<u8>()
                    && (1..=4).contains(&v)
                {
                    dto.roam_transcript_detail_level = v;
                }
            }
            "roam_text_zoom_pct" => {
                if let Ok(v) = val.parse::<u16>()
                    && (75..=175).contains(&v)
                {
                    dto.roam_text_zoom_pct = v;
                }
            }
            "roam_show_all_things" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.roam_show_all_things = b;
                }
            }
            "roam_place_inherit_default" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.roam_place_inherit_default = b;
                }
            }
            "roam_public_hosts" => {
                dto.roam_public_hosts = val
                    .split(',')
                    .filter_map(|h| srx_policy::validate_public_host_entry(h).ok())
                    .collect();
            }
            "roam_a2a_enabled" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.roam_a2a_enabled = b;
                }
            }
            "roam_canvas_follow_enabled" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.roam_canvas_follow_enabled = b;
                }
            }
            "roam_widgets_sandbox_only" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.roam_widgets_sandbox_only = b;
                }
            }
            "roam_backup_target" => {
                if matches!(val, "disabled" | "local_dir" | "relay_encrypted") {
                    dto.roam_backup_target = val.to_owned();
                }
            }
            "roam_onboarding_completed" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.roam_onboarding_completed = b;
                }
            }
            "default_agent_mode" => {
                if let Some(m) = normalize_agent_mode(val) {
                    dto.default_agent_mode = m.to_owned();
                }
            }
            "compaction_buffer_pct" => {
                if let Ok(pct) = val.parse::<u8>()
                    && (5..=50).contains(&pct)
                {
                    dto.compaction_buffer_pct = pct;
                }
            }
            "theme_slug" => {
                let norm = val.to_ascii_lowercase();
                if is_valid_theme_slug(&norm) {
                    dto.theme_slug = norm;
                }
            }
            "diff_mode" if matches!(val, "unified" | "split") => {
                dto.diff_mode = val.to_owned();
            }
            "show_thinking" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.show_thinking = b;
                }
            }
            "keymap_mode" if matches!(val, "cua" | "vim" | "helix" | "sublime" | "vscode") => {
                dto.keymap_mode = val.to_owned();
            }
            "two_phase_revert" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.two_phase_revert = b;
                }
            }
            "voice_safety_gate" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.voice_safety_gate = b;
                }
            }
            "work_mode" if matches!(val, "software_engineering" | "knowledge_work") => {
                dto.work_mode = val.to_owned();
            }
            "browser_tab_muted" => {
                if let Ok(b) = val.parse::<bool>() {
                    dto.browser_tab_muted = b;
                }
            }
            "command_allowlist" if val.is_empty() => active_list = Some("command_allowlist"),
            "command_denylist" if val.is_empty() => active_list = Some("command_denylist"),
            "browser_allowlist" if val.is_empty() => active_list = Some("browser_allowlist"),
            _ => {}
        }
    }
    dto
}

/// Loads persisted Antigravity settings from `<state_dir>/antigravity_settings.yaml`,
/// falling back to fail-closed defaults if missing or symlinked.
pub(crate) fn load_persisted_settings(state_dir: &Path) -> AntigravitySettingsDto {
    let path = settings_file_path(state_dir);
    match read_regular_text_bounded(&path, 64 * 1024) {
        Some(raw) => parse_settings_yaml(&raw),
        None => AntigravitySettingsDto::default(),
    }
}

fn save_persisted_settings(
    state_dir: &Path,
    dto: &AntigravitySettingsDto,
) -> Result<(), DaemonError> {
    if let Ok(meta) = fs::symlink_metadata(state_dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(DaemonError::Policy(
                "Refusing to write settings into symlinked or non-directory state_dir.".to_owned(),
            ));
        }
    } else {
        let _ = srx_sys::ensure_clean_dir(state_dir, "antigravity state dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
    }
    let path = settings_file_path(state_dir);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(DaemonError::Policy(
            "Refusing to overwrite symlinked antigravity_settings.yaml.".to_owned(),
        ));
    }
    let body = serialize_settings_yaml(dto);
    write_atomic_nofollow(&path, body.as_bytes())
}

fn normalize_allowlist_host(raw: &str) -> Option<String> {
    let entry = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if entry.is_empty()
        || entry.chars().any(|c| {
            c.is_control()
                || c.is_ascii_whitespace()
                || matches!(c, '*' | '/' | '\\' | '?' | '#' | '@')
        })
    {
        return None;
    }
    Some(entry)
}

fn validate_browser_url_host(url: &str) -> Result<String, DaemonError> {
    if url.is_empty()
        || url != url.trim()
        || url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_or_bidi(c))
    {
        return Err(DaemonError::BadRequest(
            "Browser URL must be non-empty without control characters, whitespace, or invisible characters."
                .to_owned(),
        ));
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(DaemonError::BadRequest(
            "Browser URL must include a scheme (http:// or https://).".to_owned(),
        ));
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return Err(DaemonError::BadRequest(
            "Browser URL scheme must be http:// or https://.".to_owned(),
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('\\') || authority.contains('@') {
        return Err(DaemonError::BadRequest(
            "Browser URL authority must not contain backslashes or embedded userinfo.".to_owned(),
        ));
    }
    let host_port = authority;
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            return Err(DaemonError::BadRequest(
                "Browser URL contains an unclosed IPv6 host literal.".to_owned(),
            ));
        };
        if !tail.is_empty() {
            let Some(port_raw) = tail.strip_prefix(':') else {
                return Err(DaemonError::BadRequest(
                    "Browser URL contains invalid characters after IPv6 host.".to_owned(),
                ));
            };
            let port = port_raw.parse::<u16>().map_err(|_| {
                DaemonError::BadRequest("Browser URL contains an invalid port.".to_owned())
            })?;
            if port == 0 {
                return Err(DaemonError::BadRequest(
                    "Browser URL port must be non-zero.".to_owned(),
                ));
            }
        }
        h
    } else if let Some((h, port_raw)) = host_port.split_once(':') {
        let port = port_raw.parse::<u16>().map_err(|_| {
            DaemonError::BadRequest("Browser URL contains an invalid port.".to_owned())
        })?;
        if port == 0 {
            return Err(DaemonError::BadRequest(
                "Browser URL port must be non-zero.".to_owned(),
            ));
        }
        h
    } else {
        host_port
    };
    let clean = host.trim_end_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '@' | '[' | ']') || c.is_ascii_whitespace())
    {
        return Err(DaemonError::BadRequest(
            "Browser URL must contain a valid non-empty host.".to_owned(),
        ));
    }
    Ok(clean)
}

fn extract_url_host(url: &str) -> Option<String> {
    validate_browser_url_host(url).ok()
}

pub(crate) fn is_host_allowlisted(host: &str, allowlist: &[String]) -> bool {
    if allowlist.is_empty() {
        return true;
    }
    allowlist.iter().any(|raw| {
        normalize_allowlist_host(raw)
            .is_some_and(|entry| host == entry || host.ends_with(&format!(".{entry}")))
    })
}

/// In-memory subagent instance tracked by `DaemonRuntime`.
#[derive(Debug, Clone)]
pub(crate) struct SubagentEntry {
    pub dto: SubagentDto,
    pub inbox: Vec<String>,
}

fn validate_learn_target(kind: &str, slug: &str) -> Result<(&'static str, String), DaemonError> {
    if kind
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
        || slug
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(DaemonError::BadRequest(
            "Learn kind and slug must not contain control or invisible characters.".to_owned(),
        ));
    }
    let norm_kind = match kind.trim().to_ascii_lowercase().as_str() {
        "rule" => "rule",
        "skill" => "skill",
        other => {
            return Err(DaemonError::BadRequest(format!(
                "Invalid learn kind '{other}'; expected 'rule' or 'skill'."
            )));
        }
    };
    let clean_slug = slug.trim();
    if clean_slug.is_empty()
        || clean_slug.len() > 48
        || clean_slug.starts_with('-')
        || clean_slug.ends_with('-')
        || clean_slug.contains("..")
        || !clean_slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(DaemonError::BadRequest(
            "Learn slug must be 1..=48 lowercase ASCII letters, digits, or hyphens.".to_owned(),
        ));
    }
    let rel = if norm_kind == "rule" {
        format!(".agents/rules/{clean_slug}.md")
    } else {
        format!(".agents/skills/{clean_slug}/SKILL.md")
    };
    Ok((norm_kind, rel))
}

/// Default password-manager vault domains blocked before forwarding to `srx-webview`.
const VAULT_BLOCKED_DOMAINS: &[&str] = &[
    "1password.com",
    "bitwarden.com",
    "lastpass.com",
    "dashlane.com",
    "keepersecurity.com",
    "passwords.google.com",
    "icloud.com",
    "proton.me",
];

/// Validates either a standard 5-field cron expression or a one-shot `@once:<seconds>` timer.
pub fn validate_cron_or_oneshot_expr(expr: &str) -> Result<String, DaemonError> {
    if expr
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(DaemonError::BadRequest(
            "Schedule expression must not contain control or invisible characters.".to_owned(),
        ));
    }
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DaemonError::BadRequest(
            "Schedule expression must be 1..=128 printable bytes.".to_owned(),
        ));
    }
    if let Some(secs_raw) = trimmed.strip_prefix("@once:") {
        let secs = secs_raw.parse::<u64>().map_err(|_| {
            DaemonError::BadRequest("One-shot timer must use positive integer seconds.".to_owned())
        })?;
        if secs == 0 || secs > 365 * 24 * 3600 {
            return Err(DaemonError::BadRequest(
                "One-shot timer delay must be between 1 and 31536000 seconds.".to_owned(),
            ));
        }
        return Ok(format!("@once:{secs}"));
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(DaemonError::BadRequest(
            "Cron expression must contain 5 fields (min hour dom mon dow) or @once:<secs>."
                .to_owned(),
        ));
    }
    let bounds: [(u32, u32); 5] = [(0, 59), (0, 23), (1, 31), (1, 12), (0, 7)];
    for (field, (lo, hi)) in fields.iter().zip(bounds) {
        validate_cron_field(field, lo, hi)?;
    }
    Ok(fields.join(" "))
}

fn validate_cron_field(field: &str, lo: u32, hi: u32) -> Result<(), DaemonError> {
    if field.is_empty() {
        return Err(DaemonError::BadRequest("Empty cron field.".to_owned()));
    }
    for part in field.split(',') {
        let (range_part, step_part) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if let Some(step_raw) = step_part {
            let step = step_raw
                .parse::<u32>()
                .map_err(|_| DaemonError::BadRequest(format!("Invalid cron step '{step_raw}'.")))?;
            if step == 0 || step > hi {
                return Err(DaemonError::BadRequest(format!(
                    "Cron step '{step}' out of range."
                )));
            }
        }
        if range_part == "*" {
            continue;
        }
        if let Some((a_raw, b_raw)) = range_part.split_once('-') {
            let a = parse_cron_num(a_raw, lo, hi)?;
            let b = parse_cron_num(b_raw, lo, hi)?;
            if a > b {
                return Err(DaemonError::BadRequest(format!(
                    "Cron range '{range_part}' start exceeds end."
                )));
            }
        } else {
            let _ = parse_cron_num(range_part, lo, hi)?;
        }
    }
    Ok(())
}

fn parse_cron_num(raw: &str, lo: u32, hi: u32) -> Result<u32, DaemonError> {
    let val = raw
        .parse::<u32>()
        .map_err(|_| DaemonError::BadRequest(format!("Invalid cron value '{raw}'.")))?;
    if val < lo || val > hi {
        return Err(DaemonError::BadRequest(format!(
            "Cron value '{val}' must be inside {lo}..={hi}."
        )));
    }
    Ok(val)
}

/// Checks if a URL resolves to a blocked password-manager vault domain before browser IPC.
pub fn is_vault_url_blocked(url: &str) -> Result<bool, DaemonError> {
    let lower = validate_browser_url_host(url)?;
    Ok(VAULT_BLOCKED_DOMAINS.iter().any(|domain| {
        lower == *domain
            || lower
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
    }))
}

/// Returns `true` when `host` is a loopback `.localhost` or loopback IP allowed under `AirgapLocal`.
fn is_airgap_loopback_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower == "localhost" || lower.ends_with(".localhost") || lower == "127.0.0.1" || lower == "::1"
}

/// Parses literal IP addresses only; performs zero DNS resolution inside `srxd`.
fn resolve_browser_ips(url: &str) -> Vec<std::net::IpAddr> {
    use std::net::IpAddr;

    let Ok(clean) = validate_browser_url_host(url) else {
        return Vec::new();
    };
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return vec![ip];
    }
    Vec::new()
}

fn to_schedule_record(rec: LocalAutomationRecord) -> ScheduleRecord {
    ScheduleRecord {
        automation_id: uuid::Uuid::from_bytes(rec.automation_id).to_string(),
        repo_root: rec.repo_root,
        cron_expr: rec.cron_expr,
        prompt_text: rec.prompt_text,
        autonomy_mode: u8::try_from(rec.autonomy_mode).unwrap_or(0),
        egress_tier: u8::try_from(rec.egress_tier).unwrap_or(0),
        enabled: rec.enabled,
        last_run_ns: rec.last_run_ns,
        created_ns: rec.created_ns,
    }
}

fn parse_uuid_bytes(raw: &str, label: &str) -> Result<[u8; 16], DaemonError> {
    if raw
        .chars()
        .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return Err(DaemonError::BadRequest(format!(
            "Invalid {label} UUID: contains control or invisible characters."
        )));
    }
    let parsed = uuid::Uuid::parse_str(raw.trim())
        .map_err(|_| DaemonError::BadRequest(format!("Invalid {label} UUID '{raw}'.")))?;
    Ok(*parsed.as_bytes())
}

impl DaemonRuntime {
    fn append_ag_audit(&self, actor: &str, event: &str, detail_jcs: &str) {
        let now_ns = SystemClock.now_ns();
        let seq = self.next_audit_seq.fetch_add(1, Ordering::AcqRel);
        let entry = AuditOutboxEntry {
            outbox_seq: OutboxSeq(seq),
            event_id: uuid::Uuid::now_v7(),
            category: AuditCategory::TaskLifecycle,
            actor: actor.to_owned(),
            payload_jcs: detail_jcs.to_owned(),
            created_ns: now_ns,
        };
        if let Ok(audit) = self.audit_db.lock() {
            let _ = audit
                .append_event_with_ext(&entry, &serde_json::json!({ "event": event }).to_string());
        }
    }

    /// Creates a persisted `/schedule` local automation (`CMD_SCHEDULE_CREATE`).
    pub fn handle_schedule_create(
        &self,
        req: &ScheduleCreateReq,
    ) -> Result<ScheduleRecord, DaemonError> {
        let expr_raw = match (&req.cron_expr, req.one_shot_delay_secs) {
            (Some(c), None) => c.clone(),
            (None, Some(secs)) => format!("@once:{secs}"),
            (Some(_), Some(_)) => {
                return Err(DaemonError::BadRequest(
                    "Set either cron_expr or one_shot_delay_secs, not both.".to_owned(),
                ));
            }
            (None, None) => {
                return Err(DaemonError::BadRequest(
                    "Schedule requires cron_expr or one_shot_delay_secs.".to_owned(),
                ));
            }
        };
        let cron_expr = validate_cron_or_oneshot_expr(&expr_raw)?;
        if req.prompt_text.trim().is_empty()
            || req.prompt_text.len() > 8192
            || req
                .prompt_text
                .chars()
                .any(|c| (c.is_control() && c != '\n' && c != '\t') || is_invisible_or_bidi(c))
        {
            return Err(DaemonError::BadRequest(
                "Schedule prompt_text must be 1..=8192 printable bytes.".to_owned(),
            ));
        }
        // Fail-closed clamp: schedules cannot exceed daemon security axes.
        let max_autonomy = self.axes.autonomy as u8;
        let max_egress = self.axes.egress as u8;
        let autonomy_mode = i64::from(req.autonomy_mode.unwrap_or(0).min(max_autonomy));
        let egress_tier = i64::from(req.egress_tier.unwrap_or(0).min(max_egress));
        let now_ns = SystemClock.now_ns();
        let aid = *uuid::Uuid::now_v7().as_bytes();
        if req
            .repo_root
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
        {
            return Err(DaemonError::BadRequest(
                "Schedule repo_root must not contain control or invisible characters.".to_owned(),
            ));
        }
        let repo_root = if req.repo_root.trim().is_empty() {
            self.config.workspace_root.to_string_lossy().into_owned()
        } else {
            let clean = validate_printable_field(&req.repo_root, 1024, "repo_root")?;
            if !has_no_parent_traversal(Path::new(&clean)) {
                return Err(DaemonError::BadRequest(
                    "Schedule repo_root must not contain parent traversal ('..').".to_owned(),
                ));
            }
            clean
        };
        let rec = LocalAutomationRecord {
            automation_id: aid,
            repo_root,
            cron_expr,
            prompt_text: req.prompt_text.clone(),
            autonomy_mode,
            egress_tier,
            enabled: req.enabled,
            last_run_ns: None,
            created_ns: now_ns,
            timezone: None,
            last_scheduled_utc_ns: None,
            max_usd_per_day_micro_usd: None,
        };
        {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.upsert_local_automation(&rec)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
        }
        let out = to_schedule_record(rec);
        self.append_ag_audit(
            "srxd:schedule",
            "schedule_created",
            &serde_json::json!({
                "automation_id": out.automation_id,
                "cron_expr": out.cron_expr,
                "enabled": out.enabled,
            })
            .to_string(),
        );
        Ok(out)
    }

    /// Lists all persisted `/schedule` local automations (`CMD_SCHEDULE_LIST`).
    pub fn handle_schedule_list(&self) -> Result<Vec<ScheduleRecord>, DaemonError> {
        let rows = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_local_automations()
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        Ok(rows.into_iter().map(to_schedule_record).collect())
    }

    /// Deletes one `/schedule` automation (`CMD_SCHEDULE_DELETE`).
    pub fn handle_schedule_delete(&self, req: &ScheduleIdReq) -> Result<bool, DaemonError> {
        let id = parse_uuid_bytes(&req.automation_id, "automation_id")?;
        let deleted = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.delete_local_automation(id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        if deleted {
            self.append_ag_audit(
                "srxd:schedule",
                "schedule_deleted",
                &serde_json::json!({ "automation_id": req.automation_id }).to_string(),
            );
        }
        Ok(deleted)
    }

    /// Enables or disables one `/schedule` automation (`CMD_SCHEDULE_TOGGLE`).
    pub fn handle_schedule_toggle(
        &self,
        req: &ScheduleToggleReq,
    ) -> Result<ScheduleRecord, DaemonError> {
        let id = parse_uuid_bytes(&req.automation_id, "automation_id")?;
        let rec = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let changed = db
                .set_local_automation_enabled(id, req.enabled)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            if !changed {
                return Err(DaemonError::BadRequest(format!(
                    "Schedule '{}' not found.",
                    req.automation_id
                )));
            }
            db.get_local_automation(id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("Schedule '{}' not found.", req.automation_id))
                })?
        };
        self.append_ag_audit(
            "srxd:schedule",
            "schedule_toggled",
            &serde_json::json!({
                "automation_id": req.automation_id,
                "enabled": req.enabled,
            })
            .to_string(),
        );
        Ok(to_schedule_record(rec))
    }

    fn record_schedule_run(&self, automation_id: &str) {
        let short_id = &automation_id[..automation_id.len().min(8)];
        let _ = self.orch.run_create(&srx_proto::RunCreateReq {
            name: format!("schedule:{short_id}"),
            worktree_id: None,
            max_depth: None,
        });
    }

    /// Marks one `/schedule` automation as triggered now (`CMD_SCHEDULE_RUN_NOW`).
    pub fn handle_schedule_run_now(
        &self,
        req: &ScheduleIdReq,
    ) -> Result<ScheduleRecord, DaemonError> {
        let id = parse_uuid_bytes(&req.automation_id, "automation_id")?;
        let now_ns = SystemClock.now_ns();
        let rec = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            let updated = db
                .mark_local_automation_run(id, now_ns)
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            if updated == 0 {
                return Err(DaemonError::BadRequest(format!(
                    "Schedule '{}' not found.",
                    req.automation_id
                )));
            }
            db.get_local_automation(id)
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .ok_or_else(|| {
                    DaemonError::BadRequest(format!("Schedule '{}' not found.", req.automation_id))
                })?
        };
        self.record_schedule_run(&req.automation_id);
        self.append_ag_audit(
            "srxd:schedule",
            "schedule_run_now",
            &serde_json::json!({
                "automation_id": req.automation_id,
                "run_ns": now_ns,
            })
            .to_string(),
        );
        Ok(to_schedule_record(rec))
    }

    #[cfg(unix)]
    fn webview_sock_path(&self) -> PathBuf {
        self.config.state_dir.join("srx-webview.sock")
    }

    #[cfg(unix)]
    fn ensure_webview_worker(&self) -> Option<PathBuf> {
        use std::os::unix::fs::FileTypeExt;
        use std::process::{Command, Stdio};

        let now = Instant::now();
        let sock = self.webview_sock_path();
        if let Ok(mut sup) = self.webview_sup.lock() {
            let _ = sup.reap_if_idle(now);
            let has_live_child = matches!(
                sup.health_snapshot(now).0,
                srx_proto::WebviewHealthState::Ready
            );
            if sup.is_circuit_open(now) {
                return None;
            }
            sup.touch(now);
            // A worker that died leaves its socket behind. Remove a refused socket,
            // so that the next worker starts. A listening socket stays.
            if !has_live_child {
                let _ = srx_sys::reap_stale_socket_if_refused(&sock);
            }
        }

        if fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
            return Some(sock);
        }
        let exe = std::env::current_exe().ok()?;
        let sibling = exe.parent()?.join("srx-webview");
        if !srx_sys::is_safe_helper_file(&sibling) {
            return None;
        }
        let egress_arg = match self.axes.egress {
            srx_proto::EgressTier::AirgapLocal => "airgap",
            _ => "relay",
        };
        let html_allowlist = self
            .viewport_sessions
            .lock()
            .map(|reg| reg.html_allowlist_csv())
            .unwrap_or_default();
        let child = Command::new(sibling)
            .args([
                "serve",
                "--sock",
                &sock.to_string_lossy(),
                "--mode",
                "browser",
                "--requests",
                "0",
                "--egress",
                egress_arg,
            ])
            .args(srx_sys::parent_pid_args())
            .env("SRX_HTML_ALLOWLIST", html_allowlist)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Ok(mut sup) = self.webview_sup.lock() {
            sup.set_child(child, now);
        } else {
            let mut c = child;
            let _ = c.kill();
            let _ = c.wait();
            return None;
        }
        for _ in 0..WEBVIEW_STARTUP_POLL_ATTEMPTS {
            if fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
                return Some(sock);
            }
            std::thread::sleep(Duration::from_millis(WEBVIEW_STARTUP_POLL_INTERVAL_MS));
        }
        if let Ok(mut sup) = self.webview_sup.lock() {
            sup.kill_child();
            let _ = sup.record_crash(Instant::now());
        }
        None
    }

    #[cfg(unix)]
    fn connect_webview_socket(
        sock: &Path,
        label: &str,
    ) -> Result<std::os::unix::net::UnixStream, String> {
        use std::io::ErrorKind;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        const MAX_CONNECT_ATTEMPTS: usize = 20;
        const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(15);

        let mut last_err = None;
        for attempt in 0..MAX_CONNECT_ATTEMPTS {
            match UnixStream::connect(sock) {
                Ok(stream) => return Ok(stream),
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::ConnectionRefused | ErrorKind::NotFound | ErrorKind::WouldBlock
                    ) && attempt + 1 < MAX_CONNECT_ATTEMPTS =>
                {
                    last_err = Some(e);
                    std::thread::sleep(CONNECT_RETRY_DELAY);
                }
                Err(e) => return Err(format!("connect {label} failed: {e}")),
            }
        }
        Err(match last_err {
            Some(e) => format!("connect {label} failed: {e}"),
            None => format!("connect {label} failed: exhausted retries"),
        })
    }

    #[cfg(unix)]
    pub(crate) fn forward_webview_json(
        &self,
        payload: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, DaemonError> {
        use std::io::{BufRead, BufReader, Write};
        use std::time::Duration;

        let line = {
            let mut buf = serde_json::to_vec(payload)
                .map_err(|e| DaemonError::BadRequest(format!("encode webview IPC failed: {e}")))?;
            buf.push(b'\n');
            buf
        };

        let mut last_err = String::new();
        for attempt in 0..2 {
            let Some(sock) = self.ensure_webview_worker() else {
                if attempt == 0 {
                    return Ok(None);
                }
                return Err(DaemonError::Io(last_err));
            };
            let exchange = (|| -> Result<String, String> {
                let mut stream = Self::connect_webview_socket(&sock, "srx-webview socket")?;
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                stream
                    .write_all(&line)
                    .map_err(|e| format!("write srx-webview socket failed: {e}"))?;
                stream
                    .flush()
                    .map_err(|e| format!("flush srx-webview socket failed: {e}"))?;
                let mut limited =
                    BufReader::new(stream).take((MAX_WEBVIEW_IPC_RESPONSE_BYTES + 1) as u64);
                let mut resp_line = String::new();
                let _ = limited
                    .read_line(&mut resp_line)
                    .map_err(|e| format!("read srx-webview response failed: {e}"))?;
                if resp_line.len() > MAX_WEBVIEW_IPC_RESPONSE_BYTES {
                    return Err("srx-webview response exceeded size cap.".to_owned());
                }
                Ok(resp_line)
            })();
            let resp_line = match exchange {
                Ok(s) => s,
                Err(err) => {
                    last_err = err;
                    let tripped = if let Ok(mut sup) = self.webview_sup.lock() {
                        sup.kill_child();
                        sup.record_crash(Instant::now())
                    } else {
                        true
                    };
                    let _ = fs::remove_file(&sock);
                    if attempt == 0 && !tripped {
                        continue;
                    }
                    return Err(DaemonError::Io(last_err));
                }
            };
            let resp: serde_json::Value = match serde_json::from_str(resp_line.trim()) {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("invalid srx-webview JSON response: {e}");
                    let tripped = if let Ok(mut sup) = self.webview_sup.lock() {
                        sup.kill_child();
                        sup.record_crash(Instant::now())
                    } else {
                        true
                    };
                    let _ = fs::remove_file(&sock);
                    if attempt == 0 && !tripped {
                        continue;
                    }
                    return Err(DaemonError::Io(last_err));
                }
            };
            if resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                let err_msg = resp
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("srx-webview returned an error");
                return Err(DaemonError::BadRequest(err_msg.to_owned()));
            }
            return Ok(Some(
                resp.get("payload")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ));
        }
        Err(DaemonError::Io(last_err))
    }

    #[cfg(not(unix))]
    pub(crate) fn forward_webview_json(
        &self,
        _payload: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, DaemonError> {
        Ok(None)
    }

    #[cfg(unix)]
    #[cfg_attr(not(test), allow(dead_code))]
    fn media_webview_sock_path(&self) -> PathBuf {
        self.config.state_dir.join("srx-webview-media.sock")
    }

    #[cfg(unix)]
    #[cfg_attr(not(test), allow(dead_code))]
    fn ensure_media_webview_worker(&self) -> Option<PathBuf> {
        use std::os::unix::fs::FileTypeExt;
        use std::process::{Command, Stdio};

        let now = Instant::now();
        let sock = self.media_webview_sock_path();
        if let Ok(mut sup) = self.media_webview_sup.lock() {
            let _ = sup.reap_if_idle(now);
            let rss = sup.sample_child_rss_bytes();
            let _ = sup.enforce_rss_cap(now, rss);
            if sup.is_circuit_open(now) {
                return None;
            }
            sup.touch(now);
            let is_live = matches!(
                sup.health_snapshot(now).0,
                srx_proto::WebviewHealthState::Ready
            );
            if is_live && fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
                return Some(sock);
            }
        }
        let _ = fs::remove_file(&sock);
        let exe = std::env::current_exe().ok()?;
        let sibling = exe.parent()?.join("srx-webview");
        if !srx_sys::is_safe_helper_file(&sibling) {
            return None;
        }
        let child = Command::new(sibling)
            .args([
                "serve",
                "--sock",
                &sock.to_string_lossy(),
                "--mode",
                "media",
                "--egress",
                "airgap",
                "--requests",
                "0",
            ])
            .args(srx_sys::parent_pid_args())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        if let Ok(mut sup) = self.media_webview_sup.lock() {
            sup.set_child(child, now);
        } else {
            let mut c = child;
            let _ = c.kill();
            let _ = c.wait();
            return None;
        }
        for _ in 0..WEBVIEW_STARTUP_POLL_ATTEMPTS {
            if fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
                return Some(sock);
            }
            std::thread::sleep(Duration::from_millis(WEBVIEW_STARTUP_POLL_INTERVAL_MS));
        }
        if let Ok(mut sup) = self.media_webview_sup.lock() {
            sup.kill_child();
            let _ = sup.record_crash(Instant::now());
        }
        None
    }

    #[cfg(unix)]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn forward_media_webview_json(
        &self,
        payload: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, DaemonError> {
        use std::io::{BufRead, BufReader, Write};

        let line = {
            let mut buf = serde_json::to_vec(payload).map_err(|e| {
                DaemonError::BadRequest(format!("encode media webview IPC failed: {e}"))
            })?;
            buf.push(b'\n');
            buf
        };

        let mut last_err = String::new();
        for attempt in 0..2 {
            let Some(sock) = self.ensure_media_webview_worker() else {
                if attempt == 0 {
                    return Ok(None);
                }
                return Err(DaemonError::Io(last_err));
            };
            let exchange = (|| -> Result<String, String> {
                let mut stream = Self::connect_webview_socket(&sock, "srx-webview media socket")?;
                let _ = stream.set_read_timeout(Some(WEBVIEW_MEDIA_IPC_TIMEOUT));
                let _ = stream.set_write_timeout(Some(WEBVIEW_MEDIA_IPC_TIMEOUT));
                stream
                    .write_all(&line)
                    .map_err(|e| format!("write srx-webview media socket failed: {e}"))?;
                stream
                    .flush()
                    .map_err(|e| format!("flush srx-webview media socket failed: {e}"))?;
                let mut limited =
                    BufReader::new(stream).take((MAX_WEBVIEW_IPC_RESPONSE_BYTES + 1) as u64);
                let mut resp_line = String::new();
                let _ = limited
                    .read_line(&mut resp_line)
                    .map_err(|e| format!("read srx-webview media response failed: {e}"))?;
                if resp_line.len() > MAX_WEBVIEW_IPC_RESPONSE_BYTES {
                    return Err("srx-webview media response exceeded size cap.".to_owned());
                }
                Ok(resp_line)
            })();
            let resp_line = match exchange {
                Ok(s) => s,
                Err(err) => {
                    last_err = err;
                    let tripped = if let Ok(mut sup) = self.media_webview_sup.lock() {
                        sup.kill_child();
                        sup.record_crash(Instant::now())
                    } else {
                        true
                    };
                    let _ = fs::remove_file(&sock);
                    if attempt == 0 && !tripped {
                        continue;
                    }
                    return Err(DaemonError::Io(last_err));
                }
            };
            let resp: serde_json::Value = match serde_json::from_str(resp_line.trim()) {
                Ok(v) => v,
                Err(e) => {
                    last_err = format!("invalid srx-webview media JSON response: {e}");
                    let tripped = if let Ok(mut sup) = self.media_webview_sup.lock() {
                        sup.kill_child();
                        sup.record_crash(Instant::now())
                    } else {
                        true
                    };
                    let _ = fs::remove_file(&sock);
                    if attempt == 0 && !tripped {
                        continue;
                    }
                    return Err(DaemonError::Io(last_err));
                }
            };
            if resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                let err_msg = resp
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("srx-webview media returned an error");
                return Err(DaemonError::BadRequest(err_msg.to_owned()));
            }
            return Ok(Some(
                resp.get("payload")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
            ));
        }
        Err(DaemonError::Io(last_err))
    }

    #[cfg(unix)]
    pub(crate) fn forward_media_webview_tagged(
        &self,
        payload: &serde_json::Value,
    ) -> Result<Option<TaggedWebviewReply>, DaemonError> {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let req_bytes = serde_json::to_vec(payload).map_err(|e| {
            DaemonError::BadRequest(format!("encode media webview tagged IPC failed: {e}"))
        })?;
        if req_bytes.len() > MAX_TAGGED_IPC_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "media webview IPC request exceeds {MAX_TAGGED_IPC_BYTES} bytes"
            )));
        }
        let req_len = u32::try_from(req_bytes.len())
            .map_err(|_| DaemonError::BadRequest("media webview IPC length overflow".to_owned()))?;
        let mut frame = Vec::with_capacity(5 + req_bytes.len());
        frame.push(WEBVIEW_IPC_TAG_JSON);
        frame.extend_from_slice(&req_len.to_be_bytes());
        frame.extend_from_slice(&req_bytes);

        let read_frame = |stream: &mut UnixStream, expected_tag: u8| -> Result<Vec<u8>, String> {
            let mut hdr = [0u8; 5];
            stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("read srx-webview tagged header failed: {e}"))?;
            if hdr[0] != expected_tag {
                return Err(format!(
                    "unexpected srx-webview frame tag 0x{:02x}, expected 0x{:02x}",
                    hdr[0], expected_tag
                ));
            }
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if len == 0 || len > MAX_TAGGED_IPC_BYTES {
                return Err(format!(
                    "srx-webview tagged frame length {len} outside 1..={MAX_TAGGED_IPC_BYTES}"
                ));
            }
            let mut buf = vec![0u8; len];
            stream
                .read_exact(&mut buf)
                .map_err(|e| format!("read srx-webview tagged payload failed: {e}"))?;
            Ok(buf)
        };

        let mut last_err = String::new();
        for attempt in 0..2 {
            let Some(sock) = self.ensure_media_webview_worker() else {
                if attempt == 0 {
                    return Ok(None);
                }
                return Err(DaemonError::Io(last_err));
            };
            let exchange = (|| -> Result<TaggedWebviewReply, String> {
                let mut stream = UnixStream::connect(&sock)
                    .map_err(|e| format!("connect srx-webview media socket failed: {e}"))?;
                let _ = stream.set_read_timeout(Some(WEBVIEW_MEDIA_IPC_TIMEOUT));
                let _ = stream.set_write_timeout(Some(WEBVIEW_MEDIA_IPC_TIMEOUT));
                stream
                    .write_all(&frame)
                    .map_err(|e| format!("write srx-webview tagged frame failed: {e}"))?;
                stream
                    .flush()
                    .map_err(|e| format!("flush srx-webview tagged frame failed: {e}"))?;
                let resp_bytes = read_frame(&mut stream, WEBVIEW_IPC_TAG_JSON)?;
                let resp: serde_json::Value = serde_json::from_slice(&resp_bytes)
                    .map_err(|e| format!("invalid srx-webview tagged JSON response: {e}"))?;
                let ok = resp.get("ok").and_then(serde_json::Value::as_bool) == Some(true);
                let expects_binary = ok
                    && resp
                        .get("payload")
                        .and_then(|p| p.get("binary_media_following"))
                        .and_then(serde_json::Value::as_bool)
                        == Some(true);
                let binary = if expects_binary {
                    Some(read_frame(&mut stream, WEBVIEW_IPC_TAG_BINARY_MEDIA)?)
                } else {
                    None
                };
                Ok((resp, binary))
            })();
            let (resp, binary) = match exchange {
                Ok(pair) => pair,
                Err(err) => {
                    last_err = err;
                    let tripped = if let Ok(mut sup) = self.media_webview_sup.lock() {
                        sup.kill_child();
                        sup.record_crash(Instant::now())
                    } else {
                        true
                    };
                    let _ = fs::remove_file(&sock);
                    if attempt == 0 && !tripped {
                        continue;
                    }
                    return Err(DaemonError::Io(last_err));
                }
            };
            if let Ok(mut sup) = self.media_webview_sup.lock() {
                let rss = sup.sample_child_rss_bytes();
                let _ = sup.enforce_rss_cap(Instant::now(), rss);
            }
            if resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                let err_msg = resp
                    .get("error")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("srx-webview media returned an error");
                return Err(DaemonError::BadRequest(err_msg.to_owned()));
            }
            return Ok(Some((
                resp.get("payload")
                    .cloned()
                    .unwrap_or(serde_json::Value::Null),
                binary,
            )));
        }
        Err(DaemonError::Io(last_err))
    }

    #[cfg(not(unix))]
    pub(crate) fn forward_media_webview_tagged(
        &self,
        _payload: &serde_json::Value,
    ) -> Result<Option<TaggedWebviewReply>, DaemonError> {
        Ok(None)
    }

    #[cfg(not(unix))]
    #[allow(dead_code)]
    pub(crate) fn forward_media_webview_json(
        &self,
        _payload: &serde_json::Value,
    ) -> Result<Option<serde_json::Value>, DaemonError> {
        Ok(None)
    }

    /// Handles `CMD_BROWSER_LOGS` (`0x0067`) returning bounded console and network logs.
    pub fn handle_browser_logs(
        &self,
        req: &BrowserLogsReq,
    ) -> Result<BrowserLogsPayload, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let ipc = serde_json::json!({
            "op": "InspectLogs",
            "profile": profile,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            let console: Vec<BrowserConsoleLogDto> = payload
                .get("console")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let network: Vec<BrowserNetworkEventDto> = payload
                .get("network")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            return Ok(BrowserLogsPayload {
                profile,
                trust_rank: TrustRank::ToolOutput,
                console,
                network,
            });
        }
        Ok(BrowserLogsPayload {
            profile,
            trust_rank: TrustRank::ToolOutput,
            console: Vec::new(),
            network: Vec::new(),
        })
    }

    /// Scans enabled `local_automations`, marks due entries run, disables fired `@once:` timers,
    /// and appends `schedule_tick_fired` audit events. Returns count of triggered schedules.
    pub fn tick_due_schedules(&self, now_ns: i64) -> Result<usize, DaemonError> {
        let now_secs = u64::try_from(now_ns.max(0) / 1_000_000_000).unwrap_or(0);
        let rows = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.list_local_automations()
                .map_err(|e| DaemonError::Store(e.to_string()))?
        };
        let mut fired = 0usize;
        for rec in rows {
            if !rec.enabled || !is_schedule_due(&rec, now_secs) {
                continue;
            }
            {
                let db = self
                    .kernel_db
                    .lock()
                    .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
                let _ = db
                    .mark_local_automation_run(rec.automation_id, now_ns)
                    .map_err(|e| DaemonError::Store(e.to_string()))?;
                if rec.cron_expr.starts_with("@once:") {
                    let _ = db
                        .set_local_automation_enabled(rec.automation_id, false)
                        .map_err(|e| DaemonError::Store(e.to_string()))?;
                }
            }
            let aid = uuid::Uuid::from_bytes(rec.automation_id).to_string();
            self.record_schedule_run(&aid);
            self.append_ag_audit(
                "srxd:scheduler",
                "schedule_tick_fired",
                &serde_json::json!({
                    "automation_id": aid,
                    "cron_expr": rec.cron_expr,
                    "fired_ns": now_ns,
                })
                .to_string(),
            );
            fired += 1;
        }
        Ok(fired)
    }

    /// Handles `CMD_BROWSER_OPEN` (`0x0068`).
    pub fn handle_browser_open(
        &self,
        req: &BrowserOpenReq,
    ) -> Result<serde_json::Value, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let user_agent_override = match req.user_agent_override.as_deref() {
            Some(ua) if !ua.trim().is_empty() => {
                Some(validate_printable_field(ua, 256, "user_agent_override")?)
            }
            Some(ua)
                if ua
                    .chars()
                    .any(|c| c.is_control() || is_invisible_or_bidi(c)) =>
            {
                return Err(DaemonError::BadRequest(
                    "Invalid user_agent_override.".to_owned(),
                ));
            }
            _ => None,
        };
        let ipc = serde_json::json!({
            "op": "OpenProfile",
            "policy": {
                "profile": profile,
                "user_agent_override": user_agent_override,
                "allow_downloads": req.allow_downloads,
                "preview_proxy_only": req.preview_proxy_only,
            }
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(payload);
        }
        Ok(serde_json::json!({
            "opened": true,
            "profile": profile,
            "trust_rank": TrustRank::ToolOutput,
            "webview_ipc": "offline-fallback"
        }))
    }

    /// Handles `CMD_BROWSER_NAVIGATE` (`0x0069`), blocking vault domains and enforcing `browser_allowlist`.
    pub fn handle_browser_navigate(
        &self,
        req: &BrowserNavigateReq,
    ) -> Result<serde_json::Value, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        if req.elements.len() > 256 {
            return Err(DaemonError::BadRequest(
                "Too many seeded browser elements (max 256).".to_owned(),
            ));
        }
        if is_vault_url_blocked(&req.url)? {
            self.append_ag_audit(
                "srxd:browser",
                "vault_domain_blocked",
                &serde_json::json!({ "profile": profile, "blocked": true }).to_string(),
            );
            return Err(DaemonError::Policy(format!(
                "Navigation to password-manager vault domain is blocked: {}",
                req.url
            )));
        }
        let host = extract_url_host(&req.url)
            .ok_or_else(|| DaemonError::Policy(format!("Invalid browser URL host: {}", req.url)))?;
        // Fail closed to loopback `.localhost` routes under `AirgapLocal` with zero DNS lookup.
        if self.axes.egress == srx_kernel::EgressTier::AirgapLocal
            && !is_airgap_loopback_host(&host)
        {
            self.append_ag_audit(
                "srxd:browser",
                "airgap_browser_blocked",
                &serde_json::json!({ "profile": profile, "host": host }).to_string(),
            );
            return Err(DaemonError::Policy(format!(
                "Navigation host '{host}' denied under AirgapLocal (loopback .localhost only)."
            )));
        }
        let allowlist = self
            .ag_settings
            .lock()
            .map(|g| g.browser_allowlist.clone())
            .unwrap_or_default();
        if !allowlist.is_empty() && !is_host_allowlisted(&host, &allowlist) {
            self.append_ag_audit(
                "srxd:browser",
                "browser_allowlist_blocked",
                &serde_json::json!({ "profile": profile, "host": host }).to_string(),
            );
            return Err(DaemonError::Policy(format!(
                "Navigation host '{host}' is not in browser_allowlist."
            )));
        }
        let ipc = serde_json::json!({
            "op": "Navigate",
            "profile": profile,
            "url": req.url,
            "resolved_ips": resolve_browser_ips(&req.url),
            "elements": req.elements,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(serde_json::json!({
                "frame_epoch": payload.get("frame_epoch").cloned().unwrap_or(serde_json::json!(1)),
                "trust_rank": TrustRank::ToolOutput,
            }));
        }
        Ok(serde_json::json!({
            "frame_epoch": 1,
            "url": req.url,
            "trust_rank": TrustRank::ToolOutput,
            "webview_ipc": "offline-fallback"
        }))
    }

    /// Handles `CMD_BROWSER_SNAPSHOT` (`0x006A`).
    pub fn handle_browser_snapshot(
        &self,
        req: &BrowserSnapshotReq,
    ) -> Result<BrowserSnapshotPayload, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        if !(1..=32_768).contains(&req.max_tokens) {
            return Err(DaemonError::BadRequest(
                "Browser snapshot max_tokens must be within 1..=32768.".to_owned(),
            ));
        }
        let ipc = serde_json::json!({
            "op": "SnapshotRefs",
            "profile": profile,
            "max_tokens": req.max_tokens,
        });
        let elements = match self.forward_webview_json(&ipc)? {
            Some(payload) => {
                serde_json::from_value::<Vec<BrowserElementRefDto>>(payload).unwrap_or_default()
            }
            None => Vec::new(),
        };
        if elements.is_empty()
            && let Some((epoch, cached)) = self.cached_tier_a_element_refs(req.max_tokens)
        {
            return Ok(BrowserSnapshotPayload {
                profile,
                frame_epoch: epoch,
                trust_rank: TrustRank::UntrustedExternal,
                elements: cached,
            });
        }
        let epoch = elements.first().map_or(1, |e| e.frame_epoch);
        Ok(BrowserSnapshotPayload {
            profile,
            frame_epoch: epoch,
            trust_rank: TrustRank::UntrustedExternal,
            elements,
        })
    }

    /// Handles `CMD_BROWSER_ACT` (`0x006B`).
    pub fn handle_browser_act(
        &self,
        req: &BrowserActReq,
    ) -> Result<serde_json::Value, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let _handle = validate_printable_field(&req.target.handle, 64, "handle")?;
        if req.action_json.trim().is_empty()
            || req.action_json.len() > 4_096
            || req
                .action_json
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
        {
            return Err(DaemonError::BadRequest(
                "Invalid browser action_json.".to_owned(),
            ));
        }
        let ipc = serde_json::json!({
            "op": "InvokeRef",
            "profile": profile,
            "target": req.target,
            "action_json": req.action_json,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(payload);
        }
        Err(DaemonError::Io(
            "srx-webview worker socket is not running.".to_owned(),
        ))
    }

    /// Handles `CMD_BROWSER_ADD_TO_CHAT` (`0x006C`).
    pub fn handle_browser_add_to_chat(
        &self,
        req: &BrowserAddToChatReq,
    ) -> Result<BrowserSelectionPayload, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let handle = validate_printable_field(&req.handle, 64, "handle")?;
        let ipc = serde_json::json!({
            "op": "AddToChat",
            "profile": profile,
            "handle": handle,
            "frame_epoch": req.frame_epoch,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(BrowserSelectionPayload {
                profile: payload
                    .get("profile_id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&profile)
                    .to_owned(),
                origin: payload
                    .get("origin")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("about:blank")
                    .to_owned(),
                frame_epoch: payload
                    .get("frame_epoch")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(req.frame_epoch),
                element_handle: payload
                    .get("element_handle")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&handle)
                    .to_owned(),
                role: payload
                    .get("role")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown")
                    .to_owned(),
                text_snippet: payload
                    .get("text_snippet")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
                screenshot_digest_hex: payload
                    .get("screenshot_digest")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                trust_rank: TrustRank::UntrustedExternal,
            });
        }
        Err(DaemonError::Io(
            "srx-webview worker socket is not running.".to_owned(),
        ))
    }

    /// Handles `CMD_BROWSER_RESIZE` (`0x00C6`).
    pub fn handle_browser_resize(
        &self,
        req: &BrowserResizeReq,
    ) -> Result<BrowserViewportResp, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        if !(1..=4096).contains(&req.width) || !(1..=4096).contains(&req.height) {
            return Err(DaemonError::BadRequest(format!(
                "Browser viewport {}x{} outside 1..=4096.",
                req.width, req.height
            )));
        }
        let ipc = serde_json::json!({
            "op": "ResizeViewport",
            "profile": profile,
            "width": req.width,
            "height": req.height,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(BrowserViewportResp {
                profile: payload
                    .get("profile")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&profile)
                    .to_owned(),
                width: payload
                    .get("width")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(req.width),
                height: payload
                    .get("height")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|v| u32::try_from(v).ok())
                    .unwrap_or(req.height),
                frame_epoch: payload
                    .get("frame_epoch")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1),
            });
        }
        Ok(BrowserViewportResp {
            profile,
            width: req.width,
            height: req.height,
            frame_epoch: 1,
        })
    }

    /// Handles `CMD_BROWSER_INPUT` (`0x00C7`).
    pub fn handle_browser_input(
        &self,
        req: &BrowserInputReq,
    ) -> Result<BrowserInputResp, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let kind = req.kind.trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "click" | "type" | "key" | "scroll" | "pinch") {
            return Err(DaemonError::BadRequest(format!(
                "Unsupported browser input kind '{kind}'."
            )));
        }
        if req.payload_json.len() > 4096
            || req
                .payload_json
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
        {
            return Err(DaemonError::BadRequest(
                "Browser input payload exceeds 4 KiB or contains control characters.".to_owned(),
            ));
        }
        let ipc = serde_json::json!({
            "op": "DispatchInput",
            "profile": profile,
            "frame_epoch": req.frame_epoch,
            "kind": kind,
            "payload_json": req.payload_json,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(BrowserInputResp {
                profile: payload
                    .get("profile")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&profile)
                    .to_owned(),
                frame_epoch: payload
                    .get("frame_epoch")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(req.frame_epoch),
                accepted: payload
                    .get("accepted")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(true),
                detail: payload
                    .get("detail")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("dispatched")
                    .to_owned(),
            });
        }
        Ok(BrowserInputResp {
            profile,
            frame_epoch: req.frame_epoch,
            accepted: false,
            detail: "offline-fallback".to_owned(),
        })
    }

    /// Handles `CMD_BROWSER_HISTORY` (`0x00C8`).
    pub fn handle_browser_history(
        &self,
        req: &BrowserHistoryReq,
    ) -> Result<BrowserHistoryResp, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let action = req.action.trim().to_ascii_lowercase();
        if !matches!(action.as_str(), "list" | "back" | "forward" | "reload") {
            return Err(DaemonError::BadRequest(format!(
                "Unsupported browser history action '{action}'."
            )));
        }
        let ipc = serde_json::json!({
            "op": "BrowserHistory",
            "profile": profile,
            "action": action,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            let entries: Vec<String> = payload
                .get("entries")
                .cloned()
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or_default();
            let index = payload
                .get("index")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            return Ok(BrowserHistoryResp {
                profile: payload
                    .get("profile")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&profile)
                    .to_owned(),
                index,
                entries,
                frame_epoch: payload
                    .get("frame_epoch")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(1),
            });
        }
        Ok(BrowserHistoryResp {
            profile,
            index: 0,
            entries: Vec::new(),
            frame_epoch: 1,
        })
    }

    /// Handles `CMD_BROWSER_CLOSE` (`0x00C9`).
    pub fn handle_browser_close(
        &self,
        req: &BrowserCloseReq,
    ) -> Result<BrowserCloseResp, DaemonError> {
        let profile = validate_browser_profile(&req.profile)?;
        let ipc = serde_json::json!({
            "op": "CloseProfile",
            "profile": profile,
        });
        if let Some(payload) = self.forward_webview_json(&ipc)? {
            return Ok(BrowserCloseResp {
                profile: payload
                    .get("profile")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(&profile)
                    .to_owned(),
                closed: payload
                    .get("closed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
            });
        }
        Ok(BrowserCloseResp {
            profile,
            closed: false,
        })
    }

    /// Handles `CMD_DESIGN_OVERLAY_STATE` (`0x00EF`) toggling `A`/`G`/`D` overlay modes and grid metrics.
    pub fn handle_design_overlay_state(
        &self,
        req: &DesignOverlayToggleReq,
    ) -> Result<DesignOverlayStateResp, DaemonError> {
        if req.toggle_modes.len() > 8 {
            return Err(DaemonError::BadRequest(
                "toggle_modes exceeds maximum length of 8.".to_owned(),
            ));
        }
        let mut parsed_modes = Vec::with_capacity(req.toggle_modes.len());
        for raw in &req.toggle_modes {
            if raw
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
            {
                return Err(DaemonError::BadRequest(
                    "Design overlay mode must not contain control or invisible characters."
                        .to_owned(),
                ));
            }
            let mode = match raw.trim().to_ascii_lowercase().as_str() {
                "a" | "alignment" => srx_kernel::design::OverlayMode::Alignment,
                "g" | "grid" => srx_kernel::design::OverlayMode::Grid,
                "d" | "dimensions" => srx_kernel::design::OverlayMode::Dimensions,
                other => {
                    return Err(DaemonError::BadRequest(format!(
                        "Unsupported design overlay mode '{other}'; expected A, G, or D."
                    )));
                }
            };
            parsed_modes.push(mode);
        }
        let mut guard = self
            .design_overlay
            .lock()
            .map_err(|_| DaemonError::Store("design_overlay lock poisoned".to_owned()))?;
        if req.reset {
            *guard = srx_kernel::design::DesignOverlayState::new();
        }
        for mode in parsed_modes {
            let _ = guard.toggle_mode(mode);
        }
        if req.grid_columns.is_some()
            || req.grid_gutter_px.is_some()
            || req.grid_margin_px.is_some()
            || req.grid_baseline_px.is_some()
        {
            let cur = *guard.grid_config();
            let next = srx_kernel::design::OverlayGridConfig {
                columns: req.grid_columns.unwrap_or(cur.columns),
                gutter_px: req.grid_gutter_px.map_or(cur.gutter_px, f64::from),
                margin_px: req.grid_margin_px.map_or(cur.margin_px, f64::from),
                baseline_px: req.grid_baseline_px.map_or(cur.baseline_px, f64::from),
            };
            guard
                .set_grid_config(next)
                .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        }
        let grid = *guard.grid_config();
        let alignment = guard.is_mode_active(srx_kernel::design::OverlayMode::Alignment);
        let grid_active = guard.is_mode_active(srx_kernel::design::OverlayMode::Grid);
        let dimensions = guard.is_mode_active(srx_kernel::design::OverlayMode::Dimensions);
        let mut active_shortcuts = Vec::new();
        if alignment {
            active_shortcuts.push("A".to_owned());
        }
        if grid_active {
            active_shortcuts.push("G".to_owned());
        }
        if dimensions {
            active_shortcuts.push("D".to_owned());
        }
        let f64_to_u16 = |v: f64| -> u16 {
            let clamped = v.round().clamp(0.0, f64::from(u16::MAX));
            clamped.to_string().parse::<u16>().unwrap_or(0)
        };
        Ok(DesignOverlayStateResp {
            alignment,
            grid: grid_active,
            dimensions,
            grid_columns: grid.columns,
            grid_gutter_px: f64_to_u16(grid.gutter_px),
            grid_margin_px: f64_to_u16(grid.margin_px),
            grid_baseline_px: f64_to_u16(grid.baseline_px),
            active_shortcuts,
        })
    }

    /// Handles `CMD_DESIGN_SOURCEMAP_RESOLVE` (`0x00F0`) with strict workspace confinement.
    pub fn handle_design_sourcemap_resolve(
        &self,
        req: &DesignSourcemapResolveReq,
    ) -> Result<DesignSourcemapResolveResp, DaemonError> {
        let map_rel = &req.map_rel_path;
        if map_rel.is_empty()
            || map_rel.len() > 4096
            || map_rel.trim() != map_rel
            || map_rel.starts_with(['/', '\\'])
            || map_rel.contains(':')
            || map_rel
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
            || map_rel.split(['/', '\\']).any(|seg| seg == "..")
        {
            return Err(DaemonError::BadRequest("Invalid map_rel_path.".to_owned()));
        }
        let root = self.resolve_shell_worktree_root(&req.worktree_id)?;
        let resolver = srx_kernel::design::WorkspaceSourceResolver::new(&root)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        let map_path = resolver
            .resolve_source_path(None, &req.map_rel_path)
            .map_err(|e| DaemonError::Policy(e.to_string()))?;
        let raw = read_regular_text_bounded(
            &map_path.canonical_path,
            srx_kernel::design::MAX_SOURCE_MAP_BYTES as u64,
        )
        .ok_or_else(|| {
            DaemonError::BadRequest(format!(
                "Source map unavailable or exceeds {} bytes: {}",
                srx_kernel::design::MAX_SOURCE_MAP_BYTES,
                req.map_rel_path
            ))
        })?;
        let map = srx_kernel::design::SourceMapV3::parse_bytes(raw.as_bytes())
            .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
        match resolver.resolve_generated_position(&map, req.generated_line, req.generated_column) {
            Ok(target) => Ok(DesignSourcemapResolveResp {
                found: true,
                relative_path: Some(target.relative_path.to_string_lossy().replace('\\', "/")),
                line: Some(target.line),
                column: Some(target.column),
                symbol: target.symbol_name,
            }),
            Err(srx_kernel::design::DesignError::SourceLocationNotFound { .. }) => {
                Ok(DesignSourcemapResolveResp {
                    found: false,
                    relative_path: None,
                    line: None,
                    column: None,
                    symbol: None,
                })
            }
            Err(err) => Err(DaemonError::Policy(err.to_string())),
        }
    }

    /// Handles `CMD_USAGE_SUMMARY` (`0x006D`).
    pub fn handle_usage_summary(&self) -> Result<UsageSummaryResp, DaemonError> {
        let (
            active_sessions,
            active_schedules,
            prompt_tokens,
            completion_tokens,
            total_usd_micros,
            usage_model,
        ) = {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            // "Active sessions" is the count of durable chat sessions, the same set
            // that `srx sessions list` shows: non-archived rows of the `sessions`
            // table. It counted live PTYs before, so it read 0 with no terminal open
            // and disagreed with `srx sessions list`.
            let sessions = db.count_chat_sessions(false).unwrap_or(0);
            let schedules = db
                .list_local_automations()
                .map(|rows| rows.into_iter().filter(|r| r.enabled).count())
                .unwrap_or(0);
            let mut in_tok = 0u64;
            let mut out_tok = 0u64;
            let mut usd = 0u64;
            let mut top_model: Option<(u64, String)> = None;
            if let Ok(totals) = db.query_local_usage_totals() {
                for row in totals {
                    in_tok = in_tok.saturating_add(row.input_tokens);
                    out_tok = out_tok.saturating_add(row.output_tokens);
                    usd = usd.saturating_add(row.estimated_usd_micros);
                    if !row.model_id.is_empty()
                        && row.model_id != "local-default"
                        && row.model_id != "sharbh-local-default"
                    {
                        let replace = top_model
                            .as_ref()
                            .is_none_or(|(best_count, _)| row.event_count >= *best_count);
                        if replace {
                            top_model = Some((row.event_count, row.model_id));
                        }
                    }
                }
            }
            (
                u32::try_from(sessions).unwrap_or(u32::MAX),
                u32::try_from(schedules).unwrap_or(u32::MAX),
                in_tok,
                out_tok,
                usd,
                top_model.map(|(_, m)| m),
            )
        };
        let settings_model = self
            .ag_settings
            .lock()
            .ok()
            .map(|s| s.active_model.clone())
            .filter(|m| !m.is_empty() && m != "local-default" && m != "sharbh-local-default");
        let active_model = settings_model.or(usage_model).unwrap_or_else(|| {
            self.llm_config
                .lock()
                .ok()
                .map(|cfg| match cfg.engine {
                    LlmEngineMode::Interop => "interop-http",
                    LlmEngineMode::LocalInfer => "local-infer",
                })
                .unwrap_or("local-default")
                .to_owned()
        });
        let (task_usd_cap_micros, campaign_usd_cap_micros, circuit_breaker_state) = {
            let audit = self
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit_db lock poisoned".to_owned()))?;
            let cfg = audit.breaker_config();
            let status = audit
                .aggregate_breaker_status()
                .map_err(|e| DaemonError::Store(e.to_string()))?;
            let state_str = match status {
                BreakerStatus::Closed => "closed",
                BreakerStatus::HalfOpen => "half_open",
                BreakerStatus::Open => "open",
            };
            (
                cfg.task_usd_cap.0,
                cfg.campaign_usd_cap.0,
                state_str.to_owned(),
            )
        };
        Ok(UsageSummaryResp {
            active_model,
            prompt_tokens,
            completion_tokens,
            total_usd_micros,
            task_usd_cap_micros,
            campaign_usd_cap_micros,
            active_sessions,
            active_schedules,
            circuit_breaker_state,
        })
    }

    /// Handles `CMD_CUSTOMIZATION_LIST` (`0x006E`) with read-only hierarchy scan and deduplication.
    pub fn handle_customization_list(&self) -> Result<CustomizationListResp, DaemonError> {
        let mut resp = CustomizationListResp::default();
        let mut seen = CustomizationSeen::default();
        let ws = &self.config.workspace_root;
        scan_customizations_in_root(ws, "workspace", &mut resp, &mut seen);
        if let Ok(home) = std::env::var("HOME") {
            let home_path = PathBuf::from(home);
            scan_customizations_in_root(
                &home_path.join(".gemini").join("config"),
                "global",
                &mut resp,
                &mut seen,
            );
            scan_customizations_in_root(&home_path.join(".srx"), "global", &mut resp, &mut seen);
        }
        Ok(resp)
    }

    /// Handles `CMD_SETTINGS_GET` (`0x0078`).
    pub fn handle_settings_get(&self) -> Result<AntigravitySettingsDto, DaemonError> {
        let guard = self
            .ag_settings
            .lock()
            .map_err(|_| DaemonError::Store("ag_settings lock poisoned".to_owned()))?;
        Ok(guard.clone())
    }

    /// Handles `CMD_SETTINGS_UPDATE` (`0x0079`) with validation, tighten-only project overrides, and atomic persistence.
    pub fn handle_settings_update(
        &self,
        req: &AntigravitySettingsUpdateReq,
    ) -> Result<AntigravitySettingsDto, DaemonError> {
        let mut next = self
            .ag_settings
            .lock()
            .map_err(|_| DaemonError::Store("ag_settings lock poisoned".to_owned()))?
            .clone();
        let tighten_only = req.project_scoped && !req.trusted_workspace;

        if let Some(ref model) = req.active_model {
            next.active_model = validate_printable_field(model, 96, "active_model")?;
        }
        if let Some(ref thinking) = req.thinking_level {
            let norm = thinking.trim().to_ascii_lowercase();
            if !is_valid_thinking(&norm) {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid thinking_level '{norm}'; expected low, medium, high, or xhigh."
                )));
            }
            next.thinking_level = norm;
        }
        if let Some(ref preset) = req.preset {
            let norm = preset.trim().to_ascii_lowercase();
            let Some(new_rank) = preset_rank(&norm) else {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid preset '{norm}'; expected strict, request_review, proceed_in_sandbox, or auto."
                )));
            };
            let cur_rank = preset_rank(&next.preset).unwrap_or(1);
            if !tighten_only || new_rank <= cur_rank {
                next.preset = norm;
            }
        }
        if let Some(sandbox) = req.sandbox_enabled
            && (!tighten_only || sandbox)
        {
            next.sandbox_enabled = sandbox;
        }
        if let Some(ref file_access) = req.non_workspace_file_access {
            let norm = file_access.trim().to_ascii_lowercase();
            let Some(new_rank) = access_rank(&norm) else {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid non_workspace_file_access '{norm}'; expected deny, ask, or allow."
                )));
            };
            let cur_rank = access_rank(&next.non_workspace_file_access).unwrap_or(1);
            if !tighten_only || new_rank <= cur_rank {
                next.non_workspace_file_access = norm;
            }
        }
        if let Some(ref net_access) = req.internet_access {
            let norm = net_access.trim().to_ascii_lowercase();
            let Some(new_rank) = access_rank(&norm) else {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid internet_access '{norm}'; expected deny, ask, or allow."
                )));
            };
            let cur_rank = access_rank(&next.internet_access).unwrap_or(1);
            if !tighten_only || new_rank <= cur_rank {
                next.internet_access = norm;
            }
        }
        if let Some(notify) = req.notifications_enabled {
            next.notifications_enabled = notify;
        }
        if let Some(awake) = req.keep_awake {
            next.keep_awake = awake;
        }
        if let Some(ref allow) = req.command_allowlist {
            let validated = validate_settings_list(allow, "command_allowlist")?;
            if tighten_only {
                if !next.command_allowlist.is_empty() {
                    next.command_allowlist
                        .retain(|item| validated.contains(item));
                }
            } else {
                next.command_allowlist = validated;
            }
        }
        if let Some(ref deny) = req.command_denylist {
            let validated = validate_settings_list(deny, "command_denylist")?;
            if tighten_only {
                for item in validated {
                    if next.command_denylist.len() >= MAX_SETTINGS_LIST_ENTRIES {
                        break;
                    }
                    if !next.command_denylist.contains(&item) {
                        next.command_denylist.push(item);
                    }
                }
            } else {
                next.command_denylist = validated;
            }
        }
        if let Some(ref browser_allow) = req.browser_allowlist {
            let validated = validate_settings_list(browser_allow, "browser_allowlist")?;
            if tighten_only {
                if next.browser_allowlist.is_empty() {
                    if !validated.is_empty() {
                        next.browser_allowlist = validated;
                    }
                } else {
                    let narrowed: Vec<String> = validated
                        .into_iter()
                        .filter(|entry| {
                            normalize_allowlist_host(entry)
                                .is_some_and(|h| is_host_allowlisted(&h, &next.browser_allowlist))
                        })
                        .collect();
                    if !narrowed.is_empty() {
                        next.browser_allowlist = narrowed;
                    }
                }
            } else {
                next.browser_allowlist = validated;
            }
        }
        if let Some(ref provider) = req.default_thread_provider {
            next.default_thread_provider =
                validate_printable_field(provider, 64, "default_thread_provider")?;
        }
        if let Some(ref env_mode) = req.default_thread_env_mode {
            let norm = env_mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "worktree" | "local") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid default_thread_env_mode '{norm}'; expected worktree or local."
                )));
            }
            next.default_thread_env_mode = norm;
        }
        if let Some(ref delivery) = req.default_prompt_delivery {
            let norm = delivery.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "steer" | "queue") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid default_prompt_delivery '{norm}'; expected steer or queue."
                )));
            }
            next.default_prompt_delivery = norm;
        }
        if let Some(auto_ckpt) = req.auto_checkpoint_per_turn {
            next.auto_checkpoint_per_turn = auto_ckpt;
        }
        if let Some(ref base) = req.default_pr_base_branch {
            let clean = validate_printable_field(base, 96, "default_pr_base_branch")?;
            if clean.chars().any(char::is_whitespace) || clean.contains("..") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid default_pr_base_branch '{clean}'."
                )));
            }
            next.default_pr_base_branch = clean;
        }
        if let Some(port) = req.control_plane_port {
            if port == 0 {
                return Err(DaemonError::BadRequest(
                    "Invalid control_plane_port 0; expected 1..=65535.".to_owned(),
                ));
            }
            if !tighten_only {
                next.control_plane_port = port;
            }
        }
        if let Some(offset) = req.control_plane_port_offset {
            if offset > 1000 {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid control_plane_port_offset {offset}; expected 0..=1000."
                )));
            }
            if !tighten_only {
                next.control_plane_port_offset = offset;
            }
        }
        if let Some(blocked) = req.t3_untrusted_hooks_blocked
            && (!tighten_only || blocked)
        {
            next.t3_untrusted_hooks_blocked = blocked;
        }
        if let Some(req_approval) = req.require_approval_for_new_devices
            && (!tighten_only || req_approval)
        {
            next.require_approval_for_new_devices = req_approval;
        }
        if let Some(show_quota) = req.show_byo_quota_telemetry
            && !tighten_only
        {
            next.show_byo_quota_telemetry = show_quota;
        }
        if let Some(ref app) = req.roam_start_app {
            let norm = app.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "home" | "coding") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid roam_start_app '{app}'; expected home or coding."
                )));
            }
            next.roam_start_app = norm;
        }
        if let Some(ref mode) = req.roam_chat_mode_default {
            let norm = mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "auto" | "people" | "agent") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid roam_chat_mode_default '{mode}'; expected auto, people, or agent."
                )));
            }
            next.roam_chat_mode_default = norm;
        }
        if let Some(lvl) = req.roam_transcript_detail_level {
            if !(1..=4).contains(&lvl) {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid roam_transcript_detail_level {lvl}; expected 1..=4."
                )));
            }
            next.roam_transcript_detail_level = lvl;
        }
        if let Some(zoom) = req.roam_text_zoom_pct {
            if !(75..=175).contains(&zoom) {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid roam_text_zoom_pct {zoom}; expected 75..=175."
                )));
            }
            next.roam_text_zoom_pct = zoom;
        }
        if let Some(b) = req.roam_show_all_things {
            next.roam_show_all_things = b;
        }
        if let Some(b) = req.roam_place_inherit_default {
            next.roam_place_inherit_default = b;
        }
        if let Some(ref hosts) = req.roam_public_hosts
            && !tighten_only
        {
            let mut validated = Vec::with_capacity(hosts.len());
            for h in hosts {
                let norm = srx_policy::validate_public_host_entry(h)
                    .map_err(|e| DaemonError::BadRequest(e.to_string()))?;
                validated.push(norm);
            }
            next.roam_public_hosts = validated;
        }
        if let Some(b) = req.roam_a2a_enabled
            && (!tighten_only || !b)
        {
            next.roam_a2a_enabled = b;
        }
        if let Some(b) = req.roam_canvas_follow_enabled {
            next.roam_canvas_follow_enabled = b;
        }
        if let Some(b) = req.roam_widgets_sandbox_only
            && (!tighten_only || b)
        {
            next.roam_widgets_sandbox_only = b;
        }
        if let Some(ref target) = req.roam_backup_target {
            let norm = target.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "disabled" | "local_dir" | "relay_encrypted") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid roam_backup_target '{target}'; expected disabled, local_dir, or relay_encrypted."
                )));
            }
            if !tighten_only {
                next.roam_backup_target = norm;
            }
        }
        if let Some(b) = req.roam_onboarding_completed {
            next.roam_onboarding_completed = b;
        }
        if let Some(ref mode) = req.default_agent_mode {
            let Some(norm) = normalize_agent_mode(mode) else {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid default_agent_mode '{mode}'; expected Build, Plan, General, Explore, or Orchestrator."
                )));
            };
            next.default_agent_mode = norm.to_owned();
        }
        if let Some(pct) = req.compaction_buffer_pct {
            if !(5..=50).contains(&pct) {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid compaction_buffer_pct {pct}; expected 5..=50."
                )));
            }
            next.compaction_buffer_pct = pct;
        }
        if let Some(ref theme) = req.theme_slug {
            let norm = theme.trim().to_ascii_lowercase();
            if !is_valid_theme_slug(&norm) {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid theme_slug '{theme}'; expected 1..=64 ASCII [a-z0-9_-]."
                )));
            }
            next.theme_slug = norm;
        }
        if let Some(ref diff_mode) = req.diff_mode {
            let norm = diff_mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "unified" | "split") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid diff_mode '{norm}'; expected unified or split."
                )));
            }
            next.diff_mode = norm;
        }
        if let Some(show) = req.show_thinking {
            next.show_thinking = show;
        }
        if let Some(ref keymap) = req.keymap_mode {
            let norm = keymap.trim().to_ascii_lowercase();
            if !matches!(
                norm.as_str(),
                "cua" | "vim" | "helix" | "sublime" | "vscode"
            ) {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid keymap_mode '{norm}'; expected cua, vim, helix, sublime, or vscode."
                )));
            }
            next.keymap_mode = norm;
        }
        if let Some(two_phase) = req.two_phase_revert
            && (!tighten_only || two_phase)
        {
            next.two_phase_revert = two_phase;
        }
        if let Some(voice_gate) = req.voice_safety_gate
            && (!tighten_only || voice_gate)
        {
            next.voice_safety_gate = voice_gate;
        }
        if let Some(ref work_mode) = req.work_mode {
            let norm = work_mode.trim().to_ascii_lowercase();
            if !matches!(norm.as_str(), "software_engineering" | "knowledge_work") {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid work_mode '{norm}'; expected software_engineering or knowledge_work."
                )));
            }
            next.work_mode = norm;
        }
        if let Some(muted) = req.browser_tab_muted {
            next.browser_tab_muted = muted;
        }

        save_persisted_settings(&self.config.state_dir, &next)?;
        {
            let mut guard = self
                .ag_settings
                .lock()
                .map_err(|_| DaemonError::Store("ag_settings lock poisoned".to_owned()))?;
            *guard = next.clone();
        }
        self.append_ag_audit(
            "srxd:settings",
            "settings_updated",
            &serde_json::json!({
                "preset": next.preset,
                "sandbox_enabled": next.sandbox_enabled,
                "project_scoped": req.project_scoped,
                "trusted_workspace": req.trusted_workspace,
            })
            .to_string(),
        );
        Ok(next)
    }

    /// Handles `CMD_SUBAGENT_LIST` (`0x0070`).
    pub fn handle_subagent_list(&self) -> Result<Vec<SubagentDto>, DaemonError> {
        let guard = self
            .subagents
            .lock()
            .map_err(|_| DaemonError::Store("subagents lock poisoned".to_owned()))?;
        Ok(guard.iter().map(|e| e.dto.clone()).collect())
    }

    /// Handles `CMD_SUBAGENT_SPAWN` (`0x0071`), enforcing cap 16 and secret redaction.
    pub fn handle_subagent_spawn(
        &self,
        req: &SubagentSpawnReq,
    ) -> Result<SubagentDto, DaemonError> {
        if req
            .type_name
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
            || req
                .role
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
            || has_unsafe_multiline_char(&req.prompt)
        {
            return Err(DaemonError::BadRequest(
                "Subagent type_name, role, and prompt must not contain control or invisible characters."
                    .to_owned(),
            ));
        }
        let type_name = req.type_name.trim();
        let role = req.role.trim();
        let prompt = req.prompt.trim();
        if type_name.is_empty()
            || role.is_empty()
            || prompt.is_empty()
            || type_name.len() > 64
            || role.len() > 96
            || prompt.len() > 8192
            || type_name.starts_with('-')
            || type_name.contains('/')
            || type_name.contains('\\')
            || type_name.contains("..")
            || type_name.chars().any(char::is_whitespace)
        {
            return Err(DaemonError::BadRequest(
                "Subagent type_name, role, and prompt must be non-empty and bounded.".to_owned(),
            ));
        }
        let workspace_mode = match req.workspace_mode.as_deref() {
            None | Some("inherit") => "inherit",
            Some("share") => "share",
            Some("branch") => "branch",
            Some(other) => {
                return Err(DaemonError::BadRequest(format!(
                    "Invalid workspace_mode '{other}'; expected inherit, share, or branch."
                )));
            }
        };
        let (clean_prompt, _) = LinearSecretMatcher::new().redact(prompt);
        // A v7 UUID starts with the time in milliseconds, so a short prefix is not unique.
        let conversation_id = format!("sa-{}", uuid::Uuid::now_v7().simple());
        let created_ns = SystemClock.now_ns();
        let dto = SubagentDto {
            conversation_id: conversation_id.clone(),
            type_name: type_name.to_owned(),
            role: role.to_owned(),
            state: "running".to_owned(),
            workspace_mode: workspace_mode.to_owned(),
            inbox_len: 1,
            created_ns,
        };
        {
            let mut guard = self
                .subagents
                .lock()
                .map_err(|_| DaemonError::Store("subagents lock poisoned".to_owned()))?;
            if guard.len() >= MAX_ACTIVE_SUBAGENTS {
                return Err(DaemonError::BadRequest(format!(
                    "Active subagent cap reached ({MAX_ACTIVE_SUBAGENTS})."
                )));
            }
            guard.push(SubagentEntry {
                dto: dto.clone(),
                inbox: vec![clean_prompt],
            });
        }
        self.append_ag_audit(
            "srxd:subagent",
            "subagent_spawned",
            &serde_json::json!({
                "conversation_id": conversation_id,
                "type_name": type_name,
                "workspace_mode": workspace_mode,
            })
            .to_string(),
        );
        Ok(dto)
    }

    /// Handles `CMD_SUBAGENT_MESSAGE` (`0x0072`), enforcing cap 64 inbox and secret redaction.
    pub fn handle_subagent_message(
        &self,
        req: &SubagentMessageReq,
    ) -> Result<SubagentMessageResp, DaemonError> {
        let cid = validate_subagent_conversation_id(&req.conversation_id)?;
        let msg = req.message.trim();
        if msg.is_empty() || msg.len() > 8192 || has_unsafe_multiline_char(&req.message) {
            return Err(DaemonError::BadRequest(
                "Subagent message must be 1..=8192 printable bytes.".to_owned(),
            ));
        }
        let (clean_msg, _) = LinearSecretMatcher::new().redact(msg);
        let inbox_len = {
            let mut guard = self
                .subagents
                .lock()
                .map_err(|_| DaemonError::Store("subagents lock poisoned".to_owned()))?;
            let Some(entry) = guard.iter_mut().find(|e| e.dto.conversation_id == cid) else {
                return Err(DaemonError::BadRequest(format!(
                    "Subagent '{cid}' not found."
                )));
            };
            if entry.inbox.len() >= MAX_SUBAGENT_INBOX {
                return Err(DaemonError::BadRequest(format!(
                    "Subagent inbox cap reached ({MAX_SUBAGENT_INBOX})."
                )));
            }
            entry.inbox.push(clean_msg);
            let len = u32::try_from(entry.inbox.len()).unwrap_or(u32::MAX);
            entry.dto.inbox_len = len;
            len
        };
        self.append_ag_audit(
            "srxd:subagent",
            "subagent_messaged",
            &serde_json::json!({
                "conversation_id": cid,
                "inbox_len": inbox_len,
            })
            .to_string(),
        );
        Ok(SubagentMessageResp {
            conversation_id: cid,
            inbox_len,
        })
    }

    /// Handles `CMD_SUBAGENT_KILL` (`0x0073`).
    pub fn handle_subagent_kill(
        &self,
        req: &SubagentKillReq,
    ) -> Result<SubagentKillResp, DaemonError> {
        if req.kill_all && req.conversation_id.is_some() {
            return Err(DaemonError::BadRequest(
                "Set either conversation_id or kill_all=true, not both.".to_owned(),
            ));
        }
        let validated_cid = match req.conversation_id.as_deref() {
            Some(cid_raw) => Some(validate_subagent_conversation_id(cid_raw)?),
            None => None,
        };
        let killed_count = {
            let mut guard = self
                .subagents
                .lock()
                .map_err(|_| DaemonError::Store("subagents lock poisoned".to_owned()))?;
            if req.kill_all {
                let n = guard.len();
                guard.clear();
                u32::try_from(n).unwrap_or(u32::MAX)
            } else if let Some(cid) = validated_cid.as_deref() {
                let before = guard.len();
                guard.retain(|e| e.dto.conversation_id != cid);
                u32::try_from(before.saturating_sub(guard.len())).unwrap_or(u32::MAX)
            } else {
                return Err(DaemonError::BadRequest(
                    "Set conversation_id or kill_all=true.".to_owned(),
                ));
            }
        };
        self.append_ag_audit(
            "srxd:subagent",
            "subagent_killed",
            &serde_json::json!({ "killed_count": killed_count }).to_string(),
        );
        Ok(SubagentKillResp { killed_count })
    }

    /// Handles `CMD_LEARN_DRAFT` (`0x0074`), scrubbing secrets and pinning SHA-256.
    pub fn handle_learn_draft(&self, req: &LearnDraftReq) -> Result<LearnDraftResp, DaemonError> {
        let (norm_kind, target_rel_path) = validate_learn_target(&req.kind, &req.slug)?;
        if req
            .title
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
            || has_unsafe_multiline_char(&req.body)
        {
            return Err(DaemonError::BadRequest(
                "Learn title and body must not contain control or invisible characters.".to_owned(),
            ));
        }
        let raw_title = req.title.trim();
        let raw_body = req.body.trim();
        if raw_title.is_empty()
            || raw_body.is_empty()
            || raw_title.len() > 160
            || raw_body.len() > MAX_LEARN_MARKDOWN_BYTES
        {
            return Err(DaemonError::BadRequest(
                "Learn title and body must be non-empty and bounded.".to_owned(),
            ));
        }
        let matcher = LinearSecretMatcher::new();
        let (clean_title, t_hits) = matcher.redact(raw_title);
        let (clean_body, b_hits) = matcher.redact(raw_body);
        let markdown = format!("# {clean_title}\n\n{clean_body}\n");
        if markdown.len() > MAX_LEARN_MARKDOWN_BYTES {
            return Err(DaemonError::BadRequest(format!(
                "Learn draft exceeds {MAX_LEARN_MARKDOWN_BYTES} bytes."
            )));
        }
        let content_sha256_hex = sha256_hex_lower(markdown.as_bytes());
        let redaction_count = t_hits.saturating_add(b_hits);
        Ok(LearnDraftResp {
            kind: norm_kind.to_owned(),
            slug: req.slug.trim().to_owned(),
            target_rel_path,
            markdown,
            content_sha256_hex,
            redaction_count,
        })
    }

    /// Handles `CMD_LEARN_APPLY` (`0x0075`), failing closed on digest mismatch, secrets, or symlinks.
    pub fn handle_learn_apply(&self, req: &LearnApplyReq) -> Result<LearnApplyResp, DaemonError> {
        let (norm_kind, target_rel_path) = validate_learn_target(&req.kind, &req.slug)?;
        if req.markdown.is_empty()
            || req.markdown.len() > MAX_LEARN_MARKDOWN_BYTES
            || has_unsafe_multiline_char(&req.markdown)
        {
            return Err(DaemonError::BadRequest(format!(
                "Learn markdown must be 1..={MAX_LEARN_MARKDOWN_BYTES} printable bytes."
            )));
        }
        if req
            .confirmed_sha256_hex
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
        {
            return Err(DaemonError::BadRequest(
                "confirmed_sha256_hex must not contain control or invisible characters.".to_owned(),
            ));
        }
        let confirmed_hex = req.confirmed_sha256_hex.trim();
        if confirmed_hex.len() != 64 || !confirmed_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DaemonError::BadRequest(
                "confirmed_sha256_hex must be a 64-character hex SHA-256 digest.".to_owned(),
            ));
        }
        let (_, secret_hits) = LinearSecretMatcher::new().redact(&req.markdown);
        if secret_hits > 0 {
            return Err(DaemonError::Policy(
                "Learn apply rejected: markdown contains unredacted secrets.".to_owned(),
            ));
        }
        let actual_sha = sha256_hex_lower(req.markdown.as_bytes());
        if actual_sha != confirmed_hex.to_ascii_lowercase() {
            return Err(DaemonError::Policy(
                "Learn apply rejected: confirmed_sha256_hex does not match markdown digest."
                    .to_owned(),
            ));
        }
        let ws = &self.config.workspace_root;
        let mut cursor = ws.clone();
        for comp in Path::new(&target_rel_path).components() {
            let Component::Normal(seg) = comp else {
                return Err(DaemonError::Policy("Invalid learn target path.".to_owned()));
            };
            cursor.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cursor)
                && meta.file_type().is_symlink()
            {
                return Err(DaemonError::Policy(format!(
                    "Learn apply refused symlink path: {}",
                    cursor.display()
                )));
            }
        }
        if let Some(parent) = cursor.parent() {
            fs::create_dir_all(parent).map_err(|e| DaemonError::Io(e.to_string()))?;
        }
        write_atomic_nofollow(&cursor, req.markdown.as_bytes())?;
        let bytes_written = u64::try_from(req.markdown.len()).unwrap_or(u64::MAX);
        self.append_ag_audit(
            "srxd:learn",
            "learn_applied",
            &serde_json::json!({
                "kind": norm_kind,
                "target_rel_path": target_rel_path,
                "sha256": actual_sha,
            })
            .to_string(),
        );
        Ok(LearnApplyResp {
            target_rel_path,
            bytes_written,
            content_sha256_hex: actual_sha,
        })
    }

    /// Handles `CMD_SESSION_FORK` (`0x006F`) in the same folder or an isolated CoW worktree.
    pub fn handle_session_fork(
        &self,
        req: &SessionForkReq,
    ) -> Result<SessionForkResp, DaemonError> {
        let parent_raw = req.session_id.trim();
        if parent_raw.is_empty() {
            return Err(DaemonError::BadRequest(
                "session_id must be non-empty.".to_owned(),
            ));
        }
        let parent_sid_opt = if let Ok(parsed) = uuid::Uuid::parse_str(parent_raw) {
            let db = self
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            if db
                .get_chat_session(*parsed.as_bytes())
                .map_err(|e| DaemonError::Store(e.to_string()))?
                .is_none()
            {
                return Err(DaemonError::BadRequest(format!(
                    "session not found: {parent_raw}"
                )));
            }
            Some(parent_raw.to_owned())
        } else {
            None
        };
        let mut created_wt_id: Option<String> = None;
        let (workspace_path, worktree_slug) = if req.isolated_worktree {
            let temp_id = uuid::Uuid::now_v7().to_string();
            let slug = req
                .worktree_slug
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| format!("fork-{}", &temp_id[..8]));
            let wt = self.orch.worktree_create(&WorktreeCreateReq {
                slug: slug.clone(),
                branch: Some(format!("fork/{slug}")),
                base_ref: None,
                cow_seed: true,
            })?;
            created_wt_id = Some(wt.id);
            (wt.path, Some(wt.slug))
        } else {
            (
                self.config.workspace_root.to_string_lossy().into_owned(),
                None,
            )
        };
        let created = match self.handle_chat_session_create(&srx_proto::ChatSessionCreateReq {
            repo_id: Some(workspace_path.clone()),
            title: if parent_sid_opt.is_none() {
                Some(format!("Fork of {parent_raw}"))
            } else {
                None
            },
            agent_mode: None,
            parent_session_id: parent_sid_opt,
            worktree_id: created_wt_id.clone(),
        }) {
            Ok(rec) => rec,
            Err(err) => {
                if let Some(wt_id) = created_wt_id {
                    let _ = self.orch.worktree_remove(&srx_proto::WorktreeRemoveReq {
                        id: wt_id,
                        force: true,
                    });
                }
                return Err(err);
            }
        };
        let new_session_id = created.session_id;
        self.append_ag_audit(
            "srxd:fork",
            "session_forked",
            &serde_json::json!({
                "parent_session_id": parent_raw,
                "new_session_id": new_session_id,
                "turn_index": req.turn_index,
                "isolated_worktree": req.isolated_worktree,
                "worktree_slug": worktree_slug,
            })
            .to_string(),
        );
        Ok(SessionForkResp {
            new_session_id,
            parent_session_id: parent_raw.to_owned(),
            turn_index: req.turn_index,
            workspace_path,
            worktree_slug,
        })
    }
}

#[derive(Default)]
struct CustomizationSeen {
    rules: BTreeSet<String>,
    skills: BTreeSet<String>,
    plugins: BTreeSet<String>,
    hooks: BTreeSet<String>,
    mcp_servers: BTreeSet<String>,
    sidecars: BTreeSet<String>,
}

fn push_unique_entry(
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
    entry: CustomizationEntryDto,
) {
    let key = fs::canonicalize(&entry.path)
        .unwrap_or_else(|_| PathBuf::from(&entry.path))
        .to_string_lossy()
        .into_owned();
    if seen.insert(key) {
        out.push(entry);
    }
}

fn parse_rule_trigger(path: &Path) -> String {
    let Some(buf) = read_regular_text_bounded(path, 4096) else {
        return "model_decision".to_owned();
    };
    let trimmed = buf.trim_start();
    let Some(rest) = trimmed.strip_prefix("---") else {
        return "model_decision".to_owned();
    };
    for line in rest.lines() {
        let l = line.trim();
        if l == "---" {
            break;
        }
        if let Some(val) = l.strip_prefix("trigger:") {
            let norm = val
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_ascii_lowercase();
            if matches!(
                norm.as_str(),
                "always_on" | "model_decision" | "glob" | "manual"
            ) {
                return norm;
            }
        }
    }
    "model_decision".to_owned()
}

fn resolve_non_symlink_descendant(base_dir: &Path, rel: &Path) -> Option<PathBuf> {
    if rel.as_os_str().is_empty() || rel.is_absolute() || !has_no_parent_traversal(rel) {
        return None;
    }
    let mut cursor = base_dir.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                cursor.push(seg);
                let meta = fs::symlink_metadata(&cursor).ok()?;
                if meta.file_type().is_symlink() {
                    return None;
                }
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(cursor)
}

fn scan_declared_json_manifest(
    manifest_path: &Path,
    base_dir: &Path,
    scope: &str,
    default_trigger: Option<&str>,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
) {
    let Some(raw) = read_regular_text_bounded(manifest_path, MAX_CUSTOMIZATION_MANIFEST_BYTES)
    else {
        return;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return;
    };
    let entries = val
        .as_array()
        .or_else(|| val.get("entries").and_then(serde_json::Value::as_array))
        .or_else(|| val.get("paths").and_then(serde_json::Value::as_array));
    let Some(items) = entries else {
        return;
    };
    for item in items.iter().take(128) {
        let Some(rel) = item
            .as_str()
            .or_else(|| item.get("path").and_then(serde_json::Value::as_str))
        else {
            continue;
        };
        let Some(resolved) = resolve_non_symlink_descendant(base_dir, Path::new(rel)) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                resolved
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("declared")
                    .to_owned()
            });
        let enabled = item
            .get("enabled")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);
        let trigger = if default_trigger == Some("model_decision")
            && resolved.extension().and_then(|s| s.to_str()) == Some("md")
        {
            Some(parse_rule_trigger(&resolved))
        } else {
            default_trigger.map(str::to_owned)
        };
        push_unique_entry(
            seen,
            out,
            CustomizationEntryDto {
                name,
                path: resolved.to_string_lossy().into_owned(),
                scope: scope.to_owned(),
                trigger,
                enabled,
            },
        );
    }
}

fn parse_hook_events(path: &Path) -> Vec<String> {
    let Some(raw) = read_regular_text_bounded(path, MAX_CUSTOMIZATION_MANIFEST_BYTES) else {
        return Vec::new();
    };
    let mut events = BTreeSet::new();
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
    if ext == "json"
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        if let Some(obj) = val.get("hooks").and_then(serde_json::Value::as_object) {
            for k in obj.keys().take(32) {
                let norm = k.trim();
                if !norm.is_empty() && norm.len() <= 64 {
                    events.insert(norm.to_owned());
                }
            }
        } else if let Some(obj) = val.as_object() {
            for k in obj.keys().take(32) {
                let norm = k.trim();
                if !norm.is_empty() && norm.len() <= 64 && norm != "version" {
                    events.insert(norm.to_owned());
                }
            }
        }
    } else {
        for line in raw.lines().take(256) {
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("event:")
                .or_else(|| trimmed.strip_prefix("trigger:"))
            {
                let norm = rest.trim().trim_matches('"').trim_matches('\'');
                if !norm.is_empty() && norm.len() <= 64 {
                    events.insert(norm.to_owned());
                }
            } else if let Some(key) = trimmed.strip_suffix(':')
                && matches!(
                    key.trim(),
                    "PreToolUse"
                        | "PostToolUse"
                        | "SessionStart"
                        | "SessionEnd"
                        | "Stop"
                        | "UserPromptSubmit"
                        | "PreCompact"
                )
            {
                events.insert(key.trim().to_owned());
            }
        }
    }
    events.into_iter().collect()
}

fn scan_hooks_file(
    path: &Path,
    hooks_name: &str,
    scope: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    let events = parse_hook_events(path);
    if events.is_empty() {
        push_unique_entry(
            seen,
            out,
            CustomizationEntryDto {
                name: hooks_name.to_owned(),
                path: path.to_string_lossy().into_owned(),
                scope: scope.to_owned(),
                trigger: None,
                enabled: true,
            },
        );
        return;
    }
    let canonical = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned();
    for ev in events {
        let dedup_key = format!("{canonical}#{ev}");
        if seen.insert(dedup_key) {
            out.push(CustomizationEntryDto {
                name: format!("{hooks_name}:{ev}"),
                path: path.to_string_lossy().into_owned(),
                scope: scope.to_owned(),
                trigger: Some(ev),
                enabled: true,
            });
        }
    }
}

fn scan_sidecars_dir(
    dir: &Path,
    scope: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
) {
    if !is_regular_non_symlink_dir(dir) || !has_no_parent_traversal(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(128) {
        let p = entry.path();
        if is_regular_non_symlink_file(&p) {
            let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(ext, "toml" | "yaml" | "json") {
                let name = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sidecar")
                    .to_owned();
                push_unique_entry(
                    seen,
                    out,
                    CustomizationEntryDto {
                        name,
                        path: p.to_string_lossy().into_owned(),
                        scope: scope.to_owned(),
                        trigger: None,
                        enabled: true,
                    },
                );
            }
        } else if is_regular_non_symlink_dir(&p) {
            for manifest_name in ["sidecar.yaml", "sidecar.json", "sidecar.toml"] {
                let candidate = p.join(manifest_name);
                if is_regular_non_symlink_file(&candidate) {
                    let name = p
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("sidecar")
                        .to_owned();
                    push_unique_entry(
                        seen,
                        out,
                        CustomizationEntryDto {
                            name,
                            path: candidate.to_string_lossy().into_owned(),
                            scope: scope.to_owned(),
                            trigger: None,
                            enabled: true,
                        },
                    );
                    break;
                }
            }
        }
    }
}

fn scan_customizations_in_root(
    root: &Path,
    scope: &str,
    out: &mut CustomizationListResp,
    seen: &mut CustomizationSeen,
) {
    if !is_regular_non_symlink_dir(root) {
        return;
    }
    for rule_name in ["AGENTS.md", "GEMINI.md"] {
        let p = root.join(rule_name);
        if is_regular_non_symlink_file(&p) {
            push_unique_entry(
                &mut seen.rules,
                &mut out.rules,
                CustomizationEntryDto {
                    name: rule_name.to_owned(),
                    path: p.to_string_lossy().into_owned(),
                    scope: scope.to_owned(),
                    trigger: Some("always_on".to_owned()),
                    enabled: true,
                },
            );
        }
    }
    let config_dirs: Vec<PathBuf> =
        if root.ends_with("config") || root.file_name().and_then(|n| n.to_str()) == Some(".srx") {
            vec![root.to_path_buf()]
        } else {
            vec![
                root.join(".agents"),
                root.join(".agent"),
                root.join("_agents"),
                root.join("_agent"),
            ]
        };
    for agents_dir in config_dirs {
        if !is_regular_non_symlink_dir(&agents_dir) {
            continue;
        }
        scan_md_dir(
            &agents_dir.join("rules"),
            scope,
            &mut seen.rules,
            &mut out.rules,
        );
        scan_skill_dir(
            &agents_dir.join("skills"),
            scope,
            &mut seen.skills,
            &mut out.skills,
        );
        scan_plugin_dir(
            &agents_dir.join("plugins"),
            scope,
            &mut seen.plugins,
            &mut out.plugins,
        );
        scan_sidecars_dir(
            &agents_dir.join("sidecars"),
            scope,
            &mut seen.sidecars,
            &mut out.sidecars,
        );
        scan_declared_json_manifest(
            &agents_dir.join("rules.json"),
            root,
            scope,
            Some("model_decision"),
            &mut seen.rules,
            &mut out.rules,
        );
        scan_declared_json_manifest(
            &agents_dir.join("skills.json"),
            root,
            scope,
            Some("on_demand"),
            &mut seen.skills,
            &mut out.skills,
        );
        scan_declared_json_manifest(
            &agents_dir.join("plugins.json"),
            root,
            scope,
            None,
            &mut seen.plugins,
            &mut out.plugins,
        );
        for hooks_name in ["hooks.yaml", "hooks.json"] {
            let p = agents_dir.join(hooks_name);
            scan_hooks_file(&p, hooks_name, scope, &mut seen.hooks, &mut out.hooks);
        }
        let mcp_cfg = agents_dir.join("mcp_config.json");
        if is_regular_non_symlink_file(&mcp_cfg) {
            push_unique_entry(
                &mut seen.mcp_servers,
                &mut out.mcp_servers,
                CustomizationEntryDto {
                    name: "mcp_config.json".to_owned(),
                    path: mcp_cfg.to_string_lossy().into_owned(),
                    scope: scope.to_owned(),
                    trigger: None,
                    enabled: true,
                },
            );
        }
    }
}

fn has_no_parent_traversal(path: &Path) -> bool {
    !path.components().any(|c| matches!(c, Component::ParentDir))
}

fn scan_md_dir(
    dir: &Path,
    scope: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
) {
    if !is_regular_non_symlink_dir(dir) || !has_no_parent_traversal(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(128) {
        let p = entry.path();
        if is_regular_non_symlink_file(&p) && p.extension().and_then(|s| s.to_str()) == Some("md") {
            let name = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("rule")
                .to_owned();
            let trigger = parse_rule_trigger(&p);
            push_unique_entry(
                seen,
                out,
                CustomizationEntryDto {
                    name,
                    path: p.to_string_lossy().into_owned(),
                    scope: scope.to_owned(),
                    trigger: Some(trigger),
                    enabled: true,
                },
            );
        }
    }
}

fn scan_skill_dir(
    dir: &Path,
    scope: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
) {
    if !is_regular_non_symlink_dir(dir) || !has_no_parent_traversal(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(128) {
        let p = entry.path();
        let skill_md = p.join("SKILL.md");
        if is_regular_non_symlink_dir(&p) && is_regular_non_symlink_file(&skill_md) {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("skill")
                .to_owned();
            push_unique_entry(
                seen,
                out,
                CustomizationEntryDto {
                    name,
                    path: skill_md.to_string_lossy().into_owned(),
                    scope: scope.to_owned(),
                    trigger: Some("on_demand".to_owned()),
                    enabled: true,
                },
            );
        }
    }
}

fn scan_plugin_dir(
    dir: &Path,
    scope: &str,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CustomizationEntryDto>,
) {
    if !is_regular_non_symlink_dir(dir) || !has_no_parent_traversal(dir) {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten().take(128) {
        let p = entry.path();
        let manifest = p.join("plugin.json");
        if is_regular_non_symlink_dir(&p) && is_regular_non_symlink_file(&manifest) {
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("plugin")
                .to_owned();
            push_unique_entry(
                seen,
                out,
                CustomizationEntryDto {
                    name,
                    path: manifest.to_string_lossy().into_owned(),
                    scope: scope.to_owned(),
                    trigger: None,
                    enabled: true,
                },
            );
        }
    }
}

/// Evaluates whether `rec` is due at Unix epoch second `now_secs`.
///
/// Cron fields match in the host local zone (`/etc/localtime`), like standard
/// Vixie and POSIX cron. `@once:` timers ignore the zone, because they fire after
/// an elapsed delay, not at a wall-clock time. Stored `*_ns` timestamps stay UTC.
pub fn is_schedule_due(rec: &LocalAutomationRecord, now_secs: u64) -> bool {
    let now_off = srx_sys::timezone::local_offset_secs_at(now_secs as i64);
    let last_off = match rec.last_run_ns {
        Some(ns) => srx_sys::timezone::local_offset_secs_at(ns.max(0) / 1_000_000_000),
        None => now_off,
    };
    is_schedule_due_at(rec, now_secs, now_off, last_off)
}

/// Core due-evaluation with explicit UTC offsets, so tests and callers inject the
/// zone instead of reading `/etc/localtime`.
///
/// `now_tz_offset_secs` is the local offset at `now_secs`. `last_tz_offset_secs`
/// is the local offset at `rec.last_run_ns`. Pass `0, 0` to match in UTC.
pub fn is_schedule_due_at(
    rec: &LocalAutomationRecord,
    now_secs: u64,
    now_tz_offset_secs: i64,
    last_tz_offset_secs: i64,
) -> bool {
    if !rec.enabled {
        return false;
    }
    if let Some(delay_raw) = rec.cron_expr.strip_prefix("@once:") {
        if rec.last_run_ns.is_some() {
            return false;
        }
        let Ok(delay_secs) = delay_raw.parse::<u64>() else {
            return false;
        };
        let created_secs = u64::try_from(rec.created_ns.max(0) / 1_000_000_000).unwrap_or(0);
        return now_secs >= created_secs.saturating_add(delay_secs);
    }
    let local = (now_secs as i64).saturating_add(now_tz_offset_secs);
    // Avoid firing twice in the same local calendar minute. At the autumn
    // daylight-saving change the repeated hour maps to the same local minute as
    // the first pass, so a fixed-time daily job fires once, not twice.
    let now_min = local.div_euclid(60);
    if let Some(last_ns) = rec.last_run_ns {
        let last_secs = last_ns.max(0) / 1_000_000_000;
        let last_local = last_secs.saturating_add(last_tz_offset_secs);
        if last_local.div_euclid(60) == now_min {
            return false;
        }
    }
    let fields: Vec<&str> = rec.cron_expr.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    let minute = local.div_euclid(60).rem_euclid(60) as u32;
    let hour = local.div_euclid(3600).rem_euclid(24) as u32;
    let days = local.div_euclid(86_400);
    let (_year, month, dom) = civil_from_days(days);
    // 1970-01-01 was Thursday (4); cron dow: 0 or 7 = Sunday.
    let dow = ((days + 4).rem_euclid(7)) as u32;
    let dom_ok = cron_field_matches(fields[2], dom, 1, 31);
    let dow_ok = cron_field_matches(fields[4], dow, 0, 7)
        || (dow == 0 && cron_field_matches(fields[4], 7, 0, 7));
    // Standard (Vixie/POSIX) cron: when both day fields are restricted, either one may match.
    let day_ok = if fields[2].starts_with('*') || fields[4].starts_with('*') {
        dom_ok && dow_ok
    } else {
        dom_ok || dow_ok
    };
    cron_field_matches(fields[0], minute, 0, 59)
        && cron_field_matches(fields[1], hour, 0, 23)
        && cron_field_matches(fields[3], month, 1, 12)
        && day_ok
}

/// Howard Hinnant's civil-from-days conversion (days since 1970-01-01 -> `(year, month, day)`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn cron_field_matches(field: &str, value: u32, lo: u32, hi: u32) -> bool {
    for part in field.split(',') {
        let (range_part, step) = match part.split_once('/') {
            Some((r, s)) => match s.parse::<u32>() {
                Ok(n) if n > 0 => (r, n),
                _ => return false,
            },
            None => (part, 1),
        };
        let (start, end) = if range_part == "*" {
            (lo, hi)
        } else if let Some((a_raw, b_raw)) = range_part.split_once('-') {
            match (a_raw.parse::<u32>(), b_raw.parse::<u32>()) {
                (Ok(a), Ok(b)) if a <= b => (a, b),
                _ => return false,
            }
        } else {
            match range_part.parse::<u32>() {
                Ok(n) => (n, n),
                Err(_) => return false,
            }
        };
        if value >= start && value <= end && (value - start).is_multiple_of(step) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaemonConfig;

    #[test]
    fn cron_and_oneshot_validation() {
        assert_eq!(
            validate_cron_or_oneshot_expr("*/5 * * * *").ok().as_deref(),
            Some("*/5 * * * *")
        );
        assert_eq!(
            validate_cron_or_oneshot_expr("@once:120").ok().as_deref(),
            Some("@once:120")
        );
        assert!(validate_cron_or_oneshot_expr("0 0 1 1").is_err());
        assert!(validate_cron_or_oneshot_expr("@once:0").is_err());
        assert!(validate_cron_or_oneshot_expr("99 * * * *").is_err());
    }

    #[test]
    fn vault_domain_guard_blocks_subdomains() {
        assert_eq!(
            is_vault_url_blocked("https://my.1password.com/signin").ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_url_blocked("https://vault.bitwarden.com/#/lock").ok(),
            Some(true)
        );
        assert_eq!(
            is_vault_url_blocked("https://example.com/1password.com").ok(),
            Some(false)
        );
        assert_eq!(
            is_vault_url_blocked("https://not1password.com").ok(),
            Some(false)
        );
        assert!(is_vault_url_blocked("no-scheme").is_err());
    }

    #[test]
    fn daemon_schedule_crud_usage_and_vault_denial() -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-ag-test-{}", uuid::Uuid::now_v7()));
        let state_dir = base.join("state");
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(&ws_dir)?;
        std::fs::create_dir_all(ws_dir.join(".agents/skills/demo"))?;
        std::fs::write(ws_dir.join("AGENTS.md"), "# Rules\n")?;
        std::fs::write(ws_dir.join(".agents/skills/demo/SKILL.md"), "# Demo\n")?;

        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir.clone()))?;

        let created = runtime.handle_schedule_create(&ScheduleCreateReq {
            repo_root: ws_dir.to_string_lossy().into_owned(),
            cron_expr: Some("*/15 * * * *".to_owned()),
            one_shot_delay_secs: None,
            prompt_text: "Check build health".to_owned(),
            autonomy_mode: Some(0),
            egress_tier: Some(0),
            enabled: true,
        })?;
        assert!(created.enabled);
        assert_eq!(runtime.handle_schedule_list()?.len(), 1);

        let toggled = runtime.handle_schedule_toggle(&ScheduleToggleReq {
            automation_id: created.automation_id.clone(),
            enabled: false,
        })?;
        assert!(!toggled.enabled);

        let ran = runtime.handle_schedule_run_now(&ScheduleIdReq {
            automation_id: created.automation_id.clone(),
        })?;
        assert!(ran.last_run_ns.is_some());

        let usage = runtime.handle_usage_summary()?;
        assert_eq!(usage.circuit_breaker_state, "closed");
        assert_eq!(usage.task_usd_cap_micros, 5_000_000);
        assert_eq!(usage.campaign_usd_cap_micros, 50_000_000);

        // Exceeding task USD cap flips live breaker status to "open"; operator_reset closes it.
        {
            use srx_kernel::{BreakerKind, BreakerLedger, CampaignId, MicroUsd, TaskId};
            let camp = CampaignId(uuid::Uuid::now_v7());
            let task = TaskId(uuid::Uuid::now_v7());
            let audit = runtime
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit_db lock poisoned".to_owned()))?;
            let _ = audit.record_spend(camp, task, MicroUsd(6_000_000), SystemClock.now_ns())?;
            drop(audit);
            assert_eq!(
                runtime.handle_usage_summary()?.circuit_breaker_state,
                "open"
            );
            let audit = runtime
                .audit_db
                .lock()
                .map_err(|_| DaemonError::Store("audit_db lock poisoned".to_owned()))?;
            let _ = audit.operator_reset(
                &task.0.to_string(),
                BreakerKind::TaskUsdCap,
                "test-operator",
                "reset after cap test",
                SystemClock.now_ns(),
            )?;
        }
        assert_eq!(
            runtime.handle_usage_summary()?.circuit_breaker_state,
            "closed"
        );

        let custom = runtime.handle_customization_list()?;
        assert!(custom.rules.iter().any(|r| r.name == "AGENTS.md"));
        assert!(custom.skills.iter().any(|s| s.name == "demo"));

        let nav_err = runtime.handle_browser_navigate(&BrowserNavigateReq {
            profile: "default".to_owned(),
            url: "https://passwords.google.com/".to_owned(),
            elements: Vec::new(),
        });
        assert!(matches!(nav_err, Err(DaemonError::Policy(_))));

        let forked = runtime.handle_session_fork(&SessionForkReq {
            session_id: "sess-1".to_owned(),
            turn_index: Some(2),
            isolated_worktree: false,
            worktree_slug: None,
        })?;
        assert_eq!(forked.parent_session_id, "sess-1");
        assert_eq!(forked.turn_index, Some(2));
        let fetched = runtime.handle_chat_session_get(&srx_proto::ChatSessionIdReq {
            session_id: forked.new_session_id.clone(),
        })?;
        assert_eq!(fetched.session.session_id, forked.new_session_id);

        // Real UUID parent session is persisted and linked.
        let parent = runtime.handle_chat_session_create(&srx_proto::ChatSessionCreateReq {
            repo_id: Some(runtime.config.workspace_root.to_string_lossy().into_owned()),
            title: Some("Original".to_owned()),
            agent_mode: Some("Build".to_owned()),
            parent_session_id: None,
            worktree_id: None,
        })?;
        let uuid_fork = runtime.handle_session_fork(&SessionForkReq {
            session_id: parent.session_id.clone(),
            turn_index: None,
            isolated_worktree: false,
            worktree_slug: None,
        })?;
        let uuid_detail = runtime.handle_chat_session_get(&srx_proto::ChatSessionIdReq {
            session_id: uuid_fork.new_session_id.clone(),
        })?;
        assert_eq!(
            uuid_detail.session.parent_session_id.as_deref(),
            Some(parent.session_id.as_str())
        );
        let listed = runtime.handle_chat_session_list(false)?;
        assert!(
            listed
                .iter()
                .any(|s| s.session_id == uuid_fork.new_session_id)
        );

        // Nonexistent UUID fails before creating a worktree.
        let missing_uuid = "00000000-0000-7000-8000-000000000099".to_owned();
        let fork_err = runtime.handle_session_fork(&SessionForkReq {
            session_id: missing_uuid,
            turn_index: None,
            isolated_worktree: true,
            worktree_slug: Some("should-not-exist".to_owned()),
        });
        assert!(
            matches!(fork_err, Err(DaemonError::BadRequest(ref m)) if m.contains("session not found"))
        );
        assert!(runtime.orch.worktree_list()?.is_empty());

        assert!(runtime.handle_schedule_delete(&ScheduleIdReq {
            automation_id: created.automation_id,
        })?);
        assert!(runtime.handle_schedule_list()?.is_empty());

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn schedule_due_matches_local_time_dst_and_once() {
        // 2027-01-15 08:30:00 UTC == 14:00 IST (+05:30). The 30-minute offset
        // shifts the minute together with the hour.
        let india = 1_800_001_800u64;
        let at14 = LocalAutomationRecord {
            automation_id: [2u8; 16],
            repo_root: "/repo".to_owned(),
            cron_expr: "0 14 * * *".to_owned(),
            prompt_text: "p".to_owned(),
            autonomy_mode: 0,
            egress_tier: 0,
            enabled: true,
            last_run_ns: None,
            created_ns: 0,
            timezone: None,
            last_scheduled_utc_ns: None,
            max_usd_per_day_micro_usd: None,
        };
        let at8 = LocalAutomationRecord {
            cron_expr: "30 8 * * *".to_owned(),
            ..at14.clone()
        };
        // New (local +05:30): the 14:00 job is due; the 08:30 UTC job is not.
        assert!(is_schedule_due_at(&at14, india, 19_800, 19_800));
        assert!(!is_schedule_due_at(&at8, india, 19_800, 19_800));
        // Old (UTC, offset 0): the reverse, which is the reported fault.
        assert!(!is_schedule_due_at(&at14, india, 0, 0));
        assert!(is_schedule_due_at(&at8, india, 0, 0));

        // Autumn daylight-saving change in Los Angeles on 2027-11-07: at 09:00 UTC
        // the clock moves PDT (-7) back to PST (-8), so local 01:30 happens twice.
        let first = 1_825_576_200u64; // 08:30 UTC == 01:30 PDT
        let second = 1_825_579_800u64; // 09:30 UTC == 01:30 PST
        let daily = LocalAutomationRecord {
            cron_expr: "30 1 * * *".to_owned(),
            ..at14.clone()
        };
        // Both passes match local 01:30.
        assert!(is_schedule_due_at(&daily, first, -25_200, -25_200));
        assert!(is_schedule_due_at(&daily, second, -28_800, -28_800));
        // After the first pass fired, the second pass is the same local minute,
        // so the job does not fire twice.
        let mut fired = daily.clone();
        fired.last_run_ns = Some((first as i64) * 1_000_000_000);
        assert!(!is_schedule_due_at(&fired, second, -28_800, -25_200));

        // @once timers ignore the offset: due only after the elapsed delay.
        let once = LocalAutomationRecord {
            cron_expr: "@once:10".to_owned(),
            created_ns: (india as i64) * 1_000_000_000,
            ..at14.clone()
        };
        assert_eq!(
            is_schedule_due_at(&once, india + 5, 19_800, 0),
            is_schedule_due_at(&once, india + 5, 0, 0)
        );
        assert!(!is_schedule_due_at(&once, india + 5, 19_800, 0));
        assert!(is_schedule_due_at(&once, india + 15, 19_800, 0));
    }

    #[test]
    fn cron_and_oneshot_due_evaluation_and_tick() -> Result<(), Box<dyn std::error::Error>> {
        // 2026-12-23T12:15:00Z = Unix 1798028100 (Wednesday, dow=3)
        let wed_1215 = 1_798_028_100u64;
        let cron_rec = LocalAutomationRecord {
            automation_id: [1u8; 16],
            repo_root: "/repo".to_owned(),
            cron_expr: "*/15 12 23 12 3".to_owned(),
            prompt_text: "check".to_owned(),
            autonomy_mode: 0,
            egress_tier: 0,
            enabled: true,
            last_run_ns: None,
            created_ns: 0,
            timezone: None,
            last_scheduled_utc_ns: None,
            max_usd_per_day_micro_usd: None,
        };
        assert!(is_schedule_due_at(&cron_rec, wed_1215, 0, 0));
        assert!(!is_schedule_due_at(&cron_rec, wed_1215 + 60, 0, 0)); // 12:16 not due
        let mut already = cron_rec.clone();
        already.last_run_ns = Some((wed_1215 as i64) * 1_000_000_000);
        assert!(!is_schedule_due_at(&already, wed_1215, 0, 0)); // same minute already ran

        // Restricted day-of-month and day-of-week match if either one matches (standard cron).
        let mut either_day = cron_rec.clone();
        either_day.cron_expr = "0 9 1 * 1".to_owned();
        let mon_dec_07_0900 = 1_796_634_000u64; // 2026-12-07T09:00:00Z, Monday
        assert!(is_schedule_due_at(&either_day, mon_dec_07_0900, 0, 0));
        assert!(is_schedule_due_at(
            &either_day,
            mon_dec_07_0900 - 6 * 86_400,
            0,
            0
        )); // Tue Dec 1
        assert!(!is_schedule_due_at(
            &either_day,
            mon_dec_07_0900 + 86_400,
            0,
            0
        )); // Tue Dec 8
        // An unrestricted day-of-month still requires the day-of-week to match.
        let mut weekly = cron_rec.clone();
        weekly.cron_expr = "0 9 * * 1".to_owned();
        assert!(is_schedule_due_at(&weekly, mon_dec_07_0900, 0, 0));
        assert!(!is_schedule_due_at(&weekly, mon_dec_07_0900 + 86_400, 0, 0));

        let base = std::env::temp_dir().join(format!("srxd-tick-test-{}", uuid::Uuid::now_v7()));
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(&ws_dir)?;
        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(
            base.join("state"),
            ws_dir.clone(),
        ))?;
        let created = runtime.handle_schedule_create(&ScheduleCreateReq {
            repo_root: ws_dir.to_string_lossy().into_owned(),
            cron_expr: None,
            one_shot_delay_secs: Some(10),
            prompt_text: "One-shot check".to_owned(),
            autonomy_mode: Some(0),
            egress_tier: Some(0),
            enabled: true,
        })?;
        // Before delay expires: 0 fired.
        assert_eq!(
            runtime.tick_due_schedules(created.created_ns + 5_000_000_000)?,
            0
        );
        // After delay expires: 1 fired and auto-disabled.
        assert_eq!(
            runtime.tick_due_schedules(created.created_ns + 15_000_000_000)?,
            1
        );
        let rows = runtime.handle_schedule_list()?;
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].enabled);
        assert!(rows[0].last_run_ns.is_some());
        let runs = runtime.orch.run_list()?;
        assert!(
            runs.iter()
                .any(|r| r.name == format!("schedule:{}", &created.automation_id[..8])),
            "expected tracked schedule RunRecord in run_list"
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn live_webview_ipc_roundtrip_and_vault_block() -> Result<(), Box<dyn std::error::Error>> {
        use std::process::{Child, Command, Stdio};
        use std::time::{Duration, Instant};

        struct ChildGuard(Child);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let exe = std::env::current_exe()?;
        let webview_bin = exe
            .ancestors()
            .map(|dir| dir.join("srx-webview"))
            .find(|p| p.is_file())
            .ok_or("missing srx-webview binary near test exe; run `cargo build -p srx-webview --bin srx-webview`")?;

        let short = &uuid::Uuid::now_v7().simple().to_string()[..12];
        let base = PathBuf::from(format!("/tmp/srxd-wv-{short}"));
        let state_dir = base.join("s");
        let ws_dir = base.join("w");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        let sock = state_dir.join("srx-webview.sock");

        let mut child = Command::new(webview_bin)
            .args([
                "serve",
                "--sock",
                &sock.to_string_lossy(),
                "--requests",
                "0",
                "--egress",
                "relay",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        let deadline = Instant::now() + Duration::from_secs(2);
        while !sock.exists() {
            if let Some(status) = child.try_wait()? {
                use std::io::Read;
                let mut err = String::new();
                if let Some(mut stderr) = child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err);
                }
                let _ = std::fs::remove_dir_all(&base);
                return Err(format!("srx-webview exited early ({status}): {err}").into());
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_dir_all(&base);
                return Err("timed out waiting for srx-webview.sock".into());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _guard = ChildGuard(child);

        // 1. Default AirgapLocal with empty allowlist denies non-loopback hosts with zero DNS.
        let airgap_rt =
            DaemonRuntime::open(DaemonConfig::zero_config(state_dir.clone(), ws_dir.clone()))?;
        let airgap_err = airgap_rt.handle_browser_navigate(&BrowserNavigateReq {
            profile: "default".to_owned(),
            url: "https://example.com/".to_owned(),
            elements: Vec::new(),
        });
        assert!(matches!(airgap_err, Err(DaemonError::Policy(_))));
        let ip_err = airgap_rt.handle_browser_navigate(&BrowserNavigateReq {
            profile: "default".to_owned(),
            url: "https://93.184.216.34/".to_owned(),
            elements: Vec::new(),
        });
        assert!(matches!(ip_err, Err(DaemonError::Policy(_))));
        drop(airgap_rt);

        // 2. InternetRelay runtime completes live srx-webview IPC roundtrip.
        let mut relay_cfg = DaemonConfig::zero_config(state_dir, ws_dir);
        relay_cfg.cli_overrides_jcs = Some(r#"{"egress":"InternetRelay"}"#.to_owned());
        let runtime = DaemonRuntime::open(relay_cfg)?;
        let _opened = runtime.handle_browser_open(&BrowserOpenReq {
            profile: "default".to_owned(),
            user_agent_override: None,
            allow_downloads: false,
            preview_proxy_only: false,
        })?;
        let _nav = runtime.handle_browser_navigate(&BrowserNavigateReq {
            profile: "default".to_owned(),
            url: "https://93.184.216.34/".to_owned(),
            elements: vec![srx_proto::BrowserElementSeedDto {
                role: "button".to_owned(),
                accessible_name: "Run".to_owned(),
            }],
        })?;
        let snap = runtime.handle_browser_snapshot(&BrowserSnapshotReq {
            profile: "default".to_owned(),
            max_tokens: 512,
        })?;
        let e1 = snap
            .elements
            .iter()
            .find(|e| e.handle == "@e1")
            .ok_or("snapshot missing @e1 element")?;
        assert!(e1.frame_epoch >= 1);

        let _acted = runtime.handle_browser_act(&BrowserActReq {
            profile: "default".to_owned(),
            target: e1.clone(),
            action_json: r#"{"kind":"Click"}"#.to_owned(),
        })?;
        let sel = runtime.handle_browser_add_to_chat(&BrowserAddToChatReq {
            profile: "default".to_owned(),
            handle: "@e1".to_owned(),
            frame_epoch: e1.frame_epoch,
        })?;
        assert_eq!(sel.element_handle, "@e1");

        let logs = runtime.handle_browser_logs(&BrowserLogsReq {
            profile: "default".to_owned(),
        })?;
        assert_eq!(logs.profile, "default");

        let ssrf_err = runtime.handle_browser_navigate(&BrowserNavigateReq {
            profile: "default".to_owned(),
            url: "http://169.254.169.254/latest".to_owned(),
            elements: Vec::new(),
        });
        assert!(ssrf_err.is_err(), "metadata SSRF target must be denied");

        let vault_err = runtime.handle_browser_navigate(&BrowserNavigateReq {
            profile: "default".to_owned(),
            url: "https://1password.com/signin".to_owned(),
            elements: Vec::new(),
        });
        assert!(matches!(vault_err, Err(DaemonError::Policy(_))));

        // Exercise WebviewSupervisor 60 s idle reap and 3-crash circuit breaker.
        let mut sup = WebviewSupervisor::new();
        let t0 = Instant::now();
        assert!(!sup.record_crash(t0));
        assert!(!sup.record_crash(t0 + Duration::from_secs(10)));
        assert!(sup.record_crash(t0 + Duration::from_secs(20)));
        assert!(sup.is_circuit_open(t0 + Duration::from_secs(30)));
        assert!(!sup.is_circuit_open(t0 + Duration::from_secs(81)));
        sup.reset_circuit_breaker();
        let sleeper = Command::new("sleep").arg("30").spawn()?;
        sup.set_child(sleeper, t0);
        assert!(!sup.reap_if_idle(t0 + Duration::from_secs(59)));
        assert!(sup.reap_if_idle(t0 + Duration::from_secs(60)));

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn subagent_ids_are_unique_when_spawned_in_one_burst() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = std::env::temp_dir().join(format!("srxd-sa-uniq-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(base.join("ws"))?;
        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(
            base.join("state"),
            base.join("ws"),
        ))?;
        let mut ids = Vec::new();
        for idx in 0..MAX_ACTIVE_SUBAGENTS {
            let sa = runtime.handle_subagent_spawn(&SubagentSpawnReq {
                type_name: "research".to_owned(),
                role: format!("Worker {idx}"),
                prompt: format!("Investigate item {idx}"),
                workspace_mode: Some("inherit".to_owned()),
            })?;
            ids.push(sa.conversation_id);
        }
        // Spawned in one burst, every id must still be distinct.
        let unique: std::collections::HashSet<&String> = ids.iter().collect();
        assert_eq!(
            unique.len(),
            ids.len(),
            "subagent conversation_ids must be unique in a burst"
        );
        // A kill by id removes exactly that subagent, not its millisecond neighbours.
        let first = ids[0].clone();
        let killed = runtime.handle_subagent_kill(&SubagentKillReq {
            conversation_id: Some(first),
            kill_all: false,
        })?;
        assert_eq!(killed.killed_count, 1);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn subagent_lifecycle_cap_and_learn_draft_confirm_apply()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-sa-learn-{}", uuid::Uuid::now_v7()));
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(&ws_dir)?;
        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(
            base.join("state"),
            ws_dir.clone(),
        ))?;

        // Spawn, list, message, kill subagents and verify cap 16.
        let mut first_id = String::new();
        for idx in 0..MAX_ACTIVE_SUBAGENTS {
            let sa = runtime.handle_subagent_spawn(&SubagentSpawnReq {
                type_name: "research".to_owned(),
                role: format!("Worker {idx}"),
                prompt: format!("Investigate item {idx}"),
                workspace_mode: Some("inherit".to_owned()),
            })?;
            if idx == 0 {
                first_id = sa.conversation_id;
            }
        }
        assert_eq!(runtime.handle_subagent_list()?.len(), MAX_ACTIVE_SUBAGENTS);
        assert!(
            runtime
                .handle_subagent_spawn(&SubagentSpawnReq {
                    type_name: "research".to_owned(),
                    role: "Overflow".to_owned(),
                    prompt: "Should fail".to_owned(),
                    workspace_mode: None,
                })
                .is_err()
        );

        let msg_resp = runtime.handle_subagent_message(&SubagentMessageReq {
            conversation_id: first_id.clone(),
            message: "token=sk-1234567890abcdefghijklmnop update".to_owned(),
        })?;
        assert_eq!(msg_resp.inbox_len, 2);

        let killed_one = runtime.handle_subagent_kill(&SubagentKillReq {
            conversation_id: Some(first_id),
            kill_all: false,
        })?;
        assert_eq!(killed_one.killed_count, 1);

        let killed_rest = runtime.handle_subagent_kill(&SubagentKillReq {
            conversation_id: None,
            kill_all: true,
        })?;
        assert_eq!(killed_rest.killed_count, (MAX_ACTIVE_SUBAGENTS - 1) as u32);
        assert!(runtime.handle_subagent_list()?.is_empty());

        // /learn draft redacts secrets; wrong digest fails closed; confirmed apply writes both.
        let rule_draft = runtime.handle_learn_draft(&LearnDraftReq {
            kind: "rule".to_owned(),
            slug: "retry-policy".to_owned(),
            title: "Retry Policy".to_owned(),
            body: "Use bounded backoff. Never commit sk-1234567890abcdefghijklmnop.".to_owned(),
        })?;
        assert_eq!(rule_draft.target_rel_path, ".agents/rules/retry-policy.md");
        assert!(rule_draft.redaction_count >= 1);
        assert!(
            !rule_draft
                .markdown
                .contains("sk-1234567890abcdefghijklmnop")
        );

        let bad_apply = runtime.handle_learn_apply(&LearnApplyReq {
            kind: "rule".to_owned(),
            slug: "retry-policy".to_owned(),
            markdown: rule_draft.markdown.clone(),
            confirmed_sha256_hex: "0".repeat(64),
        });
        assert!(matches!(bad_apply, Err(DaemonError::Policy(_))));

        let applied_rule = runtime.handle_learn_apply(&LearnApplyReq {
            kind: "rule".to_owned(),
            slug: "retry-policy".to_owned(),
            markdown: rule_draft.markdown.clone(),
            confirmed_sha256_hex: rule_draft.content_sha256_hex,
        })?;
        assert_eq!(
            applied_rule.target_rel_path,
            ".agents/rules/retry-policy.md"
        );
        assert!(ws_dir.join(".agents/rules/retry-policy.md").is_file());

        let skill_draft = runtime.handle_learn_draft(&LearnDraftReq {
            kind: "skill".to_owned(),
            slug: "audit-helper".to_owned(),
            title: "Audit Helper".to_owned(),
            body: "Run cargo xtask docs check before commits.".to_owned(),
        })?;
        let applied_skill = runtime.handle_learn_apply(&LearnApplyReq {
            kind: "skill".to_owned(),
            slug: "audit-helper".to_owned(),
            markdown: skill_draft.markdown,
            confirmed_sha256_hex: skill_draft.content_sha256_hex,
        })?;
        assert_eq!(
            applied_skill.target_rel_path,
            ".agents/skills/audit-helper/SKILL.md"
        );
        assert!(
            ws_dir
                .join(".agents/skills/audit-helper/SKILL.md")
                .is_file()
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn settings_persistence_tighten_only_usage_totals_and_customization_hierarchy()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-p5-test-{}", uuid::Uuid::now_v7()));
        let state_dir = base.join("state");
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(ws_dir.join(".agent/rules"))?;
        std::fs::create_dir_all(ws_dir.join("_agents/sidecars/linter"))?;
        std::fs::create_dir_all(ws_dir.join(".agents/rules"))?;
        std::fs::write(
            ws_dir.join(".agent/rules/always.md"),
            "---\ntrigger: always_on\n---\n# Always On\n",
        )?;
        std::fs::write(
            ws_dir.join(".agents/rules.json"),
            r#"[{"name":"always","path":".agent/rules/always.md"}]"#,
        )?;
        std::fs::write(
            ws_dir.join("_agents/sidecars/linter/sidecar.yaml"),
            "name: linter\n",
        )?;
        std::fs::write(
            ws_dir.join(".agents/hooks.json"),
            r#"{"hooks":{"PreToolUse":[{"command":"true"}],"Stop":[{"command":"true"}]}}"#,
        )?;

        {
            let runtime =
                DaemonRuntime::open(DaemonConfig::zero_config(state_dir.clone(), ws_dir.clone()))?;

            // Record live usage event and confirm handle_usage_summary sums tokens and cost.
            {
                let db = runtime
                    .kernel_db
                    .lock()
                    .map_err(|_| "kernel_db lock poisoned")?;
                db.record_local_usage_event(&srx_store::LocalUsageEventRecord {
                    event_id: uuid::Uuid::now_v7(),
                    source_tool: "claude".to_owned(),
                    session_key: "p5-sess".to_owned(),
                    model_id: "gemini-4-neon".to_owned(),
                    input_tokens: 1200,
                    output_tokens: 340,
                    cache_read_tokens: 50,
                    estimated_usd_micros: 42_000,
                    redacted_summary: "phase5 telemetry".to_owned(),
                    recorded_ns: 1_700_000_000_000_000_000,
                })?;
            }
            // Active sessions must equal the durable chat-session count that
            // `srx sessions list` shows (non-archived rows), not the live PTY count.
            {
                let db = runtime
                    .kernel_db
                    .lock()
                    .map_err(|_| "kernel_db lock poisoned")?;
                let root = uuid::Uuid::now_v7();
                db.create_chat_session(
                    *root.as_bytes(),
                    None,
                    "repo-a",
                    "root chat",
                    "Build",
                    "manual",
                    "workspace-write",
                    "proxied",
                    1_700_000_000_000_000_001,
                )?;
                // A subagent/child session counts too: there is no parent filter.
                let child = uuid::Uuid::now_v7();
                db.create_chat_session(
                    *child.as_bytes(),
                    Some(*root.as_bytes()),
                    "repo-a",
                    "",
                    "Explore",
                    "manual",
                    "workspace-write",
                    "proxied",
                    1_700_000_000_000_000_002,
                )?;
                // An archived chat must not count toward active sessions.
                let archived = uuid::Uuid::now_v7();
                db.create_chat_session(
                    *archived.as_bytes(),
                    None,
                    "repo-a",
                    "old chat",
                    "Build",
                    "manual",
                    "workspace-write",
                    "proxied",
                    1_700_000_000_000_000_003,
                )?;
                db.archive_chat_session(*archived.as_bytes(), 1_700_000_000_000_000_004)?;
            }
            let usage = runtime.handle_usage_summary()?;
            assert!(usage.prompt_tokens >= 1200);
            assert!(usage.completion_tokens >= 340);
            assert!(usage.total_usd_micros >= 42_000);
            // The field equals the non-archived chat-session count that
            // `srx sessions list` displays, and excludes the archived chat.
            {
                let db = runtime
                    .kernel_db
                    .lock()
                    .map_err(|_| "kernel_db lock poisoned")?;
                let non_archived = db.count_chat_sessions(false)?;
                let with_archived = db.count_chat_sessions(true)?;
                assert_eq!(u64::from(usage.active_sessions), non_archived);
                assert_eq!(with_archived, non_archived + 1);
                assert!(usage.active_sessions >= 2);
            }

            // Customization scan finds .agent rule with frontmatter trigger, dedups rules.json, finds sidecar.
            let custom = runtime.handle_customization_list()?;
            let always_hits: Vec<_> = custom.rules.iter().filter(|r| r.name == "always").collect();
            assert_eq!(always_hits.len(), 1);
            assert_eq!(always_hits[0].trigger.as_deref(), Some("always_on"));
            assert!(custom.sidecars.iter().any(|s| s.name == "linter"));
            assert!(
                custom
                    .hooks
                    .iter()
                    .any(|h| h.trigger.as_deref() == Some("PreToolUse"))
            );
            assert!(
                custom
                    .hooks
                    .iter()
                    .any(|h| h.trigger.as_deref() == Some("Stop"))
            );

            // Global settings update persists and enforces browser_allowlist.
            let updated = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
                active_model: Some("gemini-4-neon".to_owned()),
                thinking_level: Some("xhigh".to_owned()),
                preset: Some("request_review".to_owned()),
                sandbox_enabled: Some(true),
                non_workspace_file_access: Some("ask".to_owned()),
                internet_access: Some("ask".to_owned()),
                browser_allowlist: Some(vec!["example.com".to_owned()]),
                ..AntigravitySettingsUpdateReq::default()
            })?;
            assert_eq!(updated.active_model, "gemini-4-neon");
            assert_eq!(updated.thinking_level, "xhigh");

            let blocked = runtime.handle_browser_navigate(&BrowserNavigateReq {
                profile: "default".to_owned(),
                url: "https://other.org/page".to_owned(),
                elements: Vec::new(),
            });
            assert!(matches!(blocked, Err(DaemonError::Policy(_))));

            // Untrusted project override cannot loosen sandbox, preset, or access modes.
            let clamped = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
                preset: Some("auto".to_owned()),
                sandbox_enabled: Some(false),
                non_workspace_file_access: Some("allow".to_owned()),
                internet_access: Some("allow".to_owned()),
                project_scoped: true,
                trusted_workspace: false,
                ..AntigravitySettingsUpdateReq::default()
            })?;
            assert_eq!(clamped.preset, "request_review");
            assert!(clamped.sandbox_enabled);
            assert_eq!(clamped.non_workspace_file_access, "ask");
            assert_eq!(clamped.internet_access, "ask");

            // Untrusted project override CAN tighten.
            let tightened = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
                preset: Some("strict".to_owned()),
                non_workspace_file_access: Some("deny".to_owned()),
                project_scoped: true,
                trusted_workspace: false,
                ..AntigravitySettingsUpdateReq::default()
            })?;
            assert_eq!(tightened.preset, "strict");
            assert_eq!(tightened.non_workspace_file_access, "deny");

            // T3 Code settings validate, enforce tighten-only on untrusted projects, and persist.
            let t3_global = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
                default_thread_provider: Some("codex".to_owned()),
                default_thread_env_mode: Some("local".to_owned()),
                default_prompt_delivery: Some("queue".to_owned()),
                auto_checkpoint_per_turn: Some(false),
                default_pr_base_branch: Some("develop".to_owned()),
                control_plane_port: Some(4773),
                control_plane_port_offset: Some(12),
                t3_untrusted_hooks_blocked: Some(true),
                require_approval_for_new_devices: Some(true),
                show_byo_quota_telemetry: Some(false),
                ..AntigravitySettingsUpdateReq::default()
            })?;
            assert_eq!(t3_global.default_thread_provider, "codex");
            assert_eq!(t3_global.default_thread_env_mode, "local");
            assert_eq!(t3_global.default_prompt_delivery, "queue");
            assert!(!t3_global.auto_checkpoint_per_turn);
            assert_eq!(t3_global.default_pr_base_branch, "develop");
            assert_eq!(t3_global.control_plane_port, 4773);
            assert_eq!(t3_global.control_plane_port_offset, 12);
            assert!(!t3_global.show_byo_quota_telemetry);

            let t3_clamped = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
                default_thread_provider: Some("opencode".to_owned()),
                control_plane_port: Some(9999),
                control_plane_port_offset: Some(50),
                t3_untrusted_hooks_blocked: Some(false),
                require_approval_for_new_devices: Some(false),
                show_byo_quota_telemetry: Some(true),
                project_scoped: true,
                trusted_workspace: false,
                ..AntigravitySettingsUpdateReq::default()
            })?;
            assert_eq!(t3_clamped.default_thread_provider, "opencode");
            assert_eq!(t3_clamped.control_plane_port, 4773);
            assert_eq!(t3_clamped.control_plane_port_offset, 12);
            assert!(t3_clamped.t3_untrusted_hooks_blocked);
            assert!(t3_clamped.require_approval_for_new_devices);
            assert!(!t3_clamped.show_byo_quota_telemetry);
        }

        // Reload DaemonRuntime from disk and verify YAML persistence.
        let reloaded = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir))?;
        let s = reloaded.handle_settings_get()?;
        assert_eq!(s.active_model, "gemini-4-neon");
        assert_eq!(s.preset, "strict");
        assert_eq!(s.non_workspace_file_access, "deny");
        assert_eq!(s.browser_allowlist, vec!["example.com".to_owned()]);
        assert_eq!(s.default_thread_provider, "opencode");
        assert_eq!(s.default_thread_env_mode, "local");
        assert_eq!(s.default_prompt_delivery, "queue");
        assert!(!s.auto_checkpoint_per_turn);
        assert_eq!(s.default_pr_base_branch, "develop");
        assert_eq!(s.control_plane_port, 4773);
        assert_eq!(s.control_plane_port_offset, 12);
        assert!(s.t3_untrusted_hooks_blocked);
        assert!(s.require_approval_for_new_devices);
        assert!(!s.show_byo_quota_telemetry);
        assert_eq!(
            reloaded.handle_usage_summary()?.active_model,
            "gemini-4-neon"
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn t3code_settings_drive_pair_create_thread_provider_and_pr_base_branch()
    -> Result<(), DaemonError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("srxd-t3-defaults-{nanos}"));
        let state_dir = base.join("state");
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(&state_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        std::fs::create_dir_all(&ws_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        std::fs::write(ws_dir.join("README.md"), "# t3 defaults test\n")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        for args in [
            &["init", "-q"][..],
            &["config", "user.name", "Sharbh Test"][..],
            &["config", "user.email", "test@sharbh.dev"][..],
            &["config", "commit.gpgsign", "false"][..],
            &["add", "README.md"][..],
            &["commit", "-q", "-m", "init"][..],
        ] {
            let st = std::process::Command::new("git")
                .current_dir(&ws_dir)
                .args(args)
                .status()
                .map_err(|e| DaemonError::Io(e.to_string()))?;
            assert!(st.success(), "git {args:?} failed");
        }

        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir))?;
        let rpc = |kind: u16, body: Vec<u8>| -> Result<Vec<u8>, DaemonError> {
            let env = srx_proto::RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind,
                body_bytes: body,
                ext_bytes: Vec::new(),
            };
            Ok(runtime.handle_rpc(srx_proto::SocketPlane::Client, &env)?.0)
        };

        // 1. Fail-closed default: new paired device starts unapproved.
        let pair_req = serde_json::to_vec(&srx_proto::PairCreateReq {
            surface: "mobile".to_owned(),
            ttl_secs: Some(60),
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let default_pair: srx_proto::PairedDeviceRecord =
            serde_json::from_slice(&rpc(srx_proto::CMD_PAIR_CREATE, pair_req.clone())?)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        assert!(!default_pair.approved);

        // 2. Update persisted T3 Code defaults.
        runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
            require_approval_for_new_devices: Some(false),
            default_thread_provider: Some("codex".to_owned()),
            default_pr_base_branch: Some("develop".to_owned()),
            ..AntigravitySettingsUpdateReq::default()
        })?;

        let auto_pair: srx_proto::PairedDeviceRecord =
            serde_json::from_slice(&rpc(srx_proto::CMD_PAIR_CREATE, pair_req)?)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        assert!(auto_pair.approved);

        // 3. Thread create with "default" provider resolves persisted default_thread_provider.
        let thr_req = serde_json::to_vec(&srx_proto::ThreadCreateReq {
            title: "Defaults test".to_owned(),
            provider: "default".to_owned(),
            model: "default".to_owned(),
            env_mode: srx_proto::ThreadEnvMode::Local,
            worktree_id: None,
            branch: None,
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let thr: srx_proto::ThreadRecord =
            serde_json::from_slice(&rpc(srx_proto::CMD_THREAD_CREATE, thr_req)?)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(thr.provider, "codex");

        // 4. Worktree PR draft without base_branch resolves persisted default_pr_base_branch.
        let wt_req = serde_json::to_vec(&srx_proto::WorktreeCreateReq {
            slug: "t3-defaults-wt".to_owned(),
            branch: Some("feat/t3-defaults".to_owned()),
            base_ref: Some("HEAD".to_owned()),
            cow_seed: false,
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let wt: srx_proto::WorktreeRecord =
            serde_json::from_slice(&rpc(srx_proto::CMD_WORKTREE_CREATE, wt_req)?)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        let pr_req = serde_json::to_vec(&srx_proto::WorktreePrDraftReq {
            worktree_id: wt.id,
            base_branch: None,
            title: None,
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let draft: srx_proto::WorktreePrDraftResp =
            serde_json::from_slice(&rpc(srx_proto::CMD_WORKTREE_PR_DRAFT, pr_req)?)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(draft.base_branch, "develop");

        // 5. auto_checkpoint_per_turn creates a checkpoint on CMD_THREAD_QUEUE_PUSH when enabled.
        let q1 = serde_json::to_vec(&srx_proto::ThreadQueuePushReq {
            thread_id: thr.id.clone(),
            mode: srx_proto::ThreadQueueMode::Steer,
            prompt: "Auto checkpoint turn 1".to_owned(),
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let _ = rpc(srx_proto::CMD_THREAD_QUEUE_PUSH, q1)?;
        let cp_list_req = serde_json::to_vec(&srx_proto::ThreadCheckpointListReq {
            thread_id: thr.id.clone(),
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let cps: Vec<srx_proto::ThreadCheckpointRecord> = serde_json::from_slice(&rpc(
            srx_proto::CMD_THREAD_CHECKPOINT_LIST,
            cp_list_req.clone(),
        )?)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].label, "auto-turn-1");

        // Disabling auto_checkpoint_per_turn skips automatic checkpoint capture.
        runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
            auto_checkpoint_per_turn: Some(false),
            ..AntigravitySettingsUpdateReq::default()
        })?;
        let q2 = serde_json::to_vec(&srx_proto::ThreadQueuePushReq {
            thread_id: thr.id,
            mode: srx_proto::ThreadQueueMode::Queue,
            prompt: "Manual checkpoint turn 2".to_owned(),
        })
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let _ = rpc(srx_proto::CMD_THREAD_QUEUE_PUSH, q2)?;
        let cps_after: Vec<srx_proto::ThreadCheckpointRecord> =
            serde_json::from_slice(&rpc(srx_proto::CMD_THREAD_CHECKPOINT_LIST, cp_list_req)?)
                .map_err(|e| DaemonError::Io(e.to_string()))?;
        assert_eq!(cps_after.len(), 1);

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn browser_url_and_allowlist_reject_bypasses() {
        for bad in [
            "file://localhost/etc/passwd",
            "gopher://127.0.0.1:6379/",
            "javascript://example.com/%0aalert(1)",
            "https://1password.com\\evil.com",
            "https://1password.com\\@example.com",
            "https://example.com/\nfoo",
            "https://example.com:0/page",
            "https://[::1]:bad/page",
            "https://example.com:abc/",
        ] {
            assert!(
                is_vault_url_blocked(bad).is_err(),
                "expected URL rejection for {bad}"
            );
            assert!(extract_url_host(bad).is_none());
            assert!(resolve_browser_ips(bad).is_empty());
        }
        assert!(!is_host_allowlisted(
            "evil.com",
            &["*".to_owned(), ".".to_owned(), "*.".to_owned()]
        ));
        assert!(is_host_allowlisted(
            "docs.example.com",
            &["*.example.com".to_owned()]
        ));
    }

    #[test]
    fn untrusted_project_override_tightens_lists_and_ignores_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-ag-harden-{}", uuid::Uuid::now_v7()));
        let state_dir = base.join("state");
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(ws_dir.join(".agents/rules"))?;
        std::fs::write(ws_dir.join(".agents/rules/safe.md"), "# Safe\n")?;

        #[cfg(unix)]
        {
            let outside = base.join("outside");
            std::fs::create_dir_all(&outside)?;
            std::fs::write(outside.join("escape.md"), "# Escape\n")?;
            std::os::unix::fs::symlink(
                outside.join("escape.md"),
                ws_dir.join(".agents/rules/escape.md"),
            )?;
            std::os::unix::fs::symlink(&outside, ws_dir.join(".agents/linkdir"))?;
            std::fs::write(
                ws_dir.join(".agents/rules.json"),
                r#"[{"name":"escaped","path":".agents/linkdir/escape.md"}]"#,
            )?;
        }

        let runtime = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir))?;
        let custom = runtime.handle_customization_list()?;
        assert!(custom.rules.iter().any(|r| r.name == "safe"));
        #[cfg(unix)]
        {
            assert!(!custom.rules.iter().any(|r| r.name == "escape"));
            assert!(!custom.rules.iter().any(|r| r.name == "escaped"));
        }

        let initial = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
            command_allowlist: Some(vec!["cargo test".to_owned(), "cargo clippy".to_owned()]),
            command_denylist: Some(vec!["rm -rf".to_owned()]),
            browser_allowlist: Some(vec!["example.com".to_owned(), "docs.rs".to_owned()]),
            ..AntigravitySettingsUpdateReq::default()
        })?;
        assert_eq!(initial.command_allowlist.len(), 2);

        // Untrusted project override cannot add to allowlist, drop from denylist,
        // clear non-empty browser_allowlist, or add non-allowlisted hosts.
        let attempted = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
            command_allowlist: Some(vec!["cargo test".to_owned(), "curl evil.sh".to_owned()]),
            command_denylist: Some(vec!["sudo".to_owned()]),
            browser_allowlist: Some(vec![]),
            project_scoped: true,
            trusted_workspace: false,
            ..AntigravitySettingsUpdateReq::default()
        })?;
        assert_eq!(attempted.command_allowlist, vec!["cargo test".to_owned()]);
        assert!(attempted.command_denylist.contains(&"rm -rf".to_owned()));
        assert!(attempted.command_denylist.contains(&"sudo".to_owned()));
        assert_eq!(
            attempted.browser_allowlist,
            vec!["example.com".to_owned(), "docs.rs".to_owned()]
        );

        let narrowed = runtime.handle_settings_update(&AntigravitySettingsUpdateReq {
            browser_allowlist: Some(vec!["sub.example.com".to_owned(), "evil.com".to_owned()]),
            project_scoped: true,
            trusted_workspace: false,
            ..AntigravitySettingsUpdateReq::default()
        })?;
        assert_eq!(
            narrowed.browser_allowlist,
            vec!["sub.example.com".to_owned()]
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn parse_hook_events_enforces_cap_and_rejects_symlinks() {
        let base = std::env::temp_dir().join(format!(
            "srxd-antigravity-hooks-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let _ = std::fs::create_dir_all(&base);
        let good = base.join("hooks.json");
        let _ = std::fs::write(&good, r#"{"hooks":{"pre_tool_use":[]}}"#);
        assert_eq!(parse_hook_events(&good), vec!["pre_tool_use".to_owned()]);
        assert!(parse_hook_events(&base).is_empty());

        let oversized = base.join("big.json");
        let pad = " ".repeat(MAX_CUSTOMIZATION_MANIFEST_BYTES as usize + 16);
        let _ = std::fs::write(&oversized, format!("{{\"hooks\":{{\"ev\":[]}}{pad}}}"));
        assert!(parse_hook_events(&oversized).is_empty());

        #[cfg(unix)]
        {
            let link = base.join("link.json");
            let _ = std::os::unix::fs::symlink(&good, &link);
            assert!(parse_hook_events(&link).is_empty());
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn opencode_settings_yaml_roundtrip_validation_and_tighten_only() -> Result<(), DaemonError> {
        let base = std::env::temp_dir().join(format!(
            "srxd-opencode-settings-{}",
            uuid::Uuid::now_v7().simple()
        ));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(&ws).map_err(|e| DaemonError::Io(e.to_string()))?;
        std::fs::create_dir_all(&state).map_err(|e| DaemonError::Io(e.to_string()))?;
        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state.clone(), ws))?;

        let updated = rt.handle_settings_update(&AntigravitySettingsUpdateReq {
            default_agent_mode: Some("plan".to_owned()),
            compaction_buffer_pct: Some(35),
            theme_slug: Some("Sharbh-Light".to_owned()),
            diff_mode: Some("split".to_owned()),
            show_thinking: Some(true),
            keymap_mode: Some("vim".to_owned()),
            two_phase_revert: Some(true),
            voice_safety_gate: Some(true),
            ..AntigravitySettingsUpdateReq::default()
        })?;
        assert_eq!(updated.default_agent_mode, "Plan");
        assert_eq!(updated.compaction_buffer_pct, 35);
        assert_eq!(updated.theme_slug, "sharbh-light");
        assert_eq!(updated.diff_mode, "split");
        assert!(updated.show_thinking);
        assert_eq!(updated.keymap_mode, "vim");

        let reloaded = load_persisted_settings(&state);
        assert_eq!(reloaded, updated);

        // Untrusted project_scoped cannot weaken two_phase_revert or voice_safety_gate.
        let clamped = rt.handle_settings_update(&AntigravitySettingsUpdateReq {
            two_phase_revert: Some(false),
            voice_safety_gate: Some(false),
            project_scoped: true,
            trusted_workspace: false,
            ..AntigravitySettingsUpdateReq::default()
        })?;
        assert!(clamped.two_phase_revert);
        assert!(clamped.voice_safety_gate);

        // Invalid values fail closed.
        assert!(
            rt.handle_settings_update(&AntigravitySettingsUpdateReq {
                compaction_buffer_pct: Some(3),
                ..AntigravitySettingsUpdateReq::default()
            })
            .is_err()
        );
        assert!(
            rt.handle_settings_update(&AntigravitySettingsUpdateReq {
                theme_slug: Some("../evil".to_owned()),
                ..AntigravitySettingsUpdateReq::default()
            })
            .is_err()
        );
        assert!(
            rt.handle_settings_update(&AntigravitySettingsUpdateReq {
                keymap_mode: Some("emacs".to_owned()),
                ..AntigravitySettingsUpdateReq::default()
            })
            .is_err()
        );

        let wm = rt.handle_settings_update(&AntigravitySettingsUpdateReq {
            work_mode: Some("knowledge_work".to_owned()),
            browser_tab_muted: Some(true),
            ..AntigravitySettingsUpdateReq::default()
        })?;
        assert_eq!(wm.work_mode, "knowledge_work");
        assert!(wm.browser_tab_muted);
        assert_eq!(load_persisted_settings(&state), wm);
        assert!(
            rt.handle_settings_update(&AntigravitySettingsUpdateReq {
                work_mode: Some("invalid_mode".to_owned()),
                ..AntigravitySettingsUpdateReq::default()
            })
            .is_err()
        );

        // Browser viewport RPC handlers validate bounds and fall back cleanly when offline.
        assert!(
            rt.handle_browser_resize(&BrowserResizeReq {
                profile: "main".to_owned(),
                width: 0,
                height: 720,
            })
            .is_err()
        );
        let vp = rt.handle_browser_resize(&BrowserResizeReq {
            profile: "main".to_owned(),
            width: 1280,
            height: 720,
        })?;
        assert_eq!((vp.width, vp.height), (1280, 720));

        assert!(
            rt.handle_browser_input(&BrowserInputReq {
                profile: "main".to_owned(),
                frame_epoch: 1,
                kind: "teleport".to_owned(),
                payload_json: "{}".to_owned(),
            })
            .is_err()
        );
        let inp = rt.handle_browser_input(&BrowserInputReq {
            profile: "main".to_owned(),
            frame_epoch: 1,
            kind: "pinch".to_owned(),
            payload_json: r#"{"scale":1.25}"#.to_owned(),
        })?;
        assert!(!inp.accepted);
        assert_eq!(inp.detail, "offline-fallback");

        assert!(
            rt.handle_browser_history(&BrowserHistoryReq {
                profile: "main".to_owned(),
                action: "clear_all".to_owned(),
            })
            .is_err()
        );
        let hist = rt.handle_browser_history(&BrowserHistoryReq {
            profile: "main".to_owned(),
            action: "list".to_owned(),
        })?;
        assert!(hist.entries.is_empty());

        let closed = rt.handle_browser_close(&BrowserCloseReq {
            profile: "main".to_owned(),
        })?;
        assert!(!closed.closed);

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn media_webview_supervisor_reaps_at_30s_and_browser_at_60s() {
        let browser = WebviewSupervisor::new();
        let media = WebviewSupervisor::with_idle_reap(WEBVIEW_MEDIA_IDLE_REAP);
        assert_eq!(browser.idle_reap(), Duration::from_secs(60));
        assert_eq!(media.idle_reap(), Duration::from_secs(30));

        let mut browser_mut = browser;
        let mut media_mut = media;
        let now = Instant::now();
        let child_b = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap_or_else(|e| panic!("spawn sleep browser: {e}"));
        let child_m = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap_or_else(|e| panic!("spawn sleep media: {e}"));
        browser_mut.set_child(child_b, now);
        media_mut.set_child(child_m, now);

        assert!(!browser_mut.reap_if_idle(now + Duration::from_secs(30)));
        assert!(media_mut.reap_if_idle(now + Duration::from_secs(30)));
        assert!(browser_mut.reap_if_idle(now + Duration::from_secs(60)));
    }

    #[cfg(unix)]
    #[test]
    fn media_webview_worker_live_roundtrip_serves_svg_and_denies_browser_ops()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::FileTypeExt;
        use std::process::{Command, Stdio};

        let exe = std::env::current_exe()?;
        let webview_bin = exe
            .ancestors()
            .map(|dir| dir.join("srx-webview"))
            .find(|p| p.is_file())
            .ok_or("missing srx-webview binary near test exe; run `cargo build -p srx-webview --bin srx-webview`")?;

        let short = &uuid::Uuid::now_v7().simple().to_string()[..12];
        let base = PathBuf::from(format!("/tmp/srxd-mwv-{short}"));
        let state_dir = base.join("s");
        let ws_dir = base.join("w");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        let sock = state_dir.join("srx-webview-media.sock");

        let mut child = Command::new(webview_bin)
            .args([
                "serve",
                "--sock",
                &sock.to_string_lossy(),
                "--mode",
                "media",
                "--egress",
                "airgap",
                "--requests",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        let mut ready = false;
        for _ in 0..40 {
            if std::fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
                ready = true;
                break;
            }
            if let Some(status) = child.try_wait()? {
                let _ = std::fs::remove_dir_all(&base);
                return Err(format!("srx-webview media exited early ({status})").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&base);
            return Err("timed out waiting for srx-webview-media.sock".into());
        }

        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state_dir, ws_dir))?;
        if let Ok(mut sup) = rt.media_webview_sup.lock() {
            sup.set_child(child, Instant::now());
        }

        let ping = rt
            .forward_media_webview_json(&serde_json::json!({ "op": "Ping" }))?
            .ok_or("expected live media worker response for Ping")?;
        assert_eq!(ping["role"], "media");
        assert_eq!(ping["idle_reap_secs"], 30);

        let svg =
            br##"<svg width="16" height="16"><rect width="16" height="16" fill="#ff3300"/></svg>"##;
        let svg_resp = rt
            .forward_media_webview_json(&serde_json::json!({
                "op": "RenderSvgPreview",
                "svg_bytes": svg.to_vec(),
                "max_width": 16,
                "max_height": 16,
            }))?
            .ok_or("expected live media worker response for RenderSvgPreview")?;
        assert_eq!(svg_resp["format"], "svg");
        assert_eq!(svg_resp["width"], 16);
        assert_eq!(svg_resp["height"], 16);
        let pixels = svg_resp["rgba_pixels"]
            .as_array()
            .ok_or("missing rgba_pixels")?;
        assert_eq!(pixels.len(), 16 * 16 * 4);
        assert!(pixels.iter().any(|v| v.as_u64().unwrap_or(0) > 0));

        let denied = rt.forward_media_webview_json(&serde_json::json!({
            "op": "OpenProfile",
            "policy": {
                "profile": "denied-in-media",
                "user_agent_override": null,
                "allow_downloads": false,
                "preview_proxy_only": true,
            }
        }));
        match denied {
            Err(DaemonError::BadRequest(msg)) => {
                assert!(msg.contains("denied") && msg.contains("media"), "msg={msg}");
            }
            other => return Err(format!("expected BadRequest RoleDenied, got: {other:?}").into()),
        }

        if let Ok(mut sup) = rt.media_webview_sup.lock() {
            sup.kill_child();
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn webview_supervisor_enforces_os_rss_cap_and_kills_over_budget_child() {
        let mut sup =
            WebviewSupervisor::with_limits(WEBVIEW_MEDIA_IDLE_REAP, WEBVIEW_MEDIA_RSS_CAP_BYTES);
        let now = Instant::now();
        let spawn_sleeper = || {
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap_or_else(|e| panic!("spawn sleep: {e}"))
        };

        // Below cap: child remains alive.
        sup.set_child(spawn_sleeper(), now);
        assert!(!sup.enforce_rss_cap(now, Some(WEBVIEW_MEDIA_RSS_CAP_BYTES)));
        assert_eq!(
            sup.health_snapshot(now).0,
            srx_proto::WebviewHealthState::Ready
        );

        // Above cap 3 times: killed each time, circuit opens on 3rd trip.
        for trip in 1..=3 {
            if trip > 1 {
                sup.set_child(spawn_sleeper(), now);
            }
            assert!(sup.enforce_rss_cap(now, Some(WEBVIEW_MEDIA_RSS_CAP_BYTES + 1)));
            assert_eq!(sup.health_snapshot(now).1, None);
        }
        assert!(sup.is_circuit_open(now));
    }

    #[test]
    fn design_overlay_toggles_and_sourcemap_resolve_enforce_confinement()
    -> Result<(), Box<dyn std::error::Error>> {
        let base =
            std::env::temp_dir().join(format!("srxd-design-{}", uuid::Uuid::now_v7().simple()));
        let ws = base.join("ws");
        let state = base.join("state");
        std::fs::create_dir_all(ws.join("src"))?;
        std::fs::create_dir_all(ws.join("dist"))?;
        std::fs::create_dir_all(&state)?;
        std::fs::write(ws.join("src/app.ts"), "export const answer = 42;\n")?;
        std::fs::write(
            ws.join("dist/app.js.map"),
            r#"{"version":3,"sources":["../src/app.ts"],"names":["answer"],"mappings":"AAAA"}"#,
        )?;
        let rt = DaemonRuntime::open(crate::DaemonConfig::zero_config(state, ws.clone()))?;

        // Toggle A and G on, then reset.
        let st = rt.handle_design_overlay_state(&DesignOverlayToggleReq {
            toggle_modes: vec!["A".into(), "grid".into()],
            reset: false,
            grid_columns: Some(16),
            grid_gutter_px: Some(12),
            grid_margin_px: Some(20),
            grid_baseline_px: Some(4),
        })?;
        assert!(st.alignment);
        assert!(st.grid);
        assert!(!st.dimensions);
        assert_eq!(st.grid_columns, 16);
        assert_eq!(st.active_shortcuts, vec!["A", "G"]);

        assert!(
            rt.handle_design_overlay_state(&DesignOverlayToggleReq {
                toggle_modes: vec!["Z".into()],
                ..DesignOverlayToggleReq::default()
            })
            .is_err()
        );

        let reset = rt.handle_design_overlay_state(&DesignOverlayToggleReq {
            reset: true,
            ..DesignOverlayToggleReq::default()
        })?;
        assert!(reset.active_shortcuts.is_empty());

        // Rewrite sourcemap with workspace-relative source and verify lookup returns relative path only.
        std::fs::write(
            ws.join("dist/clean.js.map"),
            r#"{"version":3,"sources":["src/app.ts"],"names":["answer"],"mappings":"AAAAA"}"#,
        )?;
        let resolved = rt.handle_design_sourcemap_resolve(&DesignSourcemapResolveReq {
            worktree_id: String::new(),
            map_rel_path: "dist/clean.js.map".into(),
            generated_line: 0,
            generated_column: 0,
        })?;
        assert!(resolved.found);
        assert_eq!(resolved.relative_path.as_deref(), Some("src/app.ts"));
        assert_eq!(resolved.line, Some(0));
        assert_eq!(resolved.column, Some(0));

        // Traversal source map path is rejected fail-closed.
        assert!(
            rt.handle_design_sourcemap_resolve(&DesignSourcemapResolveReq {
                worktree_id: String::new(),
                map_rel_path: "../etc/passwd".into(),
                generated_line: 0,
                generated_column: 0,
            })
            .is_err()
        );
        // Escape inside sourcemap `sources` is also rejected fail-closed.
        assert!(
            rt.handle_design_sourcemap_resolve(&DesignSourcemapResolveReq {
                worktree_id: String::new(),
                map_rel_path: "dist/app.js.map".into(),
                generated_line: 0,
                generated_column: 0,
            })
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn browser_url_and_yaml_scalar_reject_userinfo_newlines_and_bidi() {
        for bad in [
            "https://1password.com@example.com/login",
            "https://user:pass@example.com/",
            "https://example.com/\r\n",
            " https://example.com/",
            "https://example.com/\u{00A0}x",
            "https://example.com/\u{202E}exe",
        ] {
            assert!(
                is_vault_url_blocked(bad).is_err(),
                "expected browser URL rejection for {bad:?}"
            );
        }
        assert!(validate_printable_field("model\n", 96, "active_model").is_err());
        assert!(validate_printable_field("model\u{202E}", 96, "active_model").is_err());
        let encoded = encode_yaml_scalar("a\npreset: auto\r\t\"x");
        assert!(!encoded.contains('\n'));
        assert!(!encoded.contains('\r'));
    }

    #[test]
    fn wave33_daemon_browser_rpcs_validate_profile_bounds_and_bidi_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-ag-wave33-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        let st = base.join("state");
        std::fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(st, ws))?;

        for bad_profile in ["", "../escape", "bad\u{202E}p", "-flag", "a/b"] {
            assert!(matches!(
                rt.handle_browser_open(&BrowserOpenReq {
                    profile: bad_profile.to_owned(),
                    user_agent_override: None,
                    preview_proxy_only: true,
                    allow_downloads: false,
                }),
                Err(DaemonError::BadRequest(_))
            ));
            assert!(matches!(
                rt.handle_browser_logs(&BrowserLogsReq {
                    profile: bad_profile.to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
            assert!(matches!(
                rt.handle_browser_snapshot(&BrowserSnapshotReq {
                    profile: bad_profile.to_owned(),
                    max_tokens: 256,
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        assert!(matches!(
            rt.handle_browser_open(&BrowserOpenReq {
                profile: "default".to_owned(),
                user_agent_override: Some("a".repeat(257)),
                preview_proxy_only: true,
                allow_downloads: false,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        let many_elements = (0..257)
            .map(|i| srx_proto::BrowserElementSeedDto {
                role: "button".to_owned(),
                accessible_name: format!("b{i}"),
            })
            .collect();
        assert!(matches!(
            rt.handle_browser_navigate(&BrowserNavigateReq {
                profile: "default".to_owned(),
                url: "http://127.0.0.1/".to_owned(),
                elements: many_elements,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        for bad_tokens in [0, 32_769] {
            assert!(matches!(
                rt.handle_browser_snapshot(&BrowserSnapshotReq {
                    profile: "default".to_owned(),
                    max_tokens: bad_tokens,
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        assert!(matches!(
            rt.handle_browser_act(&BrowserActReq {
                profile: "default".to_owned(),
                target: BrowserElementRefDto {
                    handle: "@e1".to_owned(),
                    frame_epoch: 1,
                    role: "button".to_owned(),
                    accessible_name: String::new(),
                },
                action_json: "   ".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_browser_act(&BrowserActReq {
                profile: "default".to_owned(),
                target: BrowserElementRefDto {
                    handle: "@e1".to_owned(),
                    frame_epoch: 1,
                    role: "button".to_owned(),
                    accessible_name: String::new(),
                },
                action_json: "{\"k\":\"\u{202E}\"}".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_browser_add_to_chat(&BrowserAddToChatReq {
                profile: "default".to_owned(),
                handle: "bad\u{202E}h".to_owned(),
                frame_epoch: 1,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_browser_input(&BrowserInputReq {
                profile: "default".to_owned(),
                frame_epoch: 1,
                kind: "type".to_owned(),
                payload_json: "{\"t\":\"\u{202E}\"}".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn wave34_daemon_schedule_subagent_and_learn_rpcs_validate_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-wave34-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(base.join("state"), ws))?;
        let valid_uuid = uuid::Uuid::now_v7().to_string();

        assert!(matches!(
            rt.handle_schedule_create(&ScheduleCreateReq {
                repo_root: ".".to_owned(),
                cron_expr: Some("0 * * * *\u{202E}".to_owned()),
                one_shot_delay_secs: None,
                prompt_text: "Check status".to_owned(),
                autonomy_mode: None,
                egress_tier: None,
                enabled: true,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_schedule_create(&ScheduleCreateReq {
                repo_root: " \u{202E} ".to_owned(),
                cron_expr: Some("0 * * * *".to_owned()),
                one_shot_delay_secs: None,
                prompt_text: "Check status".to_owned(),
                autonomy_mode: None,
                egress_tier: None,
                enabled: true,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        let bad_uuid_bidi = format!("{valid_uuid}\u{202E}");
        let bad_uuid_nl = format!("{valid_uuid}\n");
        assert!(matches!(
            rt.handle_schedule_delete(&ScheduleIdReq {
                automation_id: bad_uuid_bidi.clone(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_schedule_toggle(&ScheduleToggleReq {
                automation_id: bad_uuid_nl.clone(),
                enabled: false,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_schedule_run_now(&ScheduleIdReq {
                automation_id: bad_uuid_nl,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        assert!(matches!(
            rt.handle_subagent_spawn(&SubagentSpawnReq {
                type_name: "../escape".to_owned(),
                role: "Researcher".to_owned(),
                prompt: "Audit".to_owned(),
                workspace_mode: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_subagent_spawn(&SubagentSpawnReq {
                type_name: "research".to_owned(),
                role: "Bad\u{202E}Role".to_owned(),
                prompt: "Audit".to_owned(),
                workspace_mode: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_subagent_spawn(&SubagentSpawnReq {
                type_name: "research".to_owned(),
                role: "Researcher".to_owned(),
                prompt: "Audit\u{202E}".to_owned(),
                workspace_mode: None,
            }),
            Err(DaemonError::BadRequest(_))
        ));

        for bad_cid in ["", "../bad", "sa-1\u{202E}", "-flag"] {
            assert!(matches!(
                rt.handle_subagent_message(&SubagentMessageReq {
                    conversation_id: bad_cid.to_owned(),
                    message: "Hello".to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }
        assert!(matches!(
            rt.handle_subagent_message(&SubagentMessageReq {
                conversation_id: "sa-000000000001".to_owned(),
                message: "Hello\u{202E}".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));

        assert!(matches!(
            rt.handle_subagent_kill(&SubagentKillReq {
                conversation_id: Some("sa-000000000001".to_owned()),
                kill_all: true,
            }),
            Err(DaemonError::BadRequest(_))
        ));
        for bad_cid in ["", "../bad", "sa-1\u{202E}"] {
            assert!(matches!(
                rt.handle_subagent_kill(&SubagentKillReq {
                    conversation_id: Some(bad_cid.to_owned()),
                    kill_all: false,
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        assert!(matches!(
            rt.handle_learn_draft(&LearnDraftReq {
                kind: "rule\u{202E}".to_owned(),
                slug: "valid-slug".to_owned(),
                title: "Title".to_owned(),
                body: "Body".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_learn_draft(&LearnDraftReq {
                kind: "rule".to_owned(),
                slug: "valid-slug\u{202E}".to_owned(),
                title: "Title".to_owned(),
                body: "Body".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_learn_draft(&LearnDraftReq {
                kind: "rule".to_owned(),
                slug: "valid-slug".to_owned(),
                title: "Bad\u{202E}Title".to_owned(),
                body: "Body".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_learn_draft(&LearnDraftReq {
                kind: "rule".to_owned(),
                slug: "valid-slug".to_owned(),
                title: "Title".to_owned(),
                body: "Bad\u{202E}Body".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));

        assert!(matches!(
            rt.handle_learn_apply(&LearnApplyReq {
                kind: "rule".to_owned(),
                slug: "valid-slug".to_owned(),
                markdown: "# Bad\u{202E}\n".to_owned(),
                confirmed_sha256_hex: "0".repeat(64),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_learn_apply(&LearnApplyReq {
                kind: "rule".to_owned(),
                slug: "valid-slug".to_owned(),
                markdown: "# Good\n\nBody\n".to_owned(),
                confirmed_sha256_hex: "not-hex".to_owned(),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_learn_apply(&LearnApplyReq {
                kind: "rule".to_owned(),
                slug: "valid-slug".to_owned(),
                markdown: "# Good\n\nBody\n".to_owned(),
                confirmed_sha256_hex: format!("{}\u{202E}", "0".repeat(63)),
            }),
            Err(DaemonError::BadRequest(_))
        ));
        assert!(matches!(
            rt.handle_learn_apply(&LearnApplyReq {
                kind: "rule".to_owned(),
                slug: "valid-slug".to_owned(),
                markdown: "# Good\n\nBody\n".to_owned(),
                confirmed_sha256_hex: "0".repeat(64),
            }),
            Err(DaemonError::Policy(_))
        ));

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn wave35_daemon_design_and_media_rpcs_validate_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srxd-wave35-{}", uuid::Uuid::now_v7()));
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws)?;
        let rt = DaemonRuntime::open(DaemonConfig::zero_config(base.join("state"), ws))?;

        for bad_req in [
            DesignOverlayToggleReq {
                toggle_modes: vec!["A\u{202E}".to_owned()],
                ..DesignOverlayToggleReq::default()
            },
            DesignOverlayToggleReq {
                toggle_modes: vec!["G\n".to_owned()],
                ..DesignOverlayToggleReq::default()
            },
            DesignOverlayToggleReq {
                grid_columns: Some(0),
                ..DesignOverlayToggleReq::default()
            },
            DesignOverlayToggleReq {
                grid_columns: Some(65),
                ..DesignOverlayToggleReq::default()
            },
            DesignOverlayToggleReq {
                grid_baseline_px: Some(0),
                ..DesignOverlayToggleReq::default()
            },
        ] {
            assert!(matches!(
                rt.handle_design_overlay_state(&bad_req),
                Err(DaemonError::BadRequest(_))
            ));
        }

        for (wt, rel) in [
            ("", "../escape.map"),
            ("", "/etc/passwd"),
            ("", "dist/app.js.map\u{202E}"),
            ("", "C:dist/app.js.map"),
            ("wt\u{202E}", "dist/app.js.map"),
            ("../wt", "dist/app.js.map"),
        ] {
            assert!(matches!(
                rt.handle_design_sourcemap_resolve(&DesignSourcemapResolveReq {
                    worktree_id: wt.to_owned(),
                    map_rel_path: rel.to_owned(),
                    generated_line: 0,
                    generated_column: 0,
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        for (wt, rel) in [
            ("wt\u{202E}", "img.png"),
            ("../wt", "img.png"),
            ("", "../secret.png"),
            ("", "img\u{202E}.png"),
        ] {
            assert!(matches!(
                rt.handle_media_stat_range(&srx_proto::MediaStatRangeReq {
                    worktree_id: wt.to_owned(),
                    rel_path: rel.to_owned(),
                }),
                Err(DaemonError::BadRequest(_))
            ));
        }

        for req in [
            srx_proto::MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "img.png".to_owned(),
                max_width: 0,
                max_height: 256,
                page_index: 0,
            },
            srx_proto::MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "img.png".to_owned(),
                max_width: 256,
                max_height: 2049,
                page_index: 0,
            },
            srx_proto::MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "doc.pdf".to_owned(),
                max_width: 256,
                max_height: 256,
                page_index: 4097,
            },
            srx_proto::MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "icon.svgz".to_owned(),
                max_width: 256,
                max_height: 256,
                page_index: 0,
            },
            srx_proto::MediaRenderPreviewReq {
                worktree_id: "wt\u{202E}".to_owned(),
                rel_path: "img.png".to_owned(),
                max_width: 256,
                max_height: 256,
                page_index: 0,
            },
        ] {
            assert!(matches!(
                rt.handle_media_render_preview(&req),
                Err(DaemonError::BadRequest(_))
            ));
        }

        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn usage_summary_counts_recorded_turn_tokens_model_and_chat_sessions() -> Result<(), DaemonError>
    {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base = std::env::temp_dir().join(format!("srxd-usage-summary-{nanos}"));
        let state_dir = base.join("state");
        let ws_dir = base.join("ws");
        std::fs::create_dir_all(&state_dir).map_err(|e| DaemonError::Store(e.to_string()))?;
        std::fs::create_dir_all(&ws_dir).map_err(|e| DaemonError::Store(e.to_string()))?;

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir))?;
        let sid = *uuid::Uuid::now_v7().as_bytes();
        {
            let db = rt
                .kernel_db
                .lock()
                .map_err(|_| DaemonError::Store("kernel_db lock poisoned".to_owned()))?;
            db.create_chat_session(
                sid,
                None,
                "/repo",
                "usage test",
                "Build",
                &format!("{:?}", rt.axes.autonomy),
                &format!("{:?}", rt.axes.sandbox),
                &format!("{:?}", rt.axes.egress),
                100,
            )
            .map_err(|e| DaemonError::Store(e.to_string()))?;
            db.record_local_usage_event(&srx_store::LocalUsageEventRecord {
                event_id: uuid::Uuid::now_v7(),
                source_tool: "opencode".to_owned(),
                session_key: uuid::Uuid::from_bytes(sid).to_string(),
                model_id: "qwen2.5-coder:14b".to_owned(),
                input_tokens: 12,
                output_tokens: 34,
                cache_read_tokens: 0,
                estimated_usd_micros: 92,
                redacted_summary: "turn:1".to_owned(),
                recorded_ns: 101,
            })
            .map_err(|e| DaemonError::Store(e.to_string()))?;
        }

        let summary = rt.handle_usage_summary()?;
        assert_eq!(summary.active_sessions, 1);
        assert_eq!(summary.prompt_tokens, 12);
        assert_eq!(summary.completion_tokens, 34);
        assert_eq!(summary.total_usd_micros, 92);
        assert_eq!(summary.active_model, "qwen2.5-coder:14b");

        drop(rt);
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }
}
