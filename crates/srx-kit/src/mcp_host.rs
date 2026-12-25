//! `MCP Apps` (`ui://`) host with frame/rate caps and `.srxcap` telemetry ring (`VER-SURF-07, 33`).

use crate::SurfaceError;
use crate::secret_compat::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{
    MAX_UI_SLOT_NODES, MAX_UI_SLOT_PAYLOAD_BYTES, MAX_UI_SLOT_TEXT_BYTES, PluginCrlState,
    SurfaceKind, TrustRank, UiSlotNode, UiSlotTree,
};
use std::collections::{BTreeMap, VecDeque};

/// Maximum single `MCP Apps` message payload (`64 KiB`, `INV-SURF-04`).
pub const MAX_WIDGET_FRAME_BYTES: usize = 64 * 1024;
/// Maximum `MCP Apps` message rate (`30 msg/s`, `INV-SURF-04`).
pub const MAX_WIDGET_MSGS_PER_SEC: u32 = 30;
/// Maximum simultaneously mounted `MCP Apps` widgets.
pub const MAX_ACTIVE_WIDGET_MOUNTS: usize = 64;
/// Maximum widget title byte length.
pub const MAX_WIDGET_TITLE_BYTES: usize = 128;
/// Maximum widget MIME type byte length.
pub const MAX_WIDGET_MIME_BYTES: usize = 128;
/// Maximum TUI fallback nodes permitted in one widget manifest.
pub const MAX_WIDGET_FALLBACK_NODES: usize = 256;
/// Maximum requested capabilities permitted in one widget manifest.
pub const MAX_WIDGET_CAPABILITIES: usize = 16;
/// Maximum `.srxcap` rotating ring size (`4 MiB`, `INV-GUI-11`).
pub const MAX_SRXCAP_RING_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `.srxcap` directory retention cap (`50 MiB`, `INV-GUI-11`).
pub const MAX_SRXCAP_DIR_BYTES: usize = 50 * 1024 * 1024;

/// Validated `ui://` widget URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAppUri(pub String);

/// Least-privilege widget capability set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpAppCapability {
    CallApprovedTool,
    ReadScopedResource,
    OpenExternalLinkPrompt,
    CopyTextWithPrompt,
}

/// Structured-text fallback node rendered cleanly in `srx-tui` and `v0.1.0` `srx-ui`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TuiFallbackNode {
    Heading(String),
    Text(String),
    StatusRow {
        icon_id: String,
        label: String,
        value: String,
    },
    Table {
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    ActionButton {
        action_id: String,
        label: String,
        destructive: bool,
    },
}

/// Canonical `MCP Apps` manifest shared across Sharbh surfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpAppManifest {
    pub uri: McpAppUri,
    pub title: String,
    pub mime_type: String,
    pub max_payload_bytes: usize,
    pub requested_caps: Vec<McpAppCapability>,
    pub tui_fallback: Vec<TuiFallbackNode>,
}

impl McpAppManifest {
    /// Projects this rich host manifest into the canonical wire DTO (`FF-169`).
    pub fn to_proto(&self, mcp_server_id: &str) -> srx_proto::McpAppManifest {
        srx_proto::McpAppManifest {
            mcp_server_id: mcp_server_id.to_owned(),
            widget_uri: self.uri.0.clone(),
            title: self.title.clone(),
            max_payload_bytes: u32::try_from(self.max_payload_bytes).unwrap_or(u32::MAX),
            requires_iframe: self.mime_type == "text/html",
            fallback_schema_ver: 1,
        }
    }

    /// Reconstructs and validates a host manifest from the canonical wire DTO (`FF-169`).
    pub fn from_proto(
        proto: &srx_proto::McpAppManifest,
        tui_fallback: Vec<TuiFallbackNode>,
    ) -> Result<Self, SurfaceError> {
        validate_widget_uri(&proto.widget_uri)?;
        if proto.title.trim().is_empty()
            || proto.title.len() > MAX_WIDGET_TITLE_BYTES
            || proto
                .title
                .chars()
                .any(|c| c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c))
        {
            return Err(SurfaceError::Platform(
                "widget title is empty, oversized, or contains unsafe characters".to_owned(),
            ));
        }
        let max_bytes = proto.max_payload_bytes as usize;
        if max_bytes == 0 || max_bytes > MAX_WIDGET_FRAME_BYTES {
            return Err(SurfaceError::WidgetFrameTooLarge {
                bytes: max_bytes,
                cap: MAX_WIDGET_FRAME_BYTES,
            });
        }
        if tui_fallback.is_empty() || tui_fallback.len() > MAX_WIDGET_FALLBACK_NODES {
            return Err(SurfaceError::Platform(
                "widget manifest requires 1..=256 fallback nodes".to_owned(),
            ));
        }
        for node in &tui_fallback {
            validate_tui_fallback_node(node)?;
        }
        Ok(Self {
            uri: McpAppUri(proto.widget_uri.clone()),
            title: proto.title.clone(),
            mime_type: if proto.requires_iframe {
                "text/html".to_owned()
            } else {
                "text/plain".to_owned()
            },
            max_payload_bytes: max_bytes,
            requested_caps: Vec::new(),
            tui_fallback,
        })
    }
}

/// Capability-gated host trait for `MCP Apps` widgets.
pub trait McpAppHost: Send + Sync {
    fn mount(&mut self, manifest: McpAppManifest) -> Result<u64, SurfaceError>;
    fn handle_widget_message(
        &mut self,
        mount_id: u64,
        json_bytes: &[u8],
        window_sec: u64,
    ) -> Result<Vec<u8>, SurfaceError>;
    fn unmount(&mut self, mount_id: u64);
}

struct MountedWidget {
    manifest: McpAppManifest,
    window_sec: Option<u64>,
    msg_count: u32,
}

fn validate_fallback_text(text: &str, max_bytes: usize) -> Result<(), SurfaceError> {
    if text.len() > max_bytes
        || text
            .chars()
            .any(|c| c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c))
    {
        return Err(SurfaceError::Platform(
            "widget fallback node contains invalid or oversized text".to_owned(),
        ));
    }
    Ok(())
}

fn manifest_payload_bytes(manifest: &McpAppManifest) -> usize {
    let mut total = manifest
        .uri
        .0
        .len()
        .saturating_add(manifest.title.len())
        .saturating_add(manifest.mime_type.len());
    for node in &manifest.tui_fallback {
        let node_bytes = match node {
            TuiFallbackNode::Heading(s) | TuiFallbackNode::Text(s) => s.len(),
            TuiFallbackNode::StatusRow {
                icon_id,
                label,
                value,
            } => icon_id
                .len()
                .saturating_add(label.len())
                .saturating_add(value.len()),
            TuiFallbackNode::Table { headers, rows } => {
                let h: usize = headers
                    .iter()
                    .fold(0usize, |acc, s| acc.saturating_add(s.len()));
                let r: usize = rows.iter().fold(0usize, |acc, row| {
                    row.iter().fold(acc, |a, cell| a.saturating_add(cell.len()))
                });
                h.saturating_add(r)
            }
            TuiFallbackNode::ActionButton {
                action_id, label, ..
            } => action_id.len().saturating_add(label.len()),
        };
        total = total.saturating_add(node_bytes);
    }
    total
}

fn validate_tui_fallback_node(node: &TuiFallbackNode) -> Result<(), SurfaceError> {
    match node {
        TuiFallbackNode::Heading(s) | TuiFallbackNode::Text(s) => validate_fallback_text(s, 1_024),
        TuiFallbackNode::StatusRow {
            icon_id,
            label,
            value,
        } => {
            validate_fallback_text(icon_id, 256)?;
            validate_fallback_text(label, 256)?;
            validate_fallback_text(value, 256)
        }
        TuiFallbackNode::Table { headers, rows } => {
            if headers.len() > 32 || rows.len() > 256 {
                return Err(SurfaceError::Platform(
                    "widget fallback table exceeds dimension cap".to_owned(),
                ));
            }
            for header in headers {
                validate_fallback_text(header, 256)?;
            }
            for row in rows {
                if row.len() > 32 {
                    return Err(SurfaceError::Platform(
                        "widget fallback table row exceeds column cap".to_owned(),
                    ));
                }
                for cell in row {
                    validate_fallback_text(cell, 256)?;
                }
            }
            Ok(())
        }
        TuiFallbackNode::ActionButton {
            action_id, label, ..
        } => {
            if action_id.trim().is_empty() {
                return Err(SurfaceError::Platform(
                    "widget action button id must be non-empty".to_owned(),
                ));
            }
            validate_fallback_text(action_id, 128)?;
            validate_fallback_text(label, 128)
        }
    }
}

fn validate_widget_uri(uri: &str) -> Result<(), SurfaceError> {
    let invalid = || SurfaceError::InvalidWidgetUri {
        uri: uri.to_owned(),
    };
    if uri.len() > 256 {
        return Err(invalid());
    }
    let Some(rest) = uri.strip_prefix("ui://") else {
        return Err(invalid());
    };
    if rest.is_empty() {
        return Err(invalid());
    }
    if uri.chars().any(|c| {
        c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c) || c.is_whitespace()
    }) || uri.bytes().any(|b| matches!(b, b'\\' | b'?' | b'#' | b'@'))
    {
        return Err(invalid());
    }
    let lower = uri.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%25")
        || lower.contains("%0a")
        || lower.contains("%0d")
    {
        return Err(invalid());
    }
    if rest
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(invalid());
    }
    Ok(())
}

/// Default `MCP Apps` host enforcing `ui://`, `64 KiB` frames, and `30 msg/s` flood termination.
#[derive(Default)]
pub struct DefaultMcpAppHost {
    mounts: BTreeMap<u64, MountedWidget>,
    next_id: u64,
}

impl DefaultMcpAppHost {
    /// Creates an empty `MCP Apps` host.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the count of currently active widget mounts.
    pub fn active_count(&self) -> usize {
        self.mounts.len()
    }

    /// Returns the manifest of a mounted widget.
    pub fn manifest(&self, mount_id: u64) -> Option<&McpAppManifest> {
        self.mounts.get(&mount_id).map(|m| &m.manifest)
    }
}

impl McpAppHost for DefaultMcpAppHost {
    fn mount(&mut self, manifest: McpAppManifest) -> Result<u64, SurfaceError> {
        validate_widget_uri(&manifest.uri.0)?;
        if manifest.title.trim().is_empty()
            || manifest.title.len() > MAX_WIDGET_TITLE_BYTES
            || manifest
                .title
                .chars()
                .any(|c| c.is_control() || crate::secret_compat::is_bidi_or_invisible_control(c))
        {
            return Err(SurfaceError::Platform(
                "widget manifest title invalid".to_owned(),
            ));
        }
        if manifest.max_payload_bytes > MAX_WIDGET_FRAME_BYTES {
            return Err(SurfaceError::WidgetFrameTooLarge {
                bytes: manifest.max_payload_bytes,
                cap: MAX_WIDGET_FRAME_BYTES,
            });
        }
        if manifest.tui_fallback.len() > MAX_WIDGET_FALLBACK_NODES
            || manifest.requested_caps.len() > MAX_WIDGET_CAPABILITIES
        {
            return Err(SurfaceError::Platform(
                "widget manifest exceeds node or capability cap".to_owned(),
            ));
        }
        for node in &manifest.tui_fallback {
            validate_tui_fallback_node(node)?;
        }
        let mime = manifest.mime_type.as_str();
        if mime.trim().is_empty()
            || mime.len() > MAX_WIDGET_MIME_BYTES
            || mime.chars().any(|c| {
                c.is_control()
                    || crate::secret_compat::is_bidi_or_invisible_control(c)
                    || c == '<'
                    || c == '>'
            })
        {
            return Err(SurfaceError::Platform(
                "widget manifest mime_type rejected".to_owned(),
            ));
        }
        let essence = mime
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            essence.as_str(),
            "text/html"
                | "application/json"
                | "application/vnd.mcp-app+html"
                | "application/vnd.mcp-app+json"
                | "application/vnd.srx.fallback+json"
        ) {
            return Err(SurfaceError::Platform(
                "widget manifest mime_type rejected".to_owned(),
            ));
        }
        let estimated_bytes = manifest_payload_bytes(&manifest);
        if estimated_bytes > MAX_WIDGET_FRAME_BYTES {
            return Err(SurfaceError::WidgetFrameTooLarge {
                bytes: estimated_bytes,
                cap: MAX_WIDGET_FRAME_BYTES,
            });
        }
        if self.mounts.len() >= MAX_ACTIVE_WIDGET_MOUNTS {
            return Err(SurfaceError::Platform(format!(
                "widget mount limit reached ({MAX_ACTIVE_WIDGET_MOUNTS})"
            )));
        }
        let id = loop {
            self.next_id = self.next_id.wrapping_add(1);
            if self.next_id != 0 && !self.mounts.contains_key(&self.next_id) {
                break self.next_id;
            }
        };
        self.mounts.insert(
            id,
            MountedWidget {
                manifest,
                window_sec: None,
                msg_count: 0,
            },
        );
        Ok(id)
    }

    fn handle_widget_message(
        &mut self,
        mount_id: u64,
        json_bytes: &[u8],
        window_sec: u64,
    ) -> Result<Vec<u8>, SurfaceError> {
        if json_bytes.len() > MAX_WIDGET_FRAME_BYTES {
            return Err(SurfaceError::WidgetFrameTooLarge {
                bytes: json_bytes.len(),
                cap: MAX_WIDGET_FRAME_BYTES,
            });
        }
        let Some(entry) = self.mounts.get_mut(&mount_id) else {
            return Err(SurfaceError::Platform(format!("unknown mount {mount_id}")));
        };
        let effective_cap = if entry.manifest.max_payload_bytes == 0 {
            MAX_WIDGET_FRAME_BYTES
        } else {
            entry.manifest.max_payload_bytes.min(MAX_WIDGET_FRAME_BYTES)
        };
        if json_bytes.len() > effective_cap {
            return Err(SurfaceError::WidgetFrameTooLarge {
                bytes: json_bytes.len(),
                cap: effective_cap,
            });
        }
        match entry.window_sec {
            None => {
                entry.window_sec = Some(window_sec);
                entry.msg_count = 0;
            }
            Some(prev) if window_sec > prev => {
                entry.window_sec = Some(window_sec);
                entry.msg_count = 0;
            }
            Some(_) => {}
        }
        entry.msg_count = entry.msg_count.saturating_add(1);
        if entry.msg_count > MAX_WIDGET_MSGS_PER_SEC {
            // Terminate flooding widget immediately (INV-SURF-04, VER-SURF-07).
            self.mounts.remove(&mount_id);
            return Err(SurfaceError::WidgetRateLimited { mount_id });
        }
        let parsed: serde_json::Value = serde_json::from_slice(json_bytes)
            .map_err(|e| SurfaceError::Platform(format!("invalid widget JSON payload: {e}")))?;
        if !parsed.is_object() {
            return Err(SurfaceError::Platform(
                "widget JSON payload must be a JSON object".to_owned(),
            ));
        }
        Ok(b"{\"ok\":true}".to_vec())
    }

    fn unmount(&mut self, mount_id: u64) {
        self.mounts.remove(&mount_id);
    }
}

/// Metadata-only UI telemetry event stored in `.srxcap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiTelemetryEvent {
    pub timestamp_sec: u64,
    pub category: String,
    pub detail: String,
    pub pinned_startup: bool,
}

/// Zero-dependency metadata sink implemented by `.srxcap` (`srx-kit`).
pub trait UiTelemetrySink: Send + Sync {
    fn record(&mut self, event: UiTelemetryEvent);
}

/// Maximum retained [`ShellPerfRecord`] entries inside `SrxCapRing`.
pub const MAX_SHELL_PERF_RECORDS: usize = 32;

/// Pinned cold-boot and layout-migration telemetry recorded in `.srxcap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellBootTelemetry {
    pub ttfp_ms: u64,
    pub interactive_ms: u64,
    pub layout_migration_outcome: String,
}

/// Named shell performance metric exported in `.srxcap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellPerfMetric {
    FrameP95Us,
    DrawerOpenUs,
    DrawerSwitchUs,
    MemoryPssKib,
}

impl ShellPerfMetric {
    /// Returns the canonical metric key exported in `.srxcap`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FrameP95Us => "frame_p95_us",
            Self::DrawerOpenUs => "drawer.open_us",
            Self::DrawerSwitchUs => "drawer.switch_us",
            Self::MemoryPssKib => "memory.pss_kib",
        }
    }
}

/// Bounded shell performance sample bypassing the `1/s` non-pinned limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShellPerfRecord {
    pub metric: ShellPerfMetric,
    pub value: u64,
    pub timestamp_ms: u64,
}

/// Metadata-only `.srxcap` ring (`4 MiB` ring, `K-INV-12` scrub, `1/s` rate limit, `VER-SURF-33`).
pub struct SrxCapRing {
    startup_record: Option<UiTelemetryEvent>,
    ring: VecDeque<UiTelemetryEvent>,
    ring_bytes: usize,
    max_ring_bytes: usize,
    last_non_pinned_sec: Option<u64>,
    morph_startup_verdict: Option<crate::morph::MorphTransitionRecord>,
    morph_transitions: VecDeque<crate::morph::MorphTransitionRecord>,
    density_startup_verdict: Option<crate::density::DensityTransitionRecord>,
    density_transitions: VecDeque<crate::density::DensityTransitionRecord>,
    shell_boot_telemetry: Option<ShellBootTelemetry>,
    shell_perf_records: VecDeque<ShellPerfRecord>,
    secrets: LinearSecretMatcher,
}

impl Default for SrxCapRing {
    fn default() -> Self {
        Self::new(MAX_SRXCAP_RING_BYTES)
    }
}

impl SrxCapRing {
    /// Creates a bounded `.srxcap` capture ring.
    pub fn new(max_ring_bytes: usize) -> Self {
        Self {
            startup_record: None,
            ring: VecDeque::new(),
            ring_bytes: 0,
            max_ring_bytes: max_ring_bytes.min(MAX_SRXCAP_RING_BYTES),
            last_non_pinned_sec: None,
            morph_startup_verdict: None,
            morph_transitions: VecDeque::new(),
            density_startup_verdict: None,
            density_transitions: VecDeque::new(),
            shell_boot_telemetry: None,
            shell_perf_records: VecDeque::new(),
            secrets: LinearSecretMatcher::new(),
        }
    }

    /// Pins the startup adaptive-fidelity probe verdict (never evicted).
    pub fn record_morph_startup(&mut self, rec: crate::morph::MorphTransitionRecord) {
        if self.morph_startup_verdict.is_none() {
            self.morph_startup_verdict = Some(rec);
        }
    }

    /// Appends a [`crate::morph::MorphTransitionRecord`], bypassing the `1/s` limiter for bursts.
    pub fn record_morph_transition(&mut self, rec: crate::morph::MorphTransitionRecord) {
        if self.morph_transitions.len() >= crate::morph::MAX_MORPH_TRANSITION_RECORDS {
            self.morph_transitions.pop_front();
        }
        self.morph_transitions.push_back(rec);
    }

    /// Returns the pinned startup adaptive-fidelity verdict, if recorded.
    pub const fn morph_startup_verdict(&self) -> Option<&crate::morph::MorphTransitionRecord> {
        self.morph_startup_verdict.as_ref()
    }

    /// Returns the bounded ring of recent adaptive-fidelity transitions (up to 10).
    pub fn morph_transitions(&self) -> &VecDeque<crate::morph::MorphTransitionRecord> {
        &self.morph_transitions
    }

    /// Pins the startup UI density resolution record (never evicted).
    pub fn record_density_startup(&mut self, rec: crate::density::DensityTransitionRecord) {
        if self.density_startup_verdict.is_none() {
            self.density_startup_verdict = Some(rec);
        }
    }

    /// Appends a [`crate::density::DensityTransitionRecord`], bypassing the `1/s` limiter for bursts.
    pub fn record_density_transition(&mut self, rec: crate::density::DensityTransitionRecord) {
        if self.density_transitions.len() >= crate::density::MAX_DENSITY_TRANSITION_RECORDS {
            self.density_transitions.pop_front();
        }
        self.density_transitions.push_back(rec);
    }

    /// Returns the pinned startup UI density verdict, if recorded.
    pub const fn density_startup_verdict(
        &self,
    ) -> Option<&crate::density::DensityTransitionRecord> {
        self.density_startup_verdict.as_ref()
    }

    /// Returns the bounded ring of recent UI density transitions (up to 10).
    pub fn density_transitions(&self) -> &VecDeque<crate::density::DensityTransitionRecord> {
        &self.density_transitions
    }

    /// Pins cold-boot and layout-migration telemetry once (never evicted).
    pub fn record_boot_telemetry(&mut self, mut rec: ShellBootTelemetry) {
        if self.shell_boot_telemetry.is_some() {
            return;
        }
        let stripped =
            crate::secret_compat::strip_unsafe_before_redact(&rec.layout_migration_outcome);
        let (clean, _) = self.secrets.redact(&stripped);
        let mut single = sanitize_single_line(&clean);
        if matches!(
            self.secrets.scan(single.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            single = self.secrets.redact(&single).0;
        }
        if single.len() > 128 {
            let mut end = 128;
            while !single.is_char_boundary(end) {
                end -= 1;
            }
            single.truncate(end);
        }
        rec.layout_migration_outcome = single;
        self.shell_boot_telemetry = Some(rec);
    }

    /// Returns the pinned cold-boot shell telemetry, if recorded.
    pub const fn boot_telemetry(&self) -> Option<&ShellBootTelemetry> {
        self.shell_boot_telemetry.as_ref()
    }

    /// Appends a [`ShellPerfRecord`], bypassing the `1/s` non-pinned limiter.
    pub fn record_shell_perf(&mut self, rec: ShellPerfRecord) {
        if self.shell_perf_records.len() >= MAX_SHELL_PERF_RECORDS {
            self.shell_perf_records.pop_front();
        }
        self.shell_perf_records.push_back(rec);
    }

    /// Returns the bounded ring of recent shell performance samples.
    pub fn shell_perf_records(&self) -> &VecDeque<ShellPerfRecord> {
        &self.shell_perf_records
    }

    fn format_morph_line(tag: &str, rec: &crate::morph::MorphTransitionRecord) -> String {
        let reason = rec
            .reason
            .map_or_else(|| "none".to_owned(), |r| format!("{r:?}"));
        format!(
            "[{tag}] from={} to={} reason={} cooldown_ms={} display_hz={} pacing_hz={} p99_us={} missed={} ts_ms={}",
            rec.from.as_str(),
            rec.to.as_str(),
            reason,
            rec.cooldown_ms,
            rec.reported_display_hz,
            rec.active_pacing_hz,
            rec.p99_frame_us,
            rec.frames_missed_deadline,
            rec.timestamp_ms
        )
    }

    fn format_density_line(tag: &str, rec: &crate::density::DensityTransitionRecord) -> String {
        let clamp = rec.clamp_reason.map_or("none", |r| r.as_str());
        format!(
            "[{tag}] from={} to={} source={} clamp={} ts={} repaints={}",
            rec.from.as_str(),
            rec.to.as_str(),
            rec.source.as_str(),
            clamp,
            rec.timestamp_sec,
            rec.frame_repaint_count
        )
    }

    fn push_checked_line(&self, out: &mut Vec<String>, line: String) -> Result<(), SurfaceError> {
        if matches!(
            self.secrets.scan(line.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(SurfaceError::SecretBlocked);
        }
        out.push(line);
        Ok(())
    }

    /// Exports metadata lines after failing closed on any secret canary (`INV-GUI-11`, `VER-SURF-33`).
    pub fn export_lines(&self) -> Result<Vec<String>, SurfaceError> {
        let mut out = Vec::new();
        if let Some(s) = &self.startup_record {
            self.push_checked_line(&mut out, format!("[startup] {} {}", s.category, s.detail))?;
        }
        if let Some(m) = &self.morph_startup_verdict {
            self.push_checked_line(&mut out, Self::format_morph_line("morph_startup", m))?;
        }
        for m in &self.morph_transitions {
            self.push_checked_line(&mut out, Self::format_morph_line("morph_transition", m))?;
        }
        if let Some(d) = &self.density_startup_verdict {
            self.push_checked_line(&mut out, Self::format_density_line("density_startup", d))?;
        }
        for d in &self.density_transitions {
            self.push_checked_line(&mut out, Self::format_density_line("density_transition", d))?;
        }
        if let Some(b) = &self.shell_boot_telemetry {
            self.push_checked_line(
                &mut out,
                format!(
                    "[shell_boot] boot.ttfp_ms={} boot.interactive_ms={} layout_migration_outcome={}",
                    b.ttfp_ms, b.interactive_ms, b.layout_migration_outcome
                ),
            )?;
        }
        for p in &self.shell_perf_records {
            self.push_checked_line(
                &mut out,
                format!(
                    "[shell_perf] {}={} ts_ms={}",
                    p.metric.as_str(),
                    p.value,
                    p.timestamp_ms
                ),
            )?;
        }
        for ev in &self.ring {
            self.push_checked_line(
                &mut out,
                format!("[{}] {} {}", ev.timestamp_sec, ev.category, ev.detail),
            )?;
        }
        Ok(out)
    }

    /// Returns total buffered non-pinned ring bytes.
    pub fn ring_bytes(&self) -> usize {
        self.ring_bytes
    }
}

fn sanitize_single_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\r' || ch == '\n' {
            out.push(' ');
        } else if !ch.is_control() && !crate::secret_compat::is_bidi_or_invisible_control(ch) {
            out.push(ch);
        }
    }
    out
}

fn sanitize_telemetry_field(secrets: &LinearSecretMatcher, raw: &str) -> String {
    let stripped = crate::secret_compat::strip_unsafe_before_redact(raw);
    let collapsed = crate::components::strip_unsafe_ui_chars(&stripped);
    let (clean, _) = secrets.redact(&collapsed);
    let mut single = sanitize_single_line(&clean);
    if matches!(
        secrets.scan(single.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        single = secrets.redact(&single).0;
    }
    single
}

impl UiTelemetrySink for SrxCapRing {
    fn record(&mut self, mut event: UiTelemetryEvent) {
        if event.category.len() > MAX_SRXCAP_RING_BYTES
            || event.detail.len() > MAX_SRXCAP_RING_BYTES
        {
            return;
        }
        event.category = sanitize_telemetry_field(&self.secrets, &event.category);
        event.detail = sanitize_telemetry_field(&self.secrets, &event.detail);
        let cost = event
            .category
            .len()
            .saturating_add(event.detail.len())
            .saturating_add(16);
        if event.pinned_startup {
            if self.startup_record.is_none() && cost <= self.max_ring_bytes {
                self.startup_record = Some(event);
            }
            return;
        }
        if cost > self.max_ring_bytes {
            return;
        }
        if event.timestamp_sec > 0 {
            if self
                .last_non_pinned_sec
                .is_some_and(|prev| event.timestamp_sec <= prev)
            {
                return;
            }
            self.last_non_pinned_sec = Some(event.timestamp_sec);
        }
        while self.ring_bytes.saturating_add(cost) > self.max_ring_bytes {
            let Some(old) = self.ring.pop_front() else {
                break;
            };
            self.ring_bytes = self.ring_bytes.saturating_sub(
                old.category
                    .len()
                    .saturating_add(old.detail.len())
                    .saturating_add(16),
            );
        }
        self.ring_bytes = self.ring_bytes.saturating_add(cost);
        self.ring.push_back(event);
    }
}

/// Validates a canonical [`UiSlotTree`] against node, table, text, Bidi, and `64 KiB` payload caps (`ADR-0015`, `FF-169`).
pub fn validate_ui_slot_tree(tree: &UiSlotTree) -> Result<(), SurfaceError> {
    if tree.schema_version != 1 {
        return Err(SurfaceError::Platform(format!(
            "unsupported UiSlotTree schema_version {}",
            tree.schema_version
        )));
    }
    if tree.plugin_id.trim().is_empty()
        || tree.slot_id.trim().is_empty()
        || tree.title.trim().is_empty()
        || tree.plugin_id.contains("..")
        || tree.plugin_id.contains('\\')
        || tree.plugin_id.chars().any(char::is_whitespace)
    {
        return Err(SurfaceError::Platform(
            "UiSlotTree plugin_id, slot_id, and title must be non-empty and safe".to_owned(),
        ));
    }
    validate_plugin_id(&tree.plugin_id)?;
    validate_fallback_text(&tree.slot_id, 128)?;
    validate_fallback_text(&tree.title, MAX_WIDGET_TITLE_BYTES)?;
    if tree.nodes.len() > MAX_UI_SLOT_NODES {
        return Err(SurfaceError::Platform(format!(
            "UiSlotTree exceeds {MAX_UI_SLOT_NODES} node cap"
        )));
    }
    for node in &tree.nodes {
        match node {
            UiSlotNode::Heading(s) | UiSlotNode::Text(s) => {
                validate_fallback_text(s, MAX_UI_SLOT_TEXT_BYTES)?;
            }
            UiSlotNode::StatusRow {
                icon_id,
                label,
                value,
            } => {
                validate_fallback_text(icon_id, 256)?;
                validate_fallback_text(label, 256)?;
                validate_fallback_text(value, 256)?;
            }
            UiSlotNode::KeyValue { key, value } => {
                validate_fallback_text(key, 256)?;
                validate_fallback_text(value, MAX_UI_SLOT_TEXT_BYTES)?;
            }
            UiSlotNode::Table { headers, rows } => {
                if headers.len() > 32 || rows.len() > 256 {
                    return Err(SurfaceError::Platform(
                        "UiSlotTree table exceeds dimension cap".to_owned(),
                    ));
                }
                for h in headers {
                    validate_fallback_text(h, 256)?;
                }
                for row in rows {
                    if row.len() > 32 {
                        return Err(SurfaceError::Platform(
                            "UiSlotTree table row exceeds column cap".to_owned(),
                        ));
                    }
                    for cell in row {
                        validate_fallback_text(cell, 512)?;
                    }
                }
            }
            UiSlotNode::Diagnostic {
                severity,
                code,
                message,
            } => {
                validate_fallback_text(severity, 32)?;
                validate_fallback_text(code, 64)?;
                validate_fallback_text(message, MAX_UI_SLOT_TEXT_BYTES)?;
            }
            UiSlotNode::ActionButton {
                action_id, label, ..
            } => {
                if action_id.trim().is_empty() || label.trim().is_empty() {
                    return Err(SurfaceError::Platform(
                        "UiSlotTree ActionButton action_id and label must be non-empty".to_owned(),
                    ));
                }
                validate_fallback_text(action_id, 128)?;
                validate_fallback_text(label, 128)?;
            }
        }
    }
    let encoded = serde_json::to_vec(tree)
        .map_err(|e| SurfaceError::Platform(format!("UiSlotTree serialization failed: {e}")))?;
    if encoded.len() > MAX_UI_SLOT_PAYLOAD_BYTES {
        return Err(SurfaceError::WidgetFrameTooLarge {
            bytes: encoded.len(),
            cap: MAX_UI_SLOT_PAYLOAD_BYTES,
        });
    }
    Ok(())
}

/// Converts a [`McpAppManifest`]'s [`TuiFallbackNode`] list into a validated [`UiSlotTree`].
pub fn tui_fallback_to_ui_slot_tree(
    plugin_id: &str,
    slot_id: &str,
    manifest: &McpAppManifest,
) -> Result<UiSlotTree, SurfaceError> {
    let nodes = manifest
        .tui_fallback
        .iter()
        .map(|node| match node {
            TuiFallbackNode::Heading(s) => UiSlotNode::Heading(s.clone()),
            TuiFallbackNode::Text(s) => UiSlotNode::Text(s.clone()),
            TuiFallbackNode::StatusRow {
                icon_id,
                label,
                value,
            } => UiSlotNode::StatusRow {
                icon_id: icon_id.clone(),
                label: label.clone(),
                value: value.clone(),
            },
            TuiFallbackNode::Table { headers, rows } => UiSlotNode::Table {
                headers: headers.clone(),
                rows: rows.clone(),
            },
            TuiFallbackNode::ActionButton {
                action_id,
                label,
                destructive,
            } => UiSlotNode::ActionButton {
                action_id: action_id.clone(),
                label: label.clone(),
                destructive: *destructive,
            },
        })
        .collect();
    let tree = UiSlotTree {
        schema_version: 1,
        plugin_id: plugin_id.to_owned(),
        slot_id: slot_id.to_owned(),
        title: manifest.title.clone(),
        nodes,
    };
    validate_ui_slot_tree(&tree)?;
    Ok(tree)
}

/// Five plain-English capability buckets presented during plugin approval (`ADR-0015`, `FF-169`).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginApprovalBuckets {
    pub files: Vec<String>,
    pub network_egress: Vec<String>,
    pub commands_hooks: Vec<String>,
    pub tools_mcp: Vec<String>,
    pub ui_surfaces: Vec<String>,
}

/// Canonical approval prompt payload shared across all six Sharbh surfaces (`FF-169`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginApprovalPrompt {
    pub plugin_id: String,
    pub bundle_cas_digest: String,
    pub license_spdx: String,
    pub trust_rank: TrustRank,
    pub crl_state: PluginCrlState,
    pub publisher_age_summary: String,
    pub buckets: PluginApprovalBuckets,
}

/// Surface-specific approval plan produced by [`plan_plugin_approval_for_surface`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginApprovalSurfacePlan {
    pub can_approve: bool,
    pub prompt_mode: String,
    pub action_hint: String,
    pub requires_biometric: bool,
    pub requires_non_voice_confirm: bool,
    pub read_only_tv_chip: Option<String>,
}

fn sanitize_approval_token(raw: &str) -> String {
    let stripped = crate::secret_compat::strip_unsafe_before_redact(raw);
    let single = sanitize_single_line(&stripped);
    if single.len() <= 128 {
        return single;
    }
    let mut end = 128;
    while end > 0 && !single.is_char_boundary(end) {
        end -= 1;
    }
    single[..end].to_owned()
}

fn sanitize_cli_arg_hint(raw: &str) -> String {
    sanitize_approval_token(raw)
        .chars()
        .filter(|c| {
            !c.is_whitespace()
                && !matches!(
                    c,
                    ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '"' | '\'' | '\\'
                )
        })
        .collect()
}

fn validate_plugin_id(plugin_id: &str) -> Result<(), SurfaceError> {
    srx_proto::validate_canonical_plugin_id(plugin_id, true)
        .map_err(|msg| SurfaceError::Platform(msg.to_owned()))
}

/// Computes the canonical six-surface approval UX plan enforcing `TvKiosk` and voice invariants.
pub fn plan_plugin_approval_for_surface(
    prompt: &PluginApprovalPrompt,
    surface: SurfaceKind,
    voice_origin: bool,
) -> PluginApprovalSurfacePlan {
    let clean_plugin_id = sanitize_approval_token(&prompt.plugin_id);
    let safe_plugin_arg = sanitize_cli_arg_hint(&prompt.plugin_id);
    let safe_digest_arg = sanitize_cli_arg_hint(&prompt.bundle_cas_digest);
    let (can_approve, prompt_mode, action_hint, requires_biometric, read_only_tv_chip) =
        match surface {
            SurfaceKind::Cli => (
                true,
                "cli_command",
                format!("srx plugin approve {safe_plugin_arg} --digest {safe_digest_arg}"),
                false,
                None,
            ),
            SurfaceKind::Tui | SurfaceKind::DesktopGui => (
                true,
                "modal_alt_a",
                "Press Alt+A to approve plugin capabilities".to_owned(),
                false,
                None,
            ),
            SurfaceKind::Web => (
                true,
                "web_approval_card",
                "Approve in paired desktop or CLI session".to_owned(),
                false,
                None,
            ),
            SurfaceKind::Mobile | SurfaceKind::Tablet => (
                true,
                "biometric_card",
                "Confirm with OS biometric assertion".to_owned(),
                true,
                None,
            ),
            SurfaceKind::TvKiosk => (
                false,
                "tv_readonly_chip",
                "Use paired mobile or CLI to approve".to_owned(),
                false,
                Some(format!(
                    "Approval required on phone/CLI for {clean_plugin_id}"
                )),
            ),
        };
    PluginApprovalSurfacePlan {
        can_approve,
        prompt_mode: prompt_mode.to_owned(),
        action_hint,
        requires_biometric,
        requires_non_voice_confirm: voice_origin,
        read_only_tv_chip,
    }
}

/// Renders a validated [`UiSlotTree`] to safe plain-text lines for CLI, TUI, and screen readers.
pub fn render_ui_slot_tree_plain(tree: &UiSlotTree) -> Result<Vec<String>, SurfaceError> {
    validate_ui_slot_tree(tree)?;
    let mut lines = Vec::new();
    lines.push(format!("[{}] {}", tree.plugin_id, tree.title));
    for node in &tree.nodes {
        match node {
            UiSlotNode::Heading(text) => lines.push(format!("## {text}")),
            UiSlotNode::Text(text) => lines.push(text.clone()),
            UiSlotNode::StatusRow {
                icon_id,
                label,
                value,
            } => lines.push(format!("[{icon_id}] {label}: {value}")),
            UiSlotNode::KeyValue { key, value } => lines.push(format!("{key}: {value}")),
            UiSlotNode::Table { headers, rows } => {
                lines.push(headers.join(" | "));
                for row in rows {
                    lines.push(row.join(" | "));
                }
            }
            UiSlotNode::Diagnostic {
                severity,
                code,
                message,
            } => lines.push(format!("[{severity}:{code}] {message}")),
            UiSlotNode::ActionButton {
                action_id,
                label,
                destructive,
            } => {
                let tag = if *destructive { "!" } else { "*" };
                lines.push(format!("{tag} [{label}] ({action_id})"));
            }
        }
    }
    Ok(lines)
}

fn escape_html_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a validated [`UiSlotTree`] to escaped semantic HTML with zero scripts or event handlers.
pub fn render_ui_slot_tree_html(tree: &UiSlotTree) -> Result<String, SurfaceError> {
    validate_ui_slot_tree(tree)?;
    let mut html = format!(
        "<section data-plugin-id=\"{}\" data-slot-id=\"{}\"><h2>{}</h2>",
        escape_html_text(&tree.plugin_id),
        escape_html_text(&tree.slot_id),
        escape_html_text(&tree.title),
    );
    for node in &tree.nodes {
        match node {
            UiSlotNode::Heading(text) => {
                html.push_str(&format!("<h3>{}</h3>", escape_html_text(text)));
            }
            UiSlotNode::Text(text) => {
                html.push_str(&format!("<p>{}</p>", escape_html_text(text)));
            }
            UiSlotNode::StatusRow {
                icon_id,
                label,
                value,
            } => {
                html.push_str(&format!(
                    "<div data-icon=\"{}\"><span>{}</span><strong>{}</strong></div>",
                    escape_html_text(icon_id),
                    escape_html_text(label),
                    escape_html_text(value),
                ));
            }
            UiSlotNode::KeyValue { key, value } => {
                html.push_str(&format!(
                    "<dl><dt>{}</dt><dd>{}</dd></dl>",
                    escape_html_text(key),
                    escape_html_text(value),
                ));
            }
            UiSlotNode::Table { headers, rows } => {
                html.push_str("<table><thead><tr>");
                for h in headers {
                    html.push_str(&format!("<th>{}</th>", escape_html_text(h)));
                }
                html.push_str("</tr></thead><tbody>");
                for row in rows {
                    html.push_str("<tr>");
                    for cell in row {
                        html.push_str(&format!("<td>{}</td>", escape_html_text(cell)));
                    }
                    html.push_str("</tr>");
                }
                html.push_str("</tbody></table>");
            }
            UiSlotNode::Diagnostic {
                severity,
                code,
                message,
            } => {
                html.push_str(&format!(
                    "<div data-severity=\"{}\" data-code=\"{}\">{}</div>",
                    escape_html_text(severity),
                    escape_html_text(code),
                    escape_html_text(message),
                ));
            }
            UiSlotNode::ActionButton {
                action_id,
                label,
                destructive,
            } => {
                html.push_str(&format!(
                    "<button type=\"button\" data-action-id=\"{}\" data-destructive=\"{}\">{}</button>",
                    escape_html_text(action_id),
                    if *destructive { "true" } else { "false" },
                    escape_html_text(label),
                ));
            }
        }
    }
    html.push_str("</section>");
    Ok(html)
}

#[cfg(test)]
mod ui_slot_tests {
    use super::*;

    #[test]
    fn converts_and_validates_tui_fallback_into_ui_slot_tree() {
        let manifest = McpAppManifest {
            uri: McpAppUri("ui://acme/status".to_owned()),
            title: "Acme Status".to_owned(),
            mime_type: "text/html".to_owned(),
            max_payload_bytes: 16 * 1024,
            requested_caps: vec![McpAppCapability::ReadScopedResource],
            tui_fallback: vec![
                TuiFallbackNode::Heading("Summary".to_owned()),
                TuiFallbackNode::StatusRow {
                    icon_id: "check".to_owned(),
                    label: "Health".to_owned(),
                    value: "OK".to_owned(),
                },
                TuiFallbackNode::ActionButton {
                    action_id: "reload".to_owned(),
                    label: "Reload".to_owned(),
                    destructive: false,
                },
            ],
        };
        let tree = match tui_fallback_to_ui_slot_tree("acme/status", "main", &manifest) {
            Ok(t) => t,
            Err(e) => panic!("expected valid slot tree: {e}"),
        };
        assert_eq!(tree.nodes.len(), 3);
        assert!(validate_ui_slot_tree(&tree).is_ok());

        let mut bad = tree.clone();
        bad.title = "bad\u{202E}title".to_owned();
        assert!(validate_ui_slot_tree(&bad).is_err());

        let mut bad_ver = tree.clone();
        bad_ver.schema_version = 2;
        assert!(validate_ui_slot_tree(&bad_ver).is_err());

        let plain = match render_ui_slot_tree_plain(&tree) {
            Ok(lines) => lines,
            Err(e) => panic!("expected plain render: {e}"),
        };
        assert!(plain.iter().any(|l| l.contains("Health: OK")));

        let mut xss = tree;
        xss.nodes
            .push(UiSlotNode::Text("<script>alert(1)</script>".to_owned()));
        let html = match render_ui_slot_tree_html(&xss) {
            Ok(h) => h,
            Err(e) => panic!("expected html render: {e}"),
        };
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

        let prompt = PluginApprovalPrompt {
            plugin_id: "acme/status".to_owned(),
            bundle_cas_digest: "blake3:aa".to_owned(),
            license_spdx: "MIT".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::Fresh,
            publisher_age_summary: "72h+".to_owned(),
            buckets: PluginApprovalBuckets::default(),
        };
        assert!(plan_plugin_approval_for_surface(&prompt, SurfaceKind::Cli, false).can_approve);
        assert!(plan_plugin_approval_for_surface(&prompt, SurfaceKind::Tui, false).can_approve);
        assert!(
            plan_plugin_approval_for_surface(&prompt, SurfaceKind::DesktopGui, false).can_approve
        );
        assert!(plan_plugin_approval_for_surface(&prompt, SurfaceKind::Web, false).can_approve);
        let mob = plan_plugin_approval_for_surface(&prompt, SurfaceKind::Mobile, true);
        assert!(mob.can_approve && mob.requires_biometric && mob.requires_non_voice_confirm);
        let tab = plan_plugin_approval_for_surface(&prompt, SurfaceKind::Tablet, false);
        assert!(tab.can_approve && tab.requires_biometric && !tab.requires_non_voice_confirm);
        let tv = plan_plugin_approval_for_surface(&prompt, SurfaceKind::TvKiosk, false);
        assert!(!tv.can_approve && tv.read_only_tv_chip.is_some());
    }

    #[test]
    fn mcp_app_manifest_roundtrips_with_srx_proto() {
        let rich = McpAppManifest {
            uri: McpAppUri("ui://acme/panel".to_owned()),
            title: "Acme Panel".to_owned(),
            mime_type: "text/html".to_owned(),
            max_payload_bytes: 8 * 1024,
            requested_caps: vec![McpAppCapability::ReadScopedResource],
            tui_fallback: vec![TuiFallbackNode::Text("Ready".to_owned())],
        };
        let wire = rich.to_proto("acme-mcp");
        assert_eq!(wire.mcp_server_id, "acme-mcp");
        assert!(wire.requires_iframe);
        let round = McpAppManifest::from_proto(&wire, rich.tui_fallback.clone())
            .unwrap_or_else(|e| panic!("from_proto failed: {e}"));
        assert_eq!(round.uri.0, rich.uri.0);
        assert_eq!(round.title, rich.title);
        assert_eq!(round.mime_type, "text/html");
        assert_eq!(round.max_payload_bytes, rich.max_payload_bytes);
        assert!(tui_fallback_to_ui_slot_tree("acme/panel", "main", &round).is_ok());

        let mut bad_wire = wire;
        bad_wire.widget_uri = "https://evil.example".to_owned();
        assert!(McpAppManifest::from_proto(&bad_wire, rich.tui_fallback).is_err());
    }

    #[test]
    fn mount_cap_pinned_startup_slot_validation_and_hint_sanitization() {
        let mut host = DefaultMcpAppHost::new();
        let big_fallback = (0..100)
            .map(|_| TuiFallbackNode::Text("x".repeat(700)))
            .collect();
        let oversized = McpAppManifest {
            uri: McpAppUri("ui://acme/big".to_owned()),
            title: "Big".to_owned(),
            mime_type: "text/html".to_owned(),
            max_payload_bytes: 1024,
            requested_caps: Vec::new(),
            tui_fallback: big_fallback,
        };
        assert!(matches!(
            host.mount(oversized),
            Err(SurfaceError::WidgetFrameTooLarge { .. })
        ));

        let mut ring = SrxCapRing::new(4096);
        let mk_ev = |ts: u64, detail: &str| UiTelemetryEvent {
            timestamp_sec: ts,
            category: "boot".to_owned(),
            detail: detail.to_owned(),
            pinned_startup: true,
        };
        ring.record(mk_ev(1, "first"));
        ring.record(mk_ev(2, "dup"));
        assert!(ring.startup_record.is_some());
        assert!(ring.ring.is_empty());

        let base_tree = UiSlotTree {
            schema_version: 1,
            plugin_id: "acme/status".to_owned(),
            slot_id: "main".to_owned(),
            title: "Status".to_owned(),
            nodes: vec![UiSlotNode::ActionButton {
                action_id: "run".to_owned(),
                label: "Run".to_owned(),
                destructive: false,
            }],
        };
        assert!(validate_ui_slot_tree(&base_tree).is_ok());

        for bad_id in ["../evil", "bad id", "acme//status", "acme\u{E0001}"] {
            let mut t = base_tree.clone();
            t.plugin_id = bad_id.to_owned();
            assert!(
                validate_ui_slot_tree(&t).is_err(),
                "expected rejection: {bad_id:?}"
            );
        }
        let mut empty_btn = base_tree;
        empty_btn.nodes = vec![UiSlotNode::ActionButton {
            action_id: "   ".to_owned(),
            label: "Run".to_owned(),
            destructive: false,
        }];
        assert!(validate_ui_slot_tree(&empty_btn).is_err());

        let dirty_prompt = PluginApprovalPrompt {
            plugin_id: "acme/ok;rm -rf /\x1b[31m\n\u{202E}\u{E0001}".to_owned(),
            bundle_cas_digest: "blake3:aa$(id)\x1b[32m\n".to_owned(),
            license_spdx: "MIT".to_owned(),
            trust_rank: TrustRank::VerifiedArtifact,
            crl_state: PluginCrlState::Fresh,
            publisher_age_summary: "72h+".to_owned(),
            buckets: PluginApprovalBuckets::default(),
        };
        let cli = plan_plugin_approval_for_surface(&dirty_prompt, SurfaceKind::Cli, false);
        assert!(!cli.action_hint.contains('\x1b'));
        assert!(!cli.action_hint.contains('\n'));
        assert!(!cli.action_hint.contains('\u{202E}'));
        assert!(!cli.action_hint.contains('\u{E0001}'));
        assert!(!cli.action_hint.contains(';'));
        assert!(!cli.action_hint.contains('$'));
        let tv = plan_plugin_approval_for_surface(&dirty_prompt, SurfaceKind::TvKiosk, false);
        let chip = tv.read_only_tv_chip.unwrap_or_default();
        assert!(!chip.contains('\x1b'));
        assert!(!chip.contains('\u{E0001}'));
    }
}
