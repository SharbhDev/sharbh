//! Hierarchical `.agents/` customization discovery, plugin marketplace registry,
//! fail-closed lifecycle hooks, and sidecar manifest validation.

use crate::policy::{McpError, is_bidi_or_invisible_control, is_blocked_mcp_env_key};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Maximum manifest size accepted for `plugin.json` or sidecar manifests (`256 KiB`).
pub const MAX_CUSTOMIZATION_MANIFEST_BYTES: u64 = 256 * 1024;
/// Maximum directory depth walked during customization discovery.
pub const MAX_DISCOVERY_ANCESTORS: usize = 32;
/// Maximum plugins held in [`PluginRegistry`].
pub const MAX_REGISTERED_PLUGINS: usize = 1_024;
/// Maximum entries in `skills`, `rules`, or `mcp_servers` on a plugin manifest.
pub const MAX_PLUGIN_ITEMS_PER_FIELD: usize = 128;
/// Maximum sidecar manifests bundled inside one plugin.
pub const MAX_PLUGIN_SIDECARS: usize = 16;
/// Maximum CLI arguments permitted on one sidecar manifest.
pub const MAX_SIDECAR_ARGS: usize = 64;
/// Maximum byte length of a single sidecar argument.
pub const MAX_SIDECAR_ARG_BYTES: usize = 1_024;
/// Maximum env key entries permitted on one sidecar manifest.
pub const MAX_SIDECAR_ENV_KEYS: usize = 64;
/// Maximum permission entries permitted on one sidecar manifest.
pub const MAX_SIDECAR_PERMISSIONS: usize = 64;
/// Maximum hook commands emitted for one lifecycle event.
pub const MAX_HOOK_COMMANDS: usize = 64;
/// Maximum byte length of one lifecycle hook command.
pub const MAX_HOOK_COMMAND_BYTES: usize = 4_096;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nofollow() -> i32 {
    0x0100
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    any(target_arch = "aarch64", target_arch = "arm")
))]
const fn unix_o_nofollow() -> i32 {
    0o100000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )),
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const fn unix_o_nofollow() -> i32 {
    0o400000
}

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const fn unix_o_nonblock() -> i32 {
    0x0004
}

#[cfg(target_os = "linux")]
const fn unix_o_nonblock() -> i32 {
    0o4000
}

#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const fn unix_o_nonblock() -> i32 {
    0
}

#[cfg(unix)]
pub(crate) const fn customizations_o_nofollow_flag() -> i32 {
    unix_o_nofollow()
}

/// Trigger mode controlling progressive disclosure for rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleTrigger {
    AlwaysOn,
    ModelDecision,
    ManualOnly,
}

/// Trust precedence layer for customization files.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum CustomizationLayer {
    BuiltIn,
    GlobalDeclared,
    GlobalDiscovery,
    WorkspaceDeclared,
    WorkspaceProject,
}

/// Kind of discovered customization entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomizationKind {
    Rule,
    Skill,
    Plugin,
    Hook,
    McpConfig,
}

/// Progressive-disclosure summary of one discovered customization artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredCustomization {
    pub kind: CustomizationKind,
    pub name: String,
    pub description: String,
    pub path: PathBuf,
    pub layer: CustomizationLayer,
    pub trigger: Option<RuleTrigger>,
    pub sha256_hex: String,
}

/// Result of hierarchical customization discovery across workspace and global roots.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomizationSnapshot {
    pub rules: Vec<DiscoveredCustomization>,
    pub skills: Vec<DiscoveredCustomization>,
    pub plugins: Vec<DiscoveredCustomization>,
    pub hooks: Vec<DiscoveredCustomization>,
    pub mcp_configs: Vec<DiscoveredCustomization>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn has_unsafe_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
}

fn sanitize_discovered_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for c in raw.chars() {
        if c.is_control() || is_bidi_or_invisible_control(c) {
            continue;
        }
        if out.len() + c.len_utf8() > max_bytes {
            break;
        }
        out.push(c);
    }
    out
}

fn is_non_symlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
}

/// Maximum raw directory entries inspected per customization folder scan.
const MAX_CUSTOMIZATION_DIR_SCAN_ENTRIES: usize = 4_096;

fn sorted_child_paths(dir: &Path, limit: usize) -> Vec<PathBuf> {
    if !is_non_symlink_dir(dir) {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .take(MAX_CUSTOMIZATION_DIR_SCAN_ENTRIES)
        .filter_map(|e| {
            let p = e.path();
            let meta = fs::symlink_metadata(&p).ok()?;
            if meta.file_type().is_symlink() {
                None
            } else {
                Some(p)
            }
        })
        .collect();
    paths.sort();
    paths.truncate(limit);
    paths
}

fn read_bounded_utf8(path: &Path) -> Option<(String, String)> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_CUSTOMIZATION_MANIFEST_BYTES {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts.open(path).ok()?;
    let fmeta = file.metadata().ok()?;
    if !fmeta.file_type().is_file() || fmeta.len() > MAX_CUSTOMIZATION_MANIFEST_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return None;
        }
    }
    let mut bytes = Vec::new();
    file.take(MAX_CUSTOMIZATION_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > MAX_CUSTOMIZATION_MANIFEST_BYTES {
        return None;
    }
    let digest = sha256_hex(&bytes);
    let text = String::from_utf8(bytes).ok()?;
    Some((text, digest))
}

fn parse_frontmatter_field(md: &str, key: &str) -> Option<String> {
    let rest = md
        .strip_prefix("---\n")
        .or_else(|| md.strip_prefix("---\r\n"))?;
    let end = rest.find("\n---")?;
    let block = &rest[..end];
    let prefix = format!("{key}:");
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix(&prefix) {
            return Some(val.trim().trim_matches('"').trim_matches('\'').to_owned());
        }
    }
    None
}

fn parse_rule_trigger(md: &str, default_trigger: RuleTrigger) -> RuleTrigger {
    match parse_frontmatter_field(md, "trigger")
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("always_on") => RuleTrigger::AlwaysOn,
        Some("model_decision") => RuleTrigger::ModelDecision,
        Some("manual_only") => RuleTrigger::ManualOnly,
        _ => default_trigger,
    }
}

fn collect_root(
    root: &Path,
    layer: CustomizationLayer,
    seen_paths: &mut BTreeSet<PathBuf>,
    out: &mut CustomizationSnapshot,
) {
    if !is_non_symlink_dir(root) {
        return;
    }
    let mut push_unique = |target: &mut Vec<DiscoveredCustomization>,
                           item: DiscoveredCustomization| {
        let canon = fs::canonicalize(&item.path).unwrap_or_else(|_| item.path.clone());
        if seen_paths.insert(canon) {
            target.push(item);
        }
    };

    for rule_file in ["AGENTS.md", "GEMINI.md"] {
        let p = root.join(rule_file);
        if let Some((text, digest)) = read_bounded_utf8(&p) {
            let trigger = parse_rule_trigger(&text, RuleTrigger::AlwaysOn);
            let raw_desc = parse_frontmatter_field(&text, "description")
                .unwrap_or_else(|| format!("Workspace rule {rule_file}"));
            push_unique(
                &mut out.rules,
                DiscoveredCustomization {
                    kind: CustomizationKind::Rule,
                    name: rule_file.to_owned(),
                    description: sanitize_discovered_text(&raw_desc, 1_024),
                    path: p,
                    layer,
                    trigger: Some(trigger),
                    sha256_hex: digest,
                },
            );
        }
    }

    // The documented `.agents/` tree has priority. The bare-root layout (`rules/` or
    // `skills/` directly under `root`) applies only when `root` has no `.agents/` directory.
    // A symlinked `.agents/` does not count, so the bare layout then applies.
    let dot_agents = root.join(".agents");
    let agents_dir = if is_non_symlink_dir(&dot_agents) {
        dot_agents
    } else if is_non_symlink_dir(&root.join("rules")) || is_non_symlink_dir(&root.join("skills")) {
        root.to_path_buf()
    } else {
        return;
    };

    for p in sorted_child_paths(&agents_dir.join("rules"), 128) {
        if p.extension().and_then(|s| s.to_str()) != Some("md") {
            continue;
        }
        if let Some((text, digest)) = read_bounded_utf8(&p) {
            let raw_name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("rule");
            let raw_desc = parse_frontmatter_field(&text, "description").unwrap_or_default();
            push_unique(
                &mut out.rules,
                DiscoveredCustomization {
                    kind: CustomizationKind::Rule,
                    name: sanitize_discovered_text(raw_name, 128),
                    description: sanitize_discovered_text(&raw_desc, 1_024),
                    path: p,
                    layer,
                    trigger: Some(parse_rule_trigger(&text, RuleTrigger::ModelDecision)),
                    sha256_hex: digest,
                },
            );
        }
    }

    for dir_path in sorted_child_paths(&agents_dir.join("skills"), 128) {
        if !is_non_symlink_dir(&dir_path) {
            continue;
        }
        let p = dir_path.join("SKILL.md");
        if let Some((text, digest)) = read_bounded_utf8(&p) {
            let fallback_name = dir_path
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let raw_name = parse_frontmatter_field(&text, "name").unwrap_or(fallback_name);
            let raw_desc = parse_frontmatter_field(&text, "description").unwrap_or_default();
            push_unique(
                &mut out.skills,
                DiscoveredCustomization {
                    kind: CustomizationKind::Skill,
                    name: sanitize_discovered_text(&raw_name, 128),
                    description: sanitize_discovered_text(&raw_desc, 1_024),
                    path: p,
                    layer,
                    trigger: Some(RuleTrigger::ModelDecision),
                    sha256_hex: digest,
                },
            );
        }
    }

    for dir_path in sorted_child_paths(&agents_dir.join("plugins"), 128) {
        if !is_non_symlink_dir(&dir_path) {
            continue;
        }
        let toml_path = dir_path.join("plugin.toml");
        if let Some((text, digest)) = read_bounded_utf8(&toml_path)
            && let Ok(parsed) = crate::plugin::parse_plugin_toml(&text, &BTreeSet::new(), false)
        {
            push_unique(
                &mut out.plugins,
                DiscoveredCustomization {
                    kind: CustomizationKind::Plugin,
                    name: parsed.manifest.name,
                    description: parsed.manifest.description,
                    path: toml_path,
                    layer,
                    trigger: None,
                    sha256_hex: digest,
                },
            );
            continue;
        }
        let p = dir_path.join("plugin.json");
        if let Some((text, digest)) = read_bounded_utf8(&p)
            && let Ok(manifest) = serde_json::from_str::<PluginBundleManifest>(&text)
            && manifest.validate().is_ok()
        {
            push_unique(
                &mut out.plugins,
                DiscoveredCustomization {
                    kind: CustomizationKind::Plugin,
                    name: manifest.name,
                    description: manifest.description,
                    path: p,
                    layer,
                    trigger: None,
                    sha256_hex: digest,
                },
            );
        }
    }

    for hook_name in ["hooks.yaml", "hooks.json"] {
        let p = agents_dir.join(hook_name);
        if let Some((_text, digest)) = read_bounded_utf8(&p) {
            push_unique(
                &mut out.hooks,
                DiscoveredCustomization {
                    kind: CustomizationKind::Hook,
                    name: hook_name.to_owned(),
                    description: "Lifecycle hooks configuration".to_owned(),
                    path: p,
                    layer,
                    trigger: None,
                    sha256_hex: digest,
                },
            );
        }
    }

    let mcp_cfg = agents_dir.join("mcp_config.json");
    if let Some((_text, digest)) = read_bounded_utf8(&mcp_cfg) {
        push_unique(
            &mut out.mcp_configs,
            DiscoveredCustomization {
                kind: CustomizationKind::McpConfig,
                name: "mcp_config.json".to_owned(),
                description: "MCP server definitions".to_owned(),
                path: mcp_cfg,
                layer,
                trigger: None,
                sha256_hex: digest,
            },
        );
    }
}

/// Discovers rules, skills, plugins, hooks, and MCP configs from `cwd` up to `repo_root`
/// and optional global config roots, deduplicating by canonical file path.
pub fn discover_customizations(
    cwd: &Path,
    repo_root: &Path,
    global_roots: &[PathBuf],
) -> CustomizationSnapshot {
    let mut snapshot = CustomizationSnapshot::default();
    let mut seen = BTreeSet::new();

    let canon_root = fs::canonicalize(repo_root).ok();
    let canon_cwd = fs::canonicalize(cwd).ok();
    let inside_root = match (&canon_cwd, &canon_root) {
        (Some(cc), Some(cr)) => cc.starts_with(cr),
        _ => cwd.starts_with(repo_root),
    };

    if !inside_root {
        collect_root(
            cwd,
            CustomizationLayer::WorkspaceProject,
            &mut seen,
            &mut snapshot,
        );
    } else {
        let mut cur = Some(cwd);
        let mut steps = 0usize;
        while let Some(dir) = cur {
            if steps >= MAX_DISCOVERY_ANCESTORS {
                break;
            }
            collect_root(
                dir,
                CustomizationLayer::WorkspaceProject,
                &mut seen,
                &mut snapshot,
            );
            if let Some(ref cr) = canon_root
                && fs::canonicalize(dir).ok().as_ref() == Some(cr)
            {
                break;
            }
            if dir == repo_root {
                break;
            }
            cur = dir.parent();
            steps += 1;
        }
    }

    for g in global_roots {
        collect_root(
            g,
            CustomizationLayer::GlobalDiscovery,
            &mut seen,
            &mut snapshot,
        );
    }
    snapshot
}

/// Validated `plugins/<name>/plugin.json` bundle manifest (zero install-time script execution).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginBundleManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub sidecars: Vec<SidecarManifest>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

const fn default_true() -> bool {
    true
}

impl PluginBundleManifest {
    /// Validates schema bounds and sidecar constraints without running scripts.
    pub fn validate(&self) -> Result<(), McpError> {
        if self.id.trim().is_empty()
            || self.name.trim().is_empty()
            || self.version.trim().is_empty()
        {
            return Err(McpError::PolicyDenied {
                reason: "plugin manifest requires non-empty id, name, and version".to_owned(),
            });
        }
        if self.id.len() > 128
            || self.id.contains('/')
            || self.id.contains('\\')
            || self.id.contains("..")
            || self.id.chars().any(char::is_whitespace)
            || has_unsafe_char(&self.id)
        {
            return Err(McpError::PolicyDenied {
                reason: "plugin manifest id is invalid or exceeds 128 bytes".to_owned(),
            });
        }
        if self.name.len() > 128 || has_unsafe_char(&self.name) {
            return Err(McpError::PolicyDenied {
                reason: "plugin manifest name exceeds 128 bytes or contains unsafe chars"
                    .to_owned(),
            });
        }
        if self.version.len() > 64 || has_unsafe_char(&self.version) {
            return Err(McpError::PolicyDenied {
                reason: "plugin manifest version exceeds 64 bytes or contains unsafe chars"
                    .to_owned(),
            });
        }
        if self.description.len() > 1_024 || has_unsafe_char(&self.description) {
            return Err(McpError::PolicyDenied {
                reason: "plugin manifest description exceeds 1024 bytes or contains unsafe chars"
                    .to_owned(),
            });
        }
        if self.kind.len() > 64 || has_unsafe_char(&self.kind) {
            return Err(McpError::PolicyDenied {
                reason: "plugin manifest kind exceeds 64 bytes or contains unsafe chars".to_owned(),
            });
        }
        for (field, items) in [
            ("skills", &self.skills),
            ("rules", &self.rules),
            ("mcp_servers", &self.mcp_servers),
        ] {
            if items.len() > MAX_PLUGIN_ITEMS_PER_FIELD {
                return Err(McpError::PolicyDenied {
                    reason: format!(
                        "plugin manifest {field} exceeds {MAX_PLUGIN_ITEMS_PER_FIELD} entries"
                    ),
                });
            }
            for item in items {
                if item.trim().is_empty()
                    || item.len() > 256
                    || item.contains("..")
                    || item.starts_with('/')
                    || item.starts_with('\\')
                    || has_unsafe_char(item)
                {
                    return Err(McpError::PolicyDenied {
                        reason: format!("plugin manifest {field} contains invalid entry"),
                    });
                }
            }
        }
        if self.sidecars.len() > MAX_PLUGIN_SIDECARS {
            return Err(McpError::PolicyDenied {
                reason: format!("plugin manifest sidecars exceeds {MAX_PLUGIN_SIDECARS} entries"),
            });
        }
        for s in &self.sidecars {
            validate_sidecar_manifest(s)?;
        }
        Ok(())
    }
}

/// In-memory plugin registry supporting enable/disable and marketplace substring search.
#[derive(Clone, Debug, Default)]
pub struct PluginRegistry {
    plugins: BTreeMap<String, PluginBundleManifest>,
}

impl PluginRegistry {
    /// Creates a registry seeded with validated plugin manifests.
    pub fn new(items: Vec<PluginBundleManifest>) -> Result<Self, McpError> {
        let mut reg = Self::default();
        for item in items {
            reg.register(item)?;
        }
        Ok(reg)
    }

    /// Registers one validated plugin bundle.
    pub fn register(&mut self, manifest: PluginBundleManifest) -> Result<(), McpError> {
        manifest.validate()?;
        if !self.plugins.contains_key(&manifest.id) && self.plugins.len() >= MAX_REGISTERED_PLUGINS
        {
            return Err(McpError::PolicyDenied {
                reason: format!("plugin registry reached limit of {MAX_REGISTERED_PLUGINS}"),
            });
        }
        self.plugins.insert(manifest.id.clone(), manifest);
        Ok(())
    }

    /// Lists all registered plugins in ID order.
    pub fn list(&self) -> Vec<&PluginBundleManifest> {
        self.plugins.values().collect()
    }

    /// Enables one plugin by ID.
    pub fn enable(&mut self, id: &str) -> bool {
        if let Some(p) = self.plugins.get_mut(id) {
            p.enabled = true;
            true
        } else {
            false
        }
    }

    /// Disables one plugin by ID.
    pub fn disable(&mut self, id: &str) -> bool {
        if let Some(p) = self.plugins.get_mut(id) {
            p.enabled = false;
            true
        } else {
            false
        }
    }

    /// Searches plugins using case-insensitive substring matching over name, id, and description.
    pub fn search_marketplace(
        &self,
        queries: &[String],
        kind_filter: Option<&str>,
        limit: usize,
    ) -> Vec<&PluginBundleManifest> {
        let lowered: Vec<String> = queries
            .iter()
            .take(3)
            .map(|q| q.trim().to_ascii_lowercase())
            .filter(|q| !q.is_empty())
            .collect();
        self.plugins
            .values()
            .filter(|p| {
                if let Some(kf) = kind_filter
                    && !kf.is_empty()
                    && !kf.eq_ignore_ascii_case("all")
                    && !p.kind.eq_ignore_ascii_case(kf)
                {
                    return false;
                }
                if lowered.is_empty() {
                    return true;
                }
                let hay = format!(
                    "{} {} {}",
                    p.id.to_ascii_lowercase(),
                    p.name.to_ascii_lowercase(),
                    p.description.to_ascii_lowercase()
                );
                lowered.iter().any(|q| hay.contains(q.as_str()))
            })
            .take(limit.clamp(1, 50))
            .collect()
    }
}

/// Supported agent lifecycle hook events.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LifecycleHookEvent {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
}

/// Rule defining a command triggered on one [`LifecycleHookEvent`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleHookRule {
    pub event: LifecycleHookEvent,
    pub tool_matcher: Option<String>,
    pub command: String,
    #[serde(default)]
    pub from_user_global: bool,
    #[serde(default)]
    pub from_trusted_repo_head: bool,
}

/// Result of evaluating lifecycle hooks for an event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookDecision {
    Execute(Vec<String>),
    DeniedUntrustedRepo { event: LifecycleHookEvent },
}

/// Validates a [`LifecycleHookRule`]'s command and optional tool matcher.
pub fn validate_lifecycle_hook_rule(rule: &LifecycleHookRule) -> Result<(), McpError> {
    if rule.command.trim().is_empty()
        || rule.command.len() > MAX_HOOK_COMMAND_BYTES
        || has_unsafe_char(&rule.command)
    {
        return Err(McpError::PolicyDenied {
            reason: "hook command is empty, oversized, or contains unsafe chars".to_owned(),
        });
    }
    if let Some(ref matcher) = rule.tool_matcher
        && (matcher.trim().is_empty() || matcher.len() > 128 || has_unsafe_char(matcher))
    {
        return Err(McpError::PolicyDenied {
            reason: "hook tool_matcher is empty, oversized, or contains unsafe chars".to_owned(),
        });
    }
    Ok(())
}

/// Evaluates lifecycle hooks fail-closed: untrusted repo hooks are always denied.
pub fn evaluate_hooks_for_event(
    rules: &[LifecycleHookRule],
    event: LifecycleHookEvent,
    tool_name: Option<&str>,
    trusted_repo_head: bool,
) -> HookDecision {
    let mut commands = Vec::new();
    for rule in rules {
        if rule.event != event {
            continue;
        }
        if let Some(ref matcher) = rule.tool_matcher
            && matcher != "*"
            && tool_name != Some(matcher.as_str())
        {
            continue;
        }
        let trusted = rule.from_user_global || (rule.from_trusted_repo_head && trusted_repo_head);
        if !trusted {
            return HookDecision::DeniedUntrustedRepo { event };
        }
        if commands.len() < MAX_HOOK_COMMANDS && validate_lifecycle_hook_rule(rule).is_ok() {
            commands.push(rule.command.clone());
        }
    }
    HookDecision::Execute(commands)
}

/// Background sidecar process manifest bundled inside a global plugin.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarManifest {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env_keys: Vec<String>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub trigger_schedule_cron: Option<String>,
}

const BLOCKED_SHELL_WRAPPERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ash",
    "csh",
    "tcsh",
    "ksh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "env",
    "sudo",
    "su",
    "doas",
    "xargs",
    "osascript",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "regsvr32",
    "wsl",
];

fn is_valid_cron_expr(cron: &str) -> bool {
    let trimmed = cron.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.bytes().all(|b| (0x20..=0x7E).contains(&b))
    {
        return false;
    }
    if matches!(
        trimmed,
        "@hourly" | "@daily" | "@weekly" | "@monthly" | "@yearly" | "@annually"
    ) {
        return true;
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    fields.iter().all(|f| {
        !f.is_empty()
            && f.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b'/' | b',' | b'-'))
    })
}

/// Validates a [`SidecarManifest`], blocking shell wrappers, traversal paths, and forbidden env vars.
pub fn validate_sidecar_manifest(manifest: &SidecarManifest) -> Result<(), McpError> {
    if manifest.name.trim().is_empty() || manifest.command.trim().is_empty() {
        return Err(McpError::PolicyDenied {
            reason: "sidecar manifest requires non-empty name and command".to_owned(),
        });
    }
    if manifest.name.len() > 128 || has_unsafe_char(&manifest.name) {
        return Err(McpError::PolicyDenied {
            reason: "sidecar name exceeds 128 bytes or contains unsafe chars".to_owned(),
        });
    }
    if manifest.command.len() > 512
        || has_unsafe_char(&manifest.command)
        || manifest.command.chars().any(char::is_whitespace)
        || manifest
            .command
            .chars()
            .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$' | '<' | '>'))
    {
        return Err(McpError::PolicyDenied {
            reason: "sidecar command contains disallowed characters or exceeds 512 bytes"
                .to_owned(),
        });
    }
    if manifest.command.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(McpError::PolicyDenied {
            reason: "sidecar command must not contain '..' traversal".to_owned(),
        });
    }
    let base_raw = manifest
        .command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&manifest.command)
        .to_ascii_lowercase();
    let base_stripped = base_raw
        .strip_suffix(".exe")
        .or_else(|| base_raw.strip_suffix(".bat"))
        .or_else(|| base_raw.strip_suffix(".cmd"))
        .unwrap_or(&base_raw);
    if BLOCKED_SHELL_WRAPPERS.contains(&base_raw.as_str())
        || BLOCKED_SHELL_WRAPPERS.contains(&base_stripped)
    {
        return Err(McpError::PolicyDenied {
            reason: format!("sidecar command shell wrapper '{base_stripped}' is blocked"),
        });
    }
    if manifest.args.len() > MAX_SIDECAR_ARGS {
        return Err(McpError::PolicyDenied {
            reason: format!("sidecar args exceed {MAX_SIDECAR_ARGS} entries"),
        });
    }
    for arg in &manifest.args {
        if arg.len() > MAX_SIDECAR_ARG_BYTES || has_unsafe_char(arg) {
            return Err(McpError::PolicyDenied {
                reason: "sidecar arg exceeds size limit or contains unsafe chars".to_owned(),
            });
        }
    }
    if manifest.env_keys.len() > MAX_SIDECAR_ENV_KEYS {
        return Err(McpError::PolicyDenied {
            reason: format!("sidecar env_keys exceed {MAX_SIDECAR_ENV_KEYS} entries"),
        });
    }
    for key in &manifest.env_keys {
        if key.trim().is_empty()
            || key.len() > 128
            || key.contains('=')
            || key.chars().any(char::is_whitespace)
            || has_unsafe_char(key)
        {
            return Err(McpError::PolicyDenied {
                reason: "sidecar env key is empty, oversized, or contains unsafe chars".to_owned(),
            });
        }
        if is_blocked_mcp_env_key(key) {
            return Err(McpError::PolicyDenied {
                reason: format!("sidecar env key '{key}' is blocked"),
            });
        }
    }
    if manifest.permissions.len() > MAX_SIDECAR_PERMISSIONS {
        return Err(McpError::PolicyDenied {
            reason: format!("sidecar permissions exceed {MAX_SIDECAR_PERMISSIONS} entries"),
        });
    }
    for perm in &manifest.permissions {
        if perm.trim().is_empty() || perm.len() > 128 || has_unsafe_char(perm) {
            return Err(McpError::PolicyDenied {
                reason: "sidecar permission is empty, oversized, or contains unsafe chars"
                    .to_owned(),
            });
        }
    }
    if let Some(ref cron) = manifest.trigger_schedule_cron
        && !is_valid_cron_expr(cron)
    {
        return Err(McpError::PolicyDenied {
            reason: "sidecar trigger_schedule_cron is invalid".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hierarchical_discovery_deduplicates_and_parses_frontmatter()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = std::env::temp_dir().join(format!("srx-cust-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub = base.join("sub");
        fs::create_dir_all(sub.join(".agents/rules"))?;
        fs::create_dir_all(base.join(".agents/skills/lint"))?;
        fs::create_dir_all(base.join(".agents/plugins/demo"))?;
        fs::write(base.join("AGENTS.md"), "# Root Rules\n")?;
        fs::write(
            sub.join(".agents/rules/style.md"),
            "---\ntrigger: model_decision\ndescription: Style guide\n---\n# Style\n",
        )?;
        fs::write(
            base.join(".agents/skills/lint/SKILL.md"),
            "---\nname: lint\ndescription: Run linter\n---\n# Lint\n",
        )?;
        fs::write(
            base.join(".agents/plugins/demo/plugin.json"),
            r#"{"id":"demo","name":"Demo","version":"0.1.0","description":"Demo plugin","kind":"plugin"}"#,
        )?;
        fs::write(base.join(".agents/hooks.json"), "{}")?;

        let snap = discover_customizations(&sub, &base, std::slice::from_ref(&base));
        assert_eq!(
            snap.rules.iter().filter(|r| r.name == "AGENTS.md").count(),
            1
        );
        assert!(
            snap.rules
                .iter()
                .any(|r| r.name == "style" && r.trigger == Some(RuleTrigger::ModelDecision))
        );
        assert!(snap.skills.iter().any(|s| s.name == "lint"));
        assert!(snap.plugins.iter().any(|p| p.name == "Demo"));
        assert_eq!(snap.hooks.len(), 1);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn hooks_deny_untrusted_repo_and_sidecar_blocks_shells() {
        let rules = vec![LifecycleHookRule {
            event: LifecycleHookEvent::PreToolUse,
            tool_matcher: Some("run_command".to_owned()),
            command: "echo hi".to_owned(),
            from_user_global: false,
            from_trusted_repo_head: false,
        }];
        assert_eq!(
            evaluate_hooks_for_event(
                &rules,
                LifecycleHookEvent::PreToolUse,
                Some("run_command"),
                false
            ),
            HookDecision::DeniedUntrustedRepo {
                event: LifecycleHookEvent::PreToolUse
            }
        );

        let bad_sidecar = SidecarManifest {
            name: "bad".to_owned(),
            command: "/bin/bash".to_owned(),
            args: vec!["-c".to_owned(), "echo hi".to_owned()],
            env_keys: Vec::new(),
            permissions: Vec::new(),
            trigger_schedule_cron: None,
        };
        assert!(validate_sidecar_manifest(&bad_sidecar).is_err());

        let env_sidecar = SidecarManifest {
            name: "env-bad".to_owned(),
            command: "my-sidecar".to_owned(),
            args: Vec::new(),
            env_keys: vec!["LD_PRELOAD".to_owned()],
            permissions: Vec::new(),
            trigger_schedule_cron: None,
        };
        assert!(validate_sidecar_manifest(&env_sidecar).is_err());
    }

    #[test]
    fn plugin_registry_toggle_and_search() -> Result<(), McpError> {
        let mut reg = PluginRegistry::new(vec![PluginBundleManifest {
            id: "cf".to_owned(),
            name: "Cloudflare".to_owned(),
            version: "1.0.0".to_owned(),
            description: "Workers and D1 tooling".to_owned(),
            kind: "plugin".to_owned(),
            skills: vec!["wrangler".to_owned()],
            rules: Vec::new(),
            mcp_servers: Vec::new(),
            sidecars: Vec::new(),
            enabled: true,
        }])?;
        assert!(reg.disable("cf"));
        assert!(!reg.list()[0].enabled);
        assert!(reg.enable("cf"));
        let hits = reg.search_marketplace(&["workers".to_owned()], Some("plugin"), 5);
        assert_eq!(hits.len(), 1);
        Ok(())
    }

    #[test]
    fn discover_prefers_plugin_toml_over_legacy_plugin_json() -> Result<(), McpError> {
        let base = std::env::temp_dir().join(format!(
            "srx-plugin-toml-disc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let p_toml = base.join(".agents/plugins/demo-toml");
        let p_json = base.join(".agents/plugins/demo-json");
        let _ = fs::create_dir_all(&p_toml);
        let _ = fs::create_dir_all(&p_json);
        let _ = fs::write(
            p_toml.join("plugin.toml"),
            "schema_version = 1\nid = \"acme/toml\"\nname = \"TomlWins\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\ndescription = \"Modern\"\n",
        );
        let _ = fs::write(
            p_toml.join("plugin.json"),
            r#"{"id":"acme-old","name":"JsonLegacy","version":"0.1.0","description":"Old"}"#,
        );
        let _ = fs::write(
            p_json.join("plugin.json"),
            r#"{"id":"acme-json","name":"JsonOnly","version":"0.1.0","description":"Fallback"}"#,
        );
        let snap = discover_customizations(&base, &base, &[]);
        let names: Vec<&str> = snap.plugins.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"TomlWins"));
        assert!(!names.contains(&"JsonLegacy"));
        assert!(names.contains(&"JsonOnly"));
        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn sorted_child_paths_respects_limit_and_skips_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-mcp-custom-scan-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let a = dir.join("a.md");
        let b = dir.join("b.md");
        let c = dir.join("c.md");
        fs::write(&a, "a").unwrap_or_else(|e| panic!("write a: {e}"));
        fs::write(&b, "b").unwrap_or_else(|e| panic!("write b: {e}"));
        fs::write(&c, "c").unwrap_or_else(|e| panic!("write c: {e}"));

        #[cfg(unix)]
        {
            let link = dir.join("0-link.md");
            std::os::unix::fs::symlink(&a, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
        }

        let got = sorted_child_paths(&dir, 2);
        assert_eq!(got, vec![a, b]);
        let _ = fs::remove_dir_all(&dir);
    }
}
