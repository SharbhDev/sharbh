//! Fail-closed sensible-defaults config resolver (`K-INV-13`) and env-ref validator (`KRN-FF-01`).

use crate::{AutonomyMode, ConfigLayer, EgressTier, KernelError, SandboxTier};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{LlmEngineMode, LlmKvQuant, StandardProfile};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

const MAX_SWARM_ALIASES: usize = 128;
const MAX_MODEL_PRESETS: usize = 64;
const MAX_ALIAS_EXPANSION_BYTES: usize = 512;
const MAX_PRESET_ROTATION: usize = 16;
const MAX_LLAMA_SERVER_PATH_BYTES: usize = 1_024;
const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;
const MAX_STYLE_IDENT_BYTES: usize = 64;

/// Built-in slash command names that user aliases cannot shadow.
pub const RESERVED_SWARM_COMMANDS: &[&str] = &[
    "hyperplan",
    "brainstorm",
    "map",
    "scout",
    "work",
    "loop",
    "goal",
    "plan",
    "review",
    "help",
    "quit",
    "exit",
    "status",
    "diff",
    "apply",
    "discard",
    "config",
    "audit",
    "roles",
    "presets",
    "aliases",
];

const FORBIDDEN_ALIAS_FLAGS: &[&str] = &[
    "--autonomy",
    "--sandbox",
    "--egress",
    "--tier3-override",
    "--tier3_override",
    "--no-verify",
    "--skip-verify",
    "--no-gpg-sign",
    "--allow-untrusted",
    "--dangerously-skip-permissions",
    "--yolo",
    "--disable-sandbox",
    "--no-sandbox",
];

/// Named `ModelIntent` preset profile under `ConfigLayer::UserGlobal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelPresetProfile {
    pub primary: String,
    #[serde(default)]
    pub rotation: Vec<String>,
    #[serde(default)]
    pub max_cost_micro_usd: Option<u64>,
}

/// Optional disabled-by-default swarm role toggles (`Observer` and `Council`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwarmRoleToggles {
    #[serde(default)]
    pub observer: bool,
    #[serde(default)]
    pub council: bool,
}

/// User-global swarm configuration (`~/.config/srx/config.toml`).
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserGlobalSwarmConfig {
    #[serde(default)]
    pub active_preset: Option<String>,
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    #[serde(default)]
    pub presets: BTreeMap<String, ModelPresetProfile>,
    #[serde(default)]
    pub roles: SwarmRoleToggles,
    #[serde(default)]
    pub org_locked_aliases: bool,
}

fn is_valid_alias_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

fn is_valid_model_id(model: &str) -> bool {
    !model.is_empty()
        && model.len() <= 128
        && !model
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
}

fn alias_target_head(expansion: &str) -> Option<&str> {
    let trimmed = expansion.trim();
    let rest = trimmed.strip_prefix('/')?;
    let head = rest.split_whitespace().next()?;
    if head.is_empty() { None } else { Some(head) }
}

/// Validates user-global `[aliases]`, `[presets]`, and `[roles]` tables (`V-SWM-06`).
pub fn validate_user_global_swarm_config(cfg: &UserGlobalSwarmConfig) -> Result<(), KernelError> {
    if cfg.aliases.len() > MAX_SWARM_ALIASES {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "alias count {} exceeds {MAX_SWARM_ALIASES}",
            cfg.aliases.len()
        )));
    }
    if cfg.presets.len() > MAX_MODEL_PRESETS {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "preset count {} exceeds {MAX_MODEL_PRESETS}",
            cfg.presets.len()
        )));
    }
    for (name, expansion) in &cfg.aliases {
        if !is_valid_alias_name(name) {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "invalid alias name `{name}`"
            )));
        }
        if RESERVED_SWARM_COMMANDS.contains(&name.as_str()) {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` shadows reserved command"
            )));
        }
        if expansion.len() > MAX_ALIAS_EXPANSION_BYTES {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` expansion exceeds {MAX_ALIAS_EXPANSION_BYTES} bytes"
            )));
        }
        if expansion
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` contains control or invisible character"
            )));
        }
        let trimmed = expansion.trim();
        if !trimmed.starts_with('/') {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` must start with `/`"
            )));
        }
        for tok in trimmed.split_whitespace() {
            let unquoted = tok.trim_matches(|c| matches!(c, '"' | '\''));
            let flag = unquoted
                .split('=')
                .next()
                .unwrap_or(unquoted)
                .to_ascii_lowercase()
                .replace('_', "-");
            if FORBIDDEN_ALIAS_FLAGS.contains(&flag.as_str()) {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "alias `{name}` contains forbidden flag `{flag}`"
                )));
            }
        }
    }

    // Enforce alias indirection depth <= 1 and zero cycles.
    for (name, expansion) in &cfg.aliases {
        let mut hops = 0usize;
        let mut seen = BTreeSet::new();
        seen.insert(name.as_str());
        let mut current = expansion.as_str();
        while let Some(target) = alias_target_head(current) {
            let Some(next) = cfg.aliases.get(target) else {
                break;
            };
            if !seen.insert(target) {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "alias cycle involving `{name}` -> `{target}`"
                )));
            }
            hops += 1;
            if hops > 1 {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "alias `{name}` exceeds max indirection depth 1"
                )));
            }
            current = next.as_str();
        }
    }

    for (preset_name, profile) in &cfg.presets {
        if preset_name.is_empty()
            || preset_name.len() > 64
            || preset_name
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
            || !is_valid_model_id(&profile.primary)
        {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "invalid preset `{preset_name}` primary model"
            )));
        }
        if profile.rotation.len() > MAX_PRESET_ROTATION {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "preset `{preset_name}` rotation exceeds {MAX_PRESET_ROTATION}"
            )));
        }
        let mut seen = BTreeSet::new();
        seen.insert(profile.primary.as_str());
        for rot in &profile.rotation {
            if !is_valid_model_id(rot) {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "invalid rotation model `{rot}` in preset `{preset_name}`"
                )));
            }
            if !seen.insert(rot.as_str()) {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "duplicate model `{rot}` in preset `{preset_name}`"
                )));
            }
        }
    }

    if let Some(ref active) = cfg.active_preset
        && !cfg.presets.contains_key(active)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "active_preset `{active}` is not defined"
        )));
    }

    Ok(())
}

/// Expands a leading `/alias` command using `ConfigLayer::UserGlobal` rules.
/// Returns `Ok(None)` when the command does not match a configured alias.
pub fn expand_user_alias(
    input: &str,
    cfg: &UserGlobalSwarmConfig,
    org_mdm_locks_aliases: bool,
) -> Result<Option<(String, String)>, KernelError> {
    let trimmed = input.trim();
    let Some(without_slash) = trimmed.strip_prefix('/') else {
        return Ok(None);
    };
    let mut parts = without_slash.splitn(2, char::is_whitespace);
    let head = parts.next().unwrap_or("");
    let rest = parts.next().map(str::trim).unwrap_or("");
    let Some(raw_target) = cfg.aliases.get(head) else {
        return Ok(None);
    };
    if org_mdm_locks_aliases || cfg.org_locked_aliases {
        return Err(KernelError::ConfigWeakenDenied(
            "aliases locked by OrgMdm".into(),
        ));
    }
    validate_user_global_swarm_config(cfg)?;

    let mut expanded = raw_target.trim().to_owned();
    if let Some(hop_head) = alias_target_head(&expanded)
        && let Some(hop_target) = cfg.aliases.get(hop_head)
    {
        let hop_rest = expanded
            .trim()
            .strip_prefix('/')
            .and_then(|s| s.split_once(char::is_whitespace))
            .map(|(_, r)| r.trim())
            .unwrap_or("");
        expanded = if hop_rest.is_empty() {
            hop_target.trim().to_owned()
        } else {
            format!("{} {hop_rest}", hop_target.trim())
        };
    }

    if !rest.is_empty() {
        expanded.push(' ');
        expanded.push_str(rest);
    }
    Ok(Some((head.to_owned(), expanded)))
}

/// Validates user-global swarm config and returns the active or overridden preset profile.
pub fn resolve_active_preset<'a>(
    cfg: &'a UserGlobalSwarmConfig,
    override_name: Option<&str>,
) -> Result<Option<(&'a str, &'a ModelPresetProfile)>, KernelError> {
    validate_user_global_swarm_config(cfg)?;
    let selected = override_name.or(cfg.active_preset.as_deref());
    let Some(name) = selected else {
        return Ok(None);
    };
    let Some((key, profile)) = cfg.presets.get_key_value(name) else {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "preset `{name}` is not defined"
        )));
    };
    Ok(Some((key.as_str(), profile)))
}

/// Switches `cfg.active_preset` to a validated existing preset name (`FF-136`).
pub fn switch_active_preset<'a>(
    cfg: &'a mut UserGlobalSwarmConfig,
    preset_name: &str,
) -> Result<&'a ModelPresetProfile, KernelError> {
    validate_user_global_swarm_config(cfg)?;
    if !cfg.presets.contains_key(preset_name) {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "preset `{preset_name}` is not defined"
        )));
    }
    cfg.active_preset = Some(preset_name.to_owned());
    cfg.presets
        .get(preset_name)
        .ok_or_else(|| KernelError::ConfigWeakenDenied(format!("preset `{preset_name}` missing")))
}

/// Effective three-axis control posture resolved across closed `ConfigLayer` precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityAxes {
    pub autonomy: AutonomyMode,
    pub sandbox: SandboxTier,
    pub egress: EgressTier,
}

impl Default for SecurityAxes {
    fn default() -> Self {
        Self {
            autonomy: AutonomyMode::PairXp,
            sandbox: SandboxTier::Tier2OsSandbox,
            egress: EgressTier::AirgapLocal,
        }
    }
}

/// Loads OS root-owned MDM policy (`ConfigLayer::OrgMdm = 4`).
pub trait MdmPolicyLoader: Send + Sync {
    fn load_org_policy(&self) -> Result<Option<String>, KernelError>;
}

/// Resolved local-first LLM configuration (`schema_version == 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    pub schema_version: u32,
    pub engine: LlmEngineMode,
    pub standard_profile: StandardProfile,
    pub weight_cache_quota_gib: u32,
    pub llama_server_path: Option<String>,
    #[serde(default)]
    pub kv_quant: LlmKvQuant,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            engine: LlmEngineMode::Interop,
            standard_profile: StandardProfile::LocalOnly,
            weight_cache_quota_gib: 16,
            llama_server_path: None,
            kv_quant: LlmKvQuant::F16,
        }
    }
}

#[derive(Default, Deserialize)]
struct PartialLlmConfig {
    schema_version: Option<u32>,
    #[serde(rename = "llm.engine")]
    engine: Option<LlmEngineMode>,
    #[serde(rename = "llm.standard_profile")]
    standard_profile: Option<StandardProfile>,
    #[serde(rename = "llm.weight_cache_quota_gib")]
    weight_cache_quota_gib: Option<u32>,
    #[serde(rename = "llm.llama_server_path")]
    llama_server_path: Option<String>,
    #[serde(rename = "llm.kv_quant")]
    kv_quant: Option<LlmKvQuant>,
}

fn is_forbidden_repo_platform_key(key: &str) -> bool {
    matches!(
        key,
        "llm.base_url"
            | "llm.zdr_required"
            | "llm.allow_dynamic_routing"
            | "llm.allow_paid_spillover"
            | "llm.allow_unsigned_mirror"
    ) || key == "llm.providers"
        || key.starts_with("llm.providers.")
        || key == "llm.aggregators"
        || key.starts_with("llm.aggregators.")
        || key == "hub"
        || key.starts_with("hub.")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayerMode {
    Unrestricted,
    TrustedRepoTightenOnly,
    OrgMdmTightenOnly,
}

fn apply_llm_layer(
    cfg: &mut LlmConfig,
    raw_json: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    let raw_obj: serde_json::Map<String, serde_json::Value> = serde_json::from_str(raw_json)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed llm config layer: {e}")))?;

    let tighten_only = mode != LayerMode::Unrestricted;
    if mode == LayerMode::TrustedRepoTightenOnly {
        for key in raw_obj.keys() {
            if is_forbidden_repo_platform_key(key) {
                return Err(KernelError::ConfigWeakenDenied(key.clone()));
            }
        }
    }

    let parsed: PartialLlmConfig = serde_json::from_value(serde_json::Value::Object(raw_obj))
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed llm config layer: {e}")))?;

    let sv = parsed.schema_version.unwrap_or(1);
    if sv != 1 {
        return Err(KernelError::ConfigWeakenDenied(
            "unsupported schema_version".into(),
        ));
    }

    if mode == LayerMode::TrustedRepoTightenOnly {
        if parsed.engine.is_some() {
            return Err(KernelError::ConfigWeakenDenied("llm.engine".into()));
        }
        if parsed.llama_server_path.is_some() {
            return Err(KernelError::ConfigWeakenDenied(
                "llm.llama_server_path".into(),
            ));
        }
        if parsed.kv_quant.is_some() {
            return Err(KernelError::ConfigWeakenDenied("llm.kv_quant".into()));
        }
    }

    if let Some(next_profile) = parsed.standard_profile {
        if tighten_only
            && cfg.standard_profile == StandardProfile::LocalOnly
            && next_profile == StandardProfile::Hybrid
        {
            return Err(KernelError::ConfigWeakenDenied(
                "llm.standard_profile".into(),
            ));
        }
        cfg.standard_profile = next_profile;
    }

    if let Some(next_quota) = parsed.weight_cache_quota_gib {
        if next_quota == 0 {
            return Err(KernelError::ConfigWeakenDenied(
                "llm.weight_cache_quota_gib must be >= 1".into(),
            ));
        }
        if tighten_only && next_quota > cfg.weight_cache_quota_gib {
            return Err(KernelError::ConfigWeakenDenied(
                "llm.weight_cache_quota_gib".into(),
            ));
        }
        cfg.weight_cache_quota_gib = next_quota;
    }

    if let Some(engine) = parsed.engine {
        cfg.engine = engine;
    }
    if let Some(kv_quant) = parsed.kv_quant {
        cfg.kv_quant = kv_quant;
    }
    if let Some(path) = parsed.llama_server_path {
        let p = Path::new(&path);
        let after_drive = if path.len() >= 2
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.as_bytes()[1] == b':'
        {
            &path[2..]
        } else {
            path.as_str()
        };
        let lower_clean = path
            .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
            .to_ascii_lowercase();
        let bad_ext = [
            ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".com", ".js", ".jse", ".wsh", ".wsf", ".hta",
            ".pif", ".scr", ".msi", ".msc", ".cpl",
        ]
        .iter()
        .any(|ext| lower_clean.ends_with(ext));
        if path.trim().is_empty()
            || path != path.trim()
            || path.len() > MAX_LLAMA_SERVER_PATH_BYTES
            || path.starts_with("\\\\")
            || path.starts_with("//")
            || after_drive.contains(':')
            || bad_ext
            || path
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
            || !p.is_absolute()
            || p.components()
                .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(KernelError::ConfigWeakenDenied(
                "llm.llama_server_path".into(),
            ));
        }
        cfg.llama_server_path = Some(path);
    }

    cfg.schema_version = sv;
    Ok(())
}

/// Minimum and maximum broker-tracked blob ring buffer bounds (`16 MiB..=32 MiB`).
const MIN_BLOB_RING_BUFFER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BLOB_RING_BUFFER_BYTES: u64 = 32 * 1024 * 1024;
/// Hard ceiling for `soft_unload` grace period aligned to `ADR-0011` (`5000 ms`).
const MAX_BLOB_SOFT_UNLOAD_GRACE_MS: u32 = 5000;

const MAX_ALLOWED_WEBSEED_HOSTS: usize = 64;

/// Resolved `[collab.blob]` configuration (`schema_version == 1`, `ADR-0016`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobConfig {
    pub schema_version: u32,
    pub enabled: bool,
    pub max_fetch_bytes: u64,
    pub cas_quota_bytes: u64,
    pub ring_buffer_bytes: u64,
    pub max_concurrent_swarms: u32,
    pub max_peers_per_swarm: u32,
    pub public_inflight_upload_ratio_bps: u32,
    pub private_seed_idle_timeout_s: u32,
    pub soft_unload_grace_ms: u32,
    #[serde(default)]
    pub allowed_webseed_hosts: Vec<String>,
}

impl Default for BlobConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            enabled: true,
            max_fetch_bytes: 16 * 1024 * 1024 * 1024,
            cas_quota_bytes: 50 * 1024 * 1024 * 1024,
            ring_buffer_bytes: 24 * 1024 * 1024,
            max_concurrent_swarms: 2,
            max_peers_per_swarm: 64,
            public_inflight_upload_ratio_bps: 10_000,
            private_seed_idle_timeout_s: 300,
            soft_unload_grace_ms: 2000,
            allowed_webseed_hosts: Vec::new(),
        }
    }
}

#[derive(Default, Deserialize)]
struct PartialBlobConfig {
    schema_version: Option<u32>,
    #[serde(rename = "collab.blob.enabled")]
    enabled: Option<bool>,
    #[serde(rename = "collab.blob.max_fetch_bytes")]
    max_fetch_bytes: Option<u64>,
    #[serde(rename = "collab.blob.cas_quota_bytes")]
    cas_quota_bytes: Option<u64>,
    #[serde(rename = "collab.blob.ring_buffer_bytes")]
    ring_buffer_bytes: Option<u64>,
    #[serde(rename = "collab.blob.max_concurrent_swarms")]
    max_concurrent_swarms: Option<u32>,
    #[serde(rename = "collab.blob.max_peers_per_swarm")]
    max_peers_per_swarm: Option<u32>,
    #[serde(rename = "collab.blob.public_inflight_upload_ratio_bps")]
    public_inflight_upload_ratio_bps: Option<u32>,
    #[serde(rename = "collab.blob.private_seed_idle_timeout_s")]
    private_seed_idle_timeout_s: Option<u32>,
    #[serde(rename = "collab.blob.soft_unload_grace_ms")]
    soft_unload_grace_ms: Option<u32>,
    #[serde(rename = "collab.blob.allowed_webseed_hosts")]
    allowed_webseed_hosts: Option<Vec<String>>,
}

fn normalize_webseed_host(raw: &str) -> Result<String, KernelError> {
    if raw.is_empty()
        || raw.len() > 253
        || raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || crate::is_invisible_format(c))
    {
        return Err(KernelError::ConfigWeakenDenied(
            "collab.blob.allowed_webseed_hosts".into(),
        ));
    }
    if raw.contains(['/', '\\', '?', '#', '@', '*']) {
        return Err(KernelError::ConfigWeakenDenied(
            "collab.blob.allowed_webseed_hosts".into(),
        ));
    }
    let lower = raw.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.allowed_webseed_hosts".into(),
            ));
        }
        return Ok(lower);
    }
    if lower.contains(':')
        || lower.starts_with('.')
        || lower.ends_with('.')
        || lower.contains("..")
        || !lower
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(KernelError::ConfigWeakenDenied(
            "collab.blob.allowed_webseed_hosts".into(),
        ));
    }
    Ok(lower)
}

fn apply_blob_layer(
    cfg: &mut BlobConfig,
    raw_json: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    let parsed: PartialBlobConfig = serde_json::from_str(raw_json).map_err(|e| {
        KernelError::ConfigWeakenDenied(format!("malformed blob config layer: {e}"))
    })?;

    let tighten_only = mode != LayerMode::Unrestricted;
    let sv = parsed.schema_version.unwrap_or(1);
    if sv != 1 {
        return Err(KernelError::ConfigWeakenDenied(
            "unsupported schema_version".into(),
        ));
    }

    if let Some(enabled) = parsed.enabled {
        if tighten_only && !cfg.enabled && enabled {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.enabled".into(),
            ));
        }
        cfg.enabled = enabled;
    }

    if let Some(v) = parsed.max_fetch_bytes {
        if v == 0 {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.max_fetch_bytes must be >= 1".into(),
            ));
        }
        if tighten_only && v > cfg.max_fetch_bytes {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.max_fetch_bytes".into(),
            ));
        }
        cfg.max_fetch_bytes = v;
    }

    if let Some(v) = parsed.cas_quota_bytes {
        if v == 0 {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.cas_quota_bytes must be >= 1".into(),
            ));
        }
        if tighten_only && v > cfg.cas_quota_bytes {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.cas_quota_bytes".into(),
            ));
        }
        cfg.cas_quota_bytes = v;
    }

    if let Some(v) = parsed.ring_buffer_bytes {
        if !(MIN_BLOB_RING_BUFFER_BYTES..=MAX_BLOB_RING_BUFFER_BYTES).contains(&v) {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.ring_buffer_bytes out of 16 MiB..=32 MiB range".into(),
            ));
        }
        if tighten_only && v > cfg.ring_buffer_bytes {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.ring_buffer_bytes".into(),
            ));
        }
        cfg.ring_buffer_bytes = v;
    }

    if let Some(v) = parsed.max_concurrent_swarms {
        if v == 0 {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.max_concurrent_swarms must be >= 1".into(),
            ));
        }
        if tighten_only && v > cfg.max_concurrent_swarms {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.max_concurrent_swarms".into(),
            ));
        }
        cfg.max_concurrent_swarms = v;
    }

    if let Some(v) = parsed.max_peers_per_swarm {
        if v == 0 {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.max_peers_per_swarm must be >= 1".into(),
            ));
        }
        if tighten_only && v > cfg.max_peers_per_swarm {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.max_peers_per_swarm".into(),
            ));
        }
        cfg.max_peers_per_swarm = v;
    }

    if let Some(v) = parsed.public_inflight_upload_ratio_bps {
        if tighten_only && v > cfg.public_inflight_upload_ratio_bps {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.public_inflight_upload_ratio_bps".into(),
            ));
        }
        cfg.public_inflight_upload_ratio_bps = v;
    }

    if let Some(v) = parsed.private_seed_idle_timeout_s {
        if tighten_only && v > cfg.private_seed_idle_timeout_s {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.private_seed_idle_timeout_s".into(),
            ));
        }
        cfg.private_seed_idle_timeout_s = v;
    }

    if let Some(v) = parsed.soft_unload_grace_ms {
        if v > MAX_BLOB_SOFT_UNLOAD_GRACE_MS {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.soft_unload_grace_ms exceeds 5000 ms".into(),
            ));
        }
        if tighten_only && v > cfg.soft_unload_grace_ms {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.soft_unload_grace_ms".into(),
            ));
        }
        cfg.soft_unload_grace_ms = v;
    }

    if let Some(raw_hosts) = parsed.allowed_webseed_hosts {
        if raw_hosts.len() > MAX_ALLOWED_WEBSEED_HOSTS {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.allowed_webseed_hosts".into(),
            ));
        }
        let mut normalized = Vec::with_capacity(raw_hosts.len());
        for raw in &raw_hosts {
            let host = normalize_webseed_host(raw)?;
            if !normalized.contains(&host) {
                normalized.push(host);
            }
        }
        if tighten_only
            && normalized
                .iter()
                .any(|h| !cfg.allowed_webseed_hosts.contains(h))
        {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.allowed_webseed_hosts".into(),
            ));
        }
        cfg.allowed_webseed_hosts = normalized;
    }

    cfg.schema_version = sv;
    Ok(())
}

/// Flattens nested `[llm]` and `[collab.blob]` TOML keys into dotted canonical RFC 8785 JCS JSON.
pub fn toml_to_jcs(raw_toml: &str) -> Result<String, KernelError> {
    if raw_toml.len() > MAX_CONFIG_TOML_BYTES {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "TOML config exceeds {MAX_CONFIG_TOML_BYTES} byte limit"
        )));
    }
    let val = toml::from_str::<toml::Value>(raw_toml)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    let mut map = serde_json::Map::new();
    if let Some(root) = val.as_table() {
        if let Some(sv) = root.get("schema_version") {
            let json_sv = serde_json::to_value(sv)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("schema_version: {e}")))?;
            map.insert("schema_version".to_owned(), json_sv);
        }
        for (k, v) in root {
            if matches!(
                k.as_str(),
                "autonomy" | "sandbox" | "egress" | "tier3_override"
            ) || k.starts_with("llm.")
                || k.starts_with("collab.blob.")
                || k.starts_with("collab.proximity.")
                || k.starts_with("hooks.")
                || k.starts_with("telemetry.")
                || k.starts_with("mcp.")
                || k == "hub"
                || k.starts_with("hub.")
                || k == "surface"
                || k.starts_with("surface.")
                || k == "ui"
                || k.starts_with("ui.")
            {
                let json_v = serde_json::to_value(v)
                    .map_err(|e| KernelError::ConfigWeakenDenied(format!("{k}: {e}")))?;
                map.insert(k.clone(), json_v);
            }
        }
        if let Some(hooks_tbl) = root.get("hooks").and_then(toml::Value::as_table) {
            for (k, v) in hooks_tbl {
                if !v.is_table() {
                    let json_v = serde_json::to_value(v)
                        .map_err(|e| KernelError::ConfigWeakenDenied(format!("hooks.{k}: {e}")))?;
                    map.insert(format!("hooks.{k}"), json_v);
                }
            }
        }
        if let Some(otlp_tbl) = root
            .get("telemetry")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("otlp"))
            .and_then(toml::Value::as_table)
            && let Some(enabled) = otlp_tbl.get("enabled")
        {
            let json_v = serde_json::to_value(enabled).map_err(|e| {
                KernelError::ConfigWeakenDenied(format!("telemetry.otlp.enabled: {e}"))
            })?;
            map.insert("telemetry.otlp.enabled".to_owned(), json_v);
        }
        if let Some(mcp_tbl) = root.get("mcp").and_then(toml::Value::as_table)
            && let Some(endpoints) = mcp_tbl.get("endpoints")
        {
            let json_v = serde_json::to_value(endpoints)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("mcp.endpoints: {e}")))?;
            map.insert("mcp.endpoints".to_owned(), json_v);
        }
        if let Some(blob_tbl) = root
            .get("collab")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("blob"))
            .and_then(toml::Value::as_table)
        {
            for key in [
                "enabled",
                "max_fetch_bytes",
                "cas_quota_bytes",
                "ring_buffer_bytes",
                "max_concurrent_swarms",
                "max_peers_per_swarm",
                "public_inflight_upload_ratio_bps",
                "private_seed_idle_timeout_s",
                "soft_unload_grace_ms",
                "allowed_webseed_hosts",
            ] {
                if let Some(v) = blob_tbl.get(key) {
                    let json_v = serde_json::to_value(v).map_err(|e| {
                        KernelError::ConfigWeakenDenied(format!("collab.blob.{key}: {e}"))
                    })?;
                    map.insert(format!("collab.blob.{key}"), json_v);
                }
            }
        }
        if let Some(prox_tbl) = root
            .get("collab")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("proximity"))
            .and_then(toml::Value::as_table)
        {
            for key in [
                "posture",
                "default_ttl_secs",
                "max_ttl_secs",
                "max_payload_bytes",
                "confirm_large_threshold_bytes",
            ] {
                if let Some(v) = prox_tbl.get(key) {
                    let json_v = serde_json::to_value(v).map_err(|e| {
                        KernelError::ConfigWeakenDenied(format!("collab.proximity.{key}: {e}"))
                    })?;
                    map.insert(format!("collab.proximity.{key}"), json_v);
                }
            }
        }
        if let Some(llm_tbl) = root.get("llm").and_then(toml::Value::as_table) {
            for key in [
                "engine",
                "standard_profile",
                "weight_cache_quota_gib",
                "llama_server_path",
                "kv_quant",
                "base_url",
                "zdr_required",
                "allow_dynamic_routing",
                "allow_paid_spillover",
                "allow_unsigned_mirror",
                "providers",
                "aggregators",
            ] {
                if let Some(v) = llm_tbl.get(key) {
                    let json_v = serde_json::to_value(v)
                        .map_err(|e| KernelError::ConfigWeakenDenied(format!("llm.{key}: {e}")))?;
                    map.insert(format!("llm.{key}"), json_v);
                }
            }
        }
    }
    crate::to_jcs(&serde_json::Value::Object(map))
}

/// Converts a repository `.srx/config.toml` into canonical JCS containing only
/// `PartialConfig`-compatible security keys (omitting `schema_version` and non-security tables).
pub fn repo_config_toml_to_jcs(raw_toml: &str) -> Result<String, KernelError> {
    if raw_toml.len() > MAX_CONFIG_TOML_BYTES {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "TOML config exceeds {MAX_CONFIG_TOML_BYTES} byte limit"
        )));
    }
    let val = toml::from_str::<toml::Value>(raw_toml)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    let mut map = serde_json::Map::new();
    if let Some(root) = val.as_table() {
        for (k, v) in root {
            if matches!(
                k.as_str(),
                "autonomy"
                    | "sandbox"
                    | "egress"
                    | "tier3_override"
                    | "hooks.fail_closed"
                    | "telemetry.otlp.enabled"
                    | "mcp.endpoints"
                    | "llm.base_url"
            ) {
                let json_v = serde_json::to_value(v)
                    .map_err(|e| KernelError::ConfigWeakenDenied(format!("{k}: {e}")))?;
                map.insert(k.clone(), json_v);
            }
        }
        if let Some(fail_closed) = root
            .get("hooks")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("fail_closed"))
        {
            let json_v = serde_json::to_value(fail_closed)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("hooks.fail_closed: {e}")))?;
            map.insert("hooks.fail_closed".to_owned(), json_v);
        }
        if let Some(enabled) = root
            .get("telemetry")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("otlp"))
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("enabled"))
        {
            let json_v = serde_json::to_value(enabled).map_err(|e| {
                KernelError::ConfigWeakenDenied(format!("telemetry.otlp.enabled: {e}"))
            })?;
            map.insert("telemetry.otlp.enabled".to_owned(), json_v);
        }
        if let Some(endpoints) = root
            .get("mcp")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("endpoints"))
        {
            let json_v = serde_json::to_value(endpoints)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("mcp.endpoints: {e}")))?;
            map.insert("mcp.endpoints".to_owned(), json_v);
        }
        if let Some(base_url) = root
            .get("llm")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("base_url"))
        {
            let json_v = serde_json::to_value(base_url)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("llm.base_url: {e}")))?;
            map.insert("llm.base_url".to_owned(), json_v);
        }
    }
    crate::to_jcs(&serde_json::Value::Object(map))
}

/// Updates `[llm] engine` in a TOML document using `toml_edit`, preserving formatting.
pub fn set_llm_engine_in_toml(
    raw_toml: &str,
    engine: LlmEngineMode,
) -> Result<String, KernelError> {
    let mut doc = raw_toml
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    if !doc.contains_key("llm") {
        doc["llm"] = toml_edit::table();
    } else if !doc["llm"].is_table() {
        return Err(KernelError::ConfigWeakenDenied(
            "llm must be a TOML table".into(),
        ));
    }
    let val = match engine {
        LlmEngineMode::Interop => "interop",
        LlmEngineMode::LocalInfer => "local_infer",
    };
    doc["llm"]["engine"] = toml_edit::value(val);
    Ok(doc.to_string())
}

/// Updates `[llm] kv_quant` in a TOML document using `toml_edit`, preserving formatting.
pub fn set_llm_kv_quant_in_toml(
    raw_toml: &str,
    kv_quant: LlmKvQuant,
) -> Result<String, KernelError> {
    let mut doc = raw_toml
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    if !doc.contains_key("llm") {
        doc["llm"] = toml_edit::table();
    } else if !doc["llm"].is_table() {
        return Err(KernelError::ConfigWeakenDenied(
            "llm must be a TOML table".into(),
        ));
    }
    doc["llm"]["kv_quant"] = toml_edit::value(kv_quant.as_str());
    Ok(doc.to_string())
}

pub trait ConfigResolver: Send + Sync {
    fn resolve(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<SecurityAxes, KernelError>;
    fn explain_defaults(&self) -> Vec<(String, String, ConfigLayer)>;

    /// Resolves `LlmConfig` across fail-closed layer precedence (`TrustedRepo` and `OrgMdm` tighten-only).
    fn resolve_llm(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<LlmConfig, KernelError> {
        let mut cfg = LlmConfig::default();
        if let Some(raw) = user_global_jcs {
            apply_llm_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_llm_layer(&mut cfg, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_llm_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_llm_layer(&mut cfg, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        Ok(cfg)
    }

    /// Resolves `BlobConfig` across fail-closed layer precedence (`TrustedRepo` and `OrgMdm` tighten-only).
    fn resolve_blob(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<BlobConfig, KernelError> {
        let mut cfg = BlobConfig::default();
        if let Some(raw) = user_global_jcs {
            apply_blob_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_blob_layer(&mut cfg, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_blob_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_blob_layer(&mut cfg, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        Ok(cfg)
    }

    /// Resolves `ProximityConfig` across fail-closed layer precedence (`ADR-0018`).
    fn resolve_proximity(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<ProximityConfig, KernelError> {
        let mut cfg = ProximityConfig::default();
        if let Some(raw) = user_global_jcs {
            apply_proximity_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_proximity_layer(&mut cfg, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_proximity_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_proximity_layer(&mut cfg, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        Ok(cfg)
    }
}

/// Resolved `[collab.proximity]` configuration (`schema_version == 1`, `ADR-0018`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProximityConfig {
    pub schema_version: u32,
    pub posture: crate::ProximityPosture,
    pub default_ttl_secs: u64,
    pub max_ttl_secs: u64,
    pub max_payload_bytes: u64,
    pub confirm_large_threshold_bytes: u64,
}

impl Default for ProximityConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            posture: crate::ProximityPosture::Disabled,
            default_ttl_secs: 14_400,
            max_ttl_secs: 86_400,
            max_payload_bytes: 262_144,
            confirm_large_threshold_bytes: 65_536,
        }
    }
}

#[derive(Default, Deserialize)]
struct PartialProximityConfig {
    schema_version: Option<u32>,
    #[serde(rename = "collab.proximity.posture")]
    posture: Option<String>,
    #[serde(rename = "collab.proximity.default_ttl_secs")]
    default_ttl_secs: Option<u64>,
    #[serde(rename = "collab.proximity.max_ttl_secs")]
    max_ttl_secs: Option<u64>,
    #[serde(rename = "collab.proximity.max_payload_bytes")]
    max_payload_bytes: Option<u64>,
    #[serde(rename = "collab.proximity.confirm_large_threshold_bytes")]
    confirm_large_threshold_bytes: Option<u64>,
}

fn parse_proximity_posture(raw: &str) -> Result<crate::ProximityPosture, KernelError> {
    match raw.to_ascii_lowercase().as_str() {
        "disabled" => Ok(crate::ProximityPosture::Disabled),
        "pairedteamdtn" | "paired_team_dtn" => Ok(crate::ProximityPosture::PairedTeamDtn),
        "carrierrelay" | "carrier_relay" => Err(KernelError::ConfigWeakenDenied(
            "collab.proximity.posture=CarrierRelay is reserved and rejected in v1".into(),
        )),
        other => Err(KernelError::ConfigWeakenDenied(format!(
            "invalid collab.proximity.posture `{other}`"
        ))),
    }
}

fn apply_proximity_layer(
    cfg: &mut ProximityConfig,
    raw_json: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    const HARD_MAX_TTL_SECS: u64 = 86_400;
    const HARD_MAX_PAYLOAD_BYTES: u64 = 262_144;

    let parsed: PartialProximityConfig = serde_json::from_str(raw_json).map_err(|e| {
        KernelError::ConfigWeakenDenied(format!("malformed proximity config layer: {e}"))
    })?;
    let tighten_only = mode != LayerMode::Unrestricted;
    if parsed.schema_version.unwrap_or(1) != 1 {
        return Err(KernelError::ConfigWeakenDenied(
            "unsupported schema_version".into(),
        ));
    }

    if let Some(ref raw_posture) = parsed.posture {
        let next = parse_proximity_posture(raw_posture)?;
        if tighten_only
            && cfg.posture == crate::ProximityPosture::Disabled
            && next != crate::ProximityPosture::Disabled
        {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.posture".into(),
            ));
        }
        cfg.posture = next;
    }

    if let Some(v) = parsed.max_ttl_secs {
        if v == 0 || v > HARD_MAX_TTL_SECS {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.max_ttl_secs out of bounds (1..=86400)".into(),
            ));
        }
        if tighten_only && v > cfg.max_ttl_secs {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.max_ttl_secs".into(),
            ));
        }
        cfg.max_ttl_secs = v;
    }

    if let Some(v) = parsed.default_ttl_secs {
        if v == 0 || v > cfg.max_ttl_secs {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.default_ttl_secs exceeds max_ttl_secs".into(),
            ));
        }
        if tighten_only && v > cfg.default_ttl_secs {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.default_ttl_secs".into(),
            ));
        }
        cfg.default_ttl_secs = v;
    }

    if let Some(v) = parsed.max_payload_bytes {
        if v == 0 || v > HARD_MAX_PAYLOAD_BYTES {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.max_payload_bytes out of bounds (1..=262144)".into(),
            ));
        }
        if tighten_only && v > cfg.max_payload_bytes {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.max_payload_bytes".into(),
            ));
        }
        cfg.max_payload_bytes = v;
    }

    if let Some(v) = parsed.confirm_large_threshold_bytes {
        if v > cfg.max_payload_bytes {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.confirm_large_threshold_bytes exceeds max_payload_bytes".into(),
            ));
        }
        if tighten_only && v > cfg.confirm_large_threshold_bytes {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.proximity.confirm_large_threshold_bytes".into(),
            ));
        }
        cfg.confirm_large_threshold_bytes = v;
    }

    if cfg.default_ttl_secs > cfg.max_ttl_secs {
        cfg.default_ttl_secs = cfg.max_ttl_secs;
    }
    if cfg.confirm_large_threshold_bytes > cfg.max_payload_bytes {
        cfg.confirm_large_threshold_bytes = cfg.max_payload_bytes;
    }
    Ok(())
}

/// Resolved `[mesh]` configuration (`schema_version == 1`, `design/mesh.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    pub schema_version: u32,
    pub enabled: bool,
    pub donor_profile: crate::DonorProfile,
    pub private_scope: crate::MeshPrivateScope,
    pub relay_transfer_cap_mib: u32,
    pub relay_daily_cap_mib: u32,
    pub probe_timeout_ms: u32,
    pub max_mesh_retries: u8,
    pub cooldown_secs: u32,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            enabled: false,
            donor_profile: crate::DonorProfile::Off,
            private_scope: crate::MeshPrivateScope::LocalOnly,
            relay_transfer_cap_mib: 16,
            relay_daily_cap_mib: 256,
            probe_timeout_ms: 250,
            max_mesh_retries: 2,
            cooldown_secs: 60,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialMeshConfig {
    schema_version: Option<u32>,
    enabled: Option<bool>,
    donor_profile: Option<crate::DonorProfile>,
    private_scope: Option<crate::MeshPrivateScope>,
    relay_transfer_cap_mib: Option<u32>,
    relay_daily_cap_mib: Option<u32>,
    probe_timeout_ms: Option<u32>,
    max_mesh_retries: Option<u8>,
    cooldown_secs: Option<u32>,
}

fn donor_profile_rank(profile: crate::DonorProfile) -> u8 {
    match profile {
        crate::DonorProfile::Off => 0,
        crate::DonorProfile::Opportunistic => 1,
        crate::DonorProfile::Dedicated => 2,
    }
}

fn apply_mesh_layer(
    cfg: &mut MeshConfig,
    raw_json: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    const HARD_MAX_RELAY_TRANSFER_CAP_MIB: u32 = 1_024;
    const HARD_MAX_RELAY_DAILY_CAP_MIB: u32 = 16_384;
    const HARD_MAX_PROBE_TIMEOUT_MS: u32 = 10_000;
    const HARD_MAX_MESH_RETRIES: u8 = 10;
    const HARD_MIN_COOLDOWN_SECS: u32 = 1;
    const HARD_MAX_COOLDOWN_SECS: u32 = 86_400;

    let parsed: PartialMeshConfig = serde_json::from_str(raw_json).map_err(|e| {
        KernelError::ConfigWeakenDenied(format!("malformed mesh config layer: {e}"))
    })?;
    if parsed.schema_version.unwrap_or(1) != 1 {
        return Err(KernelError::ConfigWeakenDenied(
            "unsupported mesh schema_version".into(),
        ));
    }

    // Validate hard bounds in every mode before applying layer semantics.
    if let Some(v) = parsed.relay_daily_cap_mib
        && (v == 0 || v > HARD_MAX_RELAY_DAILY_CAP_MIB)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "mesh.relay_daily_cap_mib out of bounds (1..={HARD_MAX_RELAY_DAILY_CAP_MIB})"
        )));
    }
    if let Some(v) = parsed.relay_transfer_cap_mib
        && (v == 0 || v > HARD_MAX_RELAY_TRANSFER_CAP_MIB)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "mesh.relay_transfer_cap_mib out of bounds (1..={HARD_MAX_RELAY_TRANSFER_CAP_MIB})"
        )));
    }
    if let Some(v) = parsed.probe_timeout_ms
        && (v == 0 || v > HARD_MAX_PROBE_TIMEOUT_MS)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "mesh.probe_timeout_ms out of bounds (1..={HARD_MAX_PROBE_TIMEOUT_MS})"
        )));
    }
    if let Some(v) = parsed.max_mesh_retries
        && v > HARD_MAX_MESH_RETRIES
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "mesh.max_mesh_retries out of bounds (0..={HARD_MAX_MESH_RETRIES})"
        )));
    }
    if let Some(v) = parsed.cooldown_secs
        && !(HARD_MIN_COOLDOWN_SECS..=HARD_MAX_COOLDOWN_SECS).contains(&v)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "mesh.cooldown_secs out of bounds ({HARD_MIN_COOLDOWN_SECS}..={HARD_MAX_COOLDOWN_SECS})"
        )));
    }

    match mode {
        LayerMode::Unrestricted => {
            if let Some(enabled) = parsed.enabled {
                cfg.enabled = enabled;
            }
            if let Some(profile) = parsed.donor_profile {
                cfg.donor_profile = profile;
            }
            if let Some(scope) = parsed.private_scope {
                cfg.private_scope = scope;
            }
            // Apply daily cap before transfer cap so cross-field check uses effective daily cap.
            if let Some(v) = parsed.relay_daily_cap_mib {
                cfg.relay_daily_cap_mib = v;
            }
            if let Some(v) = parsed.relay_transfer_cap_mib {
                if v > cfg.relay_daily_cap_mib {
                    return Err(KernelError::ConfigWeakenDenied(
                        "mesh.relay_transfer_cap_mib exceeds relay_daily_cap_mib".into(),
                    ));
                }
                cfg.relay_transfer_cap_mib = v;
            }
            if let Some(v) = parsed.probe_timeout_ms {
                cfg.probe_timeout_ms = v;
            }
            if let Some(v) = parsed.max_mesh_retries {
                cfg.max_mesh_retries = v;
            }
            if let Some(v) = parsed.cooldown_secs {
                cfg.cooldown_secs = v;
            }
        }
        LayerMode::TrustedRepoTightenOnly => {
            if let Some(enabled) = parsed.enabled {
                if !cfg.enabled && enabled {
                    return Err(KernelError::ConfigWeakenDenied("mesh.enabled".into()));
                }
                cfg.enabled = enabled;
            }
            if let Some(profile) = parsed.donor_profile {
                if donor_profile_rank(profile) > donor_profile_rank(cfg.donor_profile) {
                    return Err(KernelError::ConfigWeakenDenied("mesh.donor_profile".into()));
                }
                cfg.donor_profile = profile;
            }
            if let Some(scope) = parsed.private_scope {
                if cfg.private_scope == crate::MeshPrivateScope::LocalOnly
                    && scope == crate::MeshPrivateScope::PersonalFleet
                {
                    return Err(KernelError::ConfigWeakenDenied("mesh.private_scope".into()));
                }
                cfg.private_scope = scope;
            }
            if let Some(v) = parsed.relay_daily_cap_mib {
                if v > cfg.relay_daily_cap_mib {
                    return Err(KernelError::ConfigWeakenDenied(
                        "mesh.relay_daily_cap_mib".into(),
                    ));
                }
                cfg.relay_daily_cap_mib = v;
            }
            if let Some(v) = parsed.relay_transfer_cap_mib {
                if v > cfg.relay_transfer_cap_mib || v > cfg.relay_daily_cap_mib {
                    return Err(KernelError::ConfigWeakenDenied(
                        "mesh.relay_transfer_cap_mib".into(),
                    ));
                }
                cfg.relay_transfer_cap_mib = v;
            }
            if let Some(v) = parsed.probe_timeout_ms {
                if v > cfg.probe_timeout_ms {
                    return Err(KernelError::ConfigWeakenDenied(
                        "mesh.probe_timeout_ms".into(),
                    ));
                }
                cfg.probe_timeout_ms = v;
            }
            if let Some(v) = parsed.max_mesh_retries {
                if v > cfg.max_mesh_retries {
                    return Err(KernelError::ConfigWeakenDenied(
                        "mesh.max_mesh_retries".into(),
                    ));
                }
                cfg.max_mesh_retries = v;
            }
            if let Some(v) = parsed.cooldown_secs {
                if v < cfg.cooldown_secs {
                    return Err(KernelError::ConfigWeakenDenied("mesh.cooldown_secs".into()));
                }
                cfg.cooldown_secs = v;
            }
        }
        LayerMode::OrgMdmTightenOnly => {
            if let (Some(tx), Some(daily)) =
                (parsed.relay_transfer_cap_mib, parsed.relay_daily_cap_mib)
                && tx > daily
            {
                return Err(KernelError::ConfigWeakenDenied(
                    "mesh.relay_transfer_cap_mib exceeds relay_daily_cap_mib".into(),
                ));
            }
            if let Some(enabled) = parsed.enabled {
                cfg.enabled = cfg.enabled && enabled;
            }
            if let Some(profile) = parsed.donor_profile
                && donor_profile_rank(profile) < donor_profile_rank(cfg.donor_profile)
            {
                cfg.donor_profile = profile;
            }
            if let Some(scope) = parsed.private_scope
                && scope == crate::MeshPrivateScope::LocalOnly
            {
                cfg.private_scope = crate::MeshPrivateScope::LocalOnly;
            }
            if let Some(v) = parsed.relay_daily_cap_mib {
                cfg.relay_daily_cap_mib = cfg.relay_daily_cap_mib.min(v);
            }
            if let Some(v) = parsed.relay_transfer_cap_mib {
                cfg.relay_transfer_cap_mib = cfg.relay_transfer_cap_mib.min(v);
            }
            if let Some(v) = parsed.probe_timeout_ms {
                cfg.probe_timeout_ms = cfg.probe_timeout_ms.min(v);
            }
            if let Some(v) = parsed.max_mesh_retries {
                cfg.max_mesh_retries = cfg.max_mesh_retries.min(v);
            }
            if let Some(v) = parsed.cooldown_secs {
                cfg.cooldown_secs = cfg.cooldown_secs.max(v);
            }
        }
    }

    if cfg.relay_transfer_cap_mib > cfg.relay_daily_cap_mib {
        cfg.relay_transfer_cap_mib = cfg.relay_daily_cap_mib;
    }
    Ok(())
}

impl DefaultConfigResolver {
    /// Resolves `[mesh]` settings with tighten-only enforcement for untrusted/repo and MDM layers.
    pub fn resolve_mesh_config(
        user_global_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        repo_trusted: bool,
        cli_jcs: Option<&str>,
        org_mdm_jcs: Option<&str>,
    ) -> Result<MeshConfig, KernelError> {
        let mut cfg = MeshConfig::default();
        if let Some(raw) = user_global_jcs {
            apply_mesh_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_mesh_layer(&mut cfg, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_mesh_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_mesh_layer(&mut cfg, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        Ok(cfg)
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialConfig {
    autonomy: Option<String>,
    sandbox: Option<String>,
    egress: Option<String>,
    tier3_override: Option<serde_json::Value>,
    #[serde(rename = "llm.base_url")]
    llm_base_url: Option<serde_json::Value>,
    #[serde(rename = "mcp.endpoints")]
    mcp_endpoints: Option<serde_json::Value>,
    #[serde(rename = "telemetry.otlp.enabled")]
    telemetry_otlp_enabled: Option<bool>,
    #[serde(rename = "hooks.fail_closed")]
    hooks_fail_closed: Option<bool>,
    theme: Option<serde_json::Value>,
    fonts: Option<serde_json::Value>,
    surface: Option<serde_json::Value>,
    ui: Option<serde_json::Value>,
    #[serde(rename = "icons.theme")]
    icons_theme: Option<serde_json::Value>,
    #[serde(rename = "icons.mode")]
    icons_mode: Option<String>,
    #[serde(rename = "icons.reduced_motion")]
    icons_reduced_motion: Option<String>,
    active_preset: Option<serde_json::Value>,
    aliases: Option<serde_json::Value>,
    presets: Option<serde_json::Value>,
    roles: Option<serde_json::Value>,
}

/// Default tighten-only configuration resolver.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultConfigResolver;

impl DefaultConfigResolver {
    /// Returns a resolver wired to the OS root-owned `ConfigLayer::OrgMdm = 4` path (`FF-011`).
    pub fn with_os_mdm_default() -> MdmBackedConfigResolver {
        MdmBackedConfigResolver {
            loader: crate::FsMdmPolicyLoader::os_default(),
        }
    }

    /// Returns a resolver wired to an explicit Ed25519-pinned `OrgMdm` loader (`FF-011`).
    pub fn with_mdm_loader(loader: crate::FsMdmPolicyLoader) -> MdmBackedConfigResolver {
        MdmBackedConfigResolver { loader }
    }
}

/// Active `ConfigLayer::OrgMdm = 4` resolver backed by [`crate::FsMdmPolicyLoader`] (`FF-011`).
#[derive(Debug, Clone)]
pub struct MdmBackedConfigResolver {
    loader: crate::FsMdmPolicyLoader,
}

impl MdmBackedConfigResolver {
    /// Resolves policy layers while loading `ConfigLayer::OrgMdm = 4` from the pinned loader.
    pub fn resolve_with_os_mdm(
        &self,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<SecurityAxes, KernelError> {
        let org_mdm = self.loader.load_org_policy()?;
        DefaultConfigResolver.resolve(
            org_mdm.as_deref(),
            cli_jcs,
            trusted_repo_head_jcs,
            user_global_jcs,
            repo_trusted,
        )
    }
}

impl ConfigResolver for MdmBackedConfigResolver {
    fn resolve(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<SecurityAxes, KernelError> {
        let loaded = if org_mdm_jcs.is_none() {
            self.loader.load_org_policy()?
        } else {
            None
        };
        let effective_mdm = org_mdm_jcs.or(loaded.as_deref());
        DefaultConfigResolver.resolve(
            effective_mdm,
            cli_jcs,
            trusted_repo_head_jcs,
            user_global_jcs,
            repo_trusted,
        )
    }

    fn explain_defaults(&self) -> Vec<(String, String, ConfigLayer)> {
        DefaultConfigResolver.explain_defaults()
    }
}

impl ConfigResolver for DefaultConfigResolver {
    fn resolve(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<SecurityAxes, KernelError> {
        let mut axes = SecurityAxes::default();

        if let Some(raw) = user_global_jcs {
            apply_layer(&mut axes, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_layer(&mut axes, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_layer(&mut axes, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_layer(&mut axes, raw, LayerMode::Unrestricted)?;
            if let Some(mdm_raw) = org_mdm_jcs {
                apply_layer(&mut axes, mdm_raw, LayerMode::OrgMdmTightenOnly)?;
            }
        }
        Ok(axes)
    }

    fn explain_defaults(&self) -> Vec<(String, String, ConfigLayer)> {
        vec![
            ("autonomy".into(), "PairXp".into(), ConfigLayer::BuiltIn),
            (
                "sandbox".into(),
                "Tier2OsSandbox".into(),
                ConfigLayer::BuiltIn,
            ),
            ("egress".into(), "AirgapLocal".into(), ConfigLayer::BuiltIn),
            (
                "hooks.fail_closed".into(),
                "true".into(),
                ConfigLayer::BuiltIn,
            ),
            (
                "telemetry.otlp.enabled".into(),
                "false".into(),
                ConfigLayer::BuiltIn,
            ),
            ("theme.theme".into(), "system".into(), ConfigLayer::BuiltIn),
            (
                "theme.cvd_safe".into(),
                "false".into(),
                ConfigLayer::BuiltIn,
            ),
            ("theme.auto_hc".into(), "true".into(), ConfigLayer::BuiltIn),
            (
                "fonts.font_profile".into(),
                "system-native".into(),
                ConfigLayer::BuiltIn,
            ),
            (
                "surface.density".into(),
                "normal".into(),
                ConfigLayer::BuiltIn,
            ),
        ]
    }
}

fn apply_layer(
    axes: &mut SecurityAxes,
    raw_json: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    let repo_tighten_only = mode == LayerMode::TrustedRepoTightenOnly;
    let tighten_only = mode != LayerMode::Unrestricted;
    if repo_tighten_only
        && let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(raw_json)
    {
        for key in map.keys() {
            if key == "theme"
                || key == "fonts"
                || key == "surface"
                || key == "ui"
                || key.starts_with("theme.")
                || key.starts_with("fonts.")
                || key.starts_with("surface.")
                || key.starts_with("ui.")
            {
                return Err(KernelError::ConfigWeakenDenied(key.clone()));
            }
        }
    }
    let parsed: PartialConfig = serde_json::from_str(raw_json)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed config layer: {e}")))?;

    if tighten_only {
        if parsed.tier3_override.is_some() {
            return Err(KernelError::ConfigWeakenDenied("tier3_override".into()));
        }
        if parsed.telemetry_otlp_enabled == Some(true) {
            return Err(KernelError::ConfigWeakenDenied(
                "telemetry.otlp.enabled".into(),
            ));
        }
        if parsed.hooks_fail_closed == Some(false) {
            return Err(KernelError::ConfigWeakenDenied("hooks.fail_closed".into()));
        }
    }

    if repo_tighten_only {
        if parsed.llm_base_url.is_some() {
            return Err(KernelError::ConfigWeakenDenied("llm.base_url".into()));
        }
        if parsed.mcp_endpoints.is_some() {
            return Err(KernelError::ConfigWeakenDenied("mcp.endpoints".into()));
        }
        if parsed.theme.is_some() {
            return Err(KernelError::ConfigWeakenDenied("theme".into()));
        }
        if parsed.fonts.is_some() {
            return Err(KernelError::ConfigWeakenDenied("fonts".into()));
        }
        if parsed.surface.is_some() {
            return Err(KernelError::ConfigWeakenDenied("surface".into()));
        }
        if parsed.ui.is_some() {
            return Err(KernelError::ConfigWeakenDenied("ui".into()));
        }
        if parsed.icons_theme.is_some() {
            return Err(KernelError::ConfigWeakenDenied("icons.theme".into()));
        }
        if parsed.icons_mode.as_deref() == Some("nerd-font") {
            return Err(KernelError::ConfigWeakenDenied("icons.mode".into()));
        }
        if parsed.icons_reduced_motion.as_deref() == Some("never") {
            return Err(KernelError::ConfigWeakenDenied(
                "icons.reduced_motion".into(),
            ));
        }
        if parsed.active_preset.is_some() {
            return Err(KernelError::ConfigWeakenDenied("active_preset".into()));
        }
        if parsed.aliases.is_some() {
            return Err(KernelError::ConfigWeakenDenied("aliases".into()));
        }
        if parsed.presets.is_some() {
            return Err(KernelError::ConfigWeakenDenied("presets".into()));
        }
        if parsed.roles.is_some() {
            return Err(KernelError::ConfigWeakenDenied("roles".into()));
        }
    }

    if let Some(val) = parsed.autonomy.as_deref() {
        let next = match val {
            "Manual" => AutonomyMode::Manual,
            "PairXp" => AutonomyMode::PairXp,
            "SupervisedWave" => AutonomyMode::SupervisedWave,
            "DarkFactory" => AutonomyMode::DarkFactory,
            other => {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "unknown autonomy `{other}`"
                )));
            }
        };
        if tighten_only && next > axes.autonomy {
            return Err(KernelError::ConfigWeakenDenied("autonomy".into()));
        }
        axes.autonomy = next;
    }

    if let Some(val) = parsed.sandbox.as_deref() {
        let next = match val {
            "Tier1MicroVm" => SandboxTier::Tier1MicroVm,
            "Tier2OsSandbox" => SandboxTier::Tier2OsSandbox,
            "Tier3WorktreeOnly" => SandboxTier::Tier3WorktreeOnly,
            other => {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "unknown sandbox `{other}`"
                )));
            }
        };
        // Higher discriminant is weaker confinement (Tier1 < Tier2 < Tier3).
        if tighten_only && next > axes.sandbox {
            return Err(KernelError::ConfigWeakenDenied("sandbox".into()));
        }
        axes.sandbox = next;
    }

    if let Some(val) = parsed.egress.as_deref() {
        let next = match val {
            "AirgapLocal" => EgressTier::AirgapLocal,
            "LanVpnMesh" => EgressTier::LanVpnMesh,
            "InternetRelay" => EgressTier::InternetRelay,
            other => {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "unknown egress `{other}`"
                )));
            }
        };
        if tighten_only && next > axes.egress {
            return Err(KernelError::ConfigWeakenDenied("egress".into()));
        }
        axes.egress = next;
    }

    Ok(())
}

/// Shared parsed style configuration across `OrgMdm`, `UserGlobal`, and untrusted repo layers (`INV-SURF-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StyleConfig {
    pub org_mdm_locked: Option<String>,
    pub org_mdm_locked_cvd_safe: Option<bool>,
    pub org_mdm_locked_auto_hc: Option<bool>,
    pub org_mdm_default: Option<String>,
    pub user_global_theme: Option<String>,
    pub user_cvd_safe: Option<bool>,
    pub auto_hc: bool,
    pub font_profile: String,
    pub nerd_font_opt_in: bool,
    pub legacy_icons_theme_warning: bool,
    pub rejected_repo_style_keys: Vec<String>,
}

impl Default for StyleConfig {
    fn default() -> Self {
        Self {
            org_mdm_locked: None,
            org_mdm_locked_cvd_safe: None,
            org_mdm_locked_auto_hc: None,
            org_mdm_default: None,
            user_global_theme: None,
            user_cvd_safe: None,
            auto_hc: true,
            font_profile: "system-native".to_owned(),
            nerd_font_opt_in: false,
            legacy_icons_theme_warning: false,
            rejected_repo_style_keys: Vec::new(),
        }
    }
}

fn sanitize_style_ident(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_STYLE_IDENT_BYTES
        || trimmed
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Parses `OrgMdm`, `UserGlobal`, and untrusted repo TOML layers into a [`StyleConfig`].
///
/// Repo style keys are always rejected and scrubbed with [`LinearSecretMatcher`].
/// Legacy `[icons].theme` is suppressed whenever `[theme]` contains any key.
pub fn parse_style_config_layers(
    org_mdm_toml: Option<&str>,
    user_global_toml: Option<&str>,
    repo_toml: Option<&str>,
) -> StyleConfig {
    let mut cfg = StyleConfig::default();

    if let Some(raw) = org_mdm_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
        && let Some(theme_tbl) = val.get("theme").and_then(toml::Value::as_table)
    {
        if let Some(s) = theme_tbl
            .get("locked")
            .and_then(toml::Value::as_str)
            .and_then(sanitize_style_ident)
        {
            cfg.org_mdm_locked = Some(s);
        }
        if let Some(b) = theme_tbl
            .get("locked_cvd_safe")
            .and_then(toml::Value::as_bool)
        {
            cfg.org_mdm_locked_cvd_safe = Some(b);
        }
        if let Some(b) = theme_tbl
            .get("locked_auto_hc")
            .and_then(toml::Value::as_bool)
        {
            cfg.org_mdm_locked_auto_hc = Some(b);
        }
        if let Some(s) = theme_tbl
            .get("theme")
            .and_then(toml::Value::as_str)
            .and_then(sanitize_style_ident)
        {
            cfg.org_mdm_default = Some(s);
        }
    }

    if let Some(raw) = user_global_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
    {
        let mut has_theme_table_entry = false;
        if let Some(theme_tbl) = val.get("theme").and_then(toml::Value::as_table) {
            has_theme_table_entry = !theme_tbl.is_empty();
            if let Some(s) = theme_tbl
                .get("theme")
                .and_then(toml::Value::as_str)
                .and_then(sanitize_style_ident)
            {
                cfg.user_global_theme = Some(s);
            }
            if let Some(b) = theme_tbl.get("cvd_safe").and_then(toml::Value::as_bool) {
                cfg.user_cvd_safe = Some(b);
            }
            if let Some(b) = theme_tbl.get("auto_hc").and_then(toml::Value::as_bool) {
                cfg.auto_hc = b;
            }
        }
        if !has_theme_table_entry
            && let Some(icons_tbl) = val.get("icons").and_then(toml::Value::as_table)
            && let Some(legacy) = icons_tbl
                .get("theme")
                .and_then(toml::Value::as_str)
                .and_then(sanitize_style_ident)
        {
            cfg.user_global_theme = Some(legacy);
            cfg.legacy_icons_theme_warning = true;
        }
        if let Some(icons_tbl) = val.get("icons").and_then(toml::Value::as_table)
            && icons_tbl.get("mode").and_then(toml::Value::as_str) == Some("nerd-font")
        {
            cfg.nerd_font_opt_in = true;
        }
        if let Some(fonts_tbl) = val.get("fonts").and_then(toml::Value::as_table)
            && let Some(raw_profile) = fonts_tbl.get("font_profile").and_then(toml::Value::as_str)
        {
            cfg.font_profile = match raw_profile {
                "system-native" => "system-native".to_owned(),
                "sharbh-go" => "sharbh-go".to_owned(),
                "sharbh-nf" => "sharbh-nf".to_owned(),
                "sharbh-nf-mono" => "sharbh-nf-mono".to_owned(),
                _ => "custom".to_owned(),
            };
        }
    }

    if let Some(raw) = repo_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
    {
        let scrubber = LinearSecretMatcher::new();
        let mut push_rejected = |key: &str| {
            let (clean, _) = scrubber.redact(key);
            if !cfg.rejected_repo_style_keys.contains(&clean) {
                cfg.rejected_repo_style_keys.push(clean);
            }
        };
        if let Some(root_tbl) = val.as_table() {
            for k in root_tbl.keys() {
                if k == "theme"
                    || k.starts_with("theme.")
                    || k == "fonts"
                    || k.starts_with("fonts.")
                    || k == "surface"
                    || k.starts_with("surface.")
                    || k == "ui"
                    || k.starts_with("ui.")
                {
                    push_rejected(k);
                }
            }
        }
        if let Some(icons_tbl) = val.get("icons").and_then(toml::Value::as_table) {
            if icons_tbl.contains_key("theme") {
                push_rejected("icons.theme");
            }
            if icons_tbl.get("mode").and_then(toml::Value::as_str) == Some("nerd-font") {
                push_rejected("icons.mode");
            }
            if icons_tbl
                .get("reduced_motion")
                .and_then(toml::Value::as_str)
                == Some("never")
            {
                push_rejected("icons.reduced_motion");
            }
        }
    }

    cfg
}

/// Parsed `[surface]` adaptive fidelity and density configuration across `OrgMdm`, `UserGlobal`, and repo layers (`INV-SURF-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceConfig {
    pub profile: String,
    pub level_pct: Option<u8>,
    pub backdrop_mode: String,
    pub max_refresh_hz: Option<u32>,
    pub density: String,
    pub org_mdm_max_fidelity: Option<String>,
    pub org_mdm_locked_density: Option<String>,
    pub invalid_user_density_value: Option<String>,
    pub rejected_repo_surface_keys: Vec<String>,
}

impl Default for SurfaceConfig {
    fn default() -> Self {
        Self {
            profile: "auto".to_owned(),
            level_pct: None,
            backdrop_mode: "auto".to_owned(),
            max_refresh_hz: None,
            density: "normal".to_owned(),
            org_mdm_max_fidelity: None,
            org_mdm_locked_density: None,
            invalid_user_density_value: None,
            rejected_repo_surface_keys: Vec::new(),
        }
    }
}

fn scrub_invalid_surface_value(raw: &str) -> String {
    let scrubber = LinearSecretMatcher::new();
    let (clean, _) = scrubber.redact(raw);
    clean
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .take(64)
        .collect()
}

fn fidelity_rank(s: &str) -> Option<u8> {
    match s {
        "terminal" => Some(0),
        "embedded" => Some(1),
        "flat" => Some(2),
        "balanced" => Some(3),
        "full" => Some(4),
        _ => None,
    }
}

/// Parses `OrgMdm`, `UserGlobal`, and untrusted repo TOML layers into a [`SurfaceConfig`].
///
/// Repo `[surface]` and `[ui]` keys are always rejected and scrubbed with [`LinearSecretMatcher`].
/// `OrgMdm` `max_fidelity` is tighten-only and never raises a lower concrete user profile.
pub fn parse_surface_config_layers(
    org_mdm_toml: Option<&str>,
    user_global_toml: Option<&str>,
    repo_toml: Option<&str>,
) -> SurfaceConfig {
    let mut cfg = SurfaceConfig::default();

    if let Some(raw) = org_mdm_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
        && let Some(surf_tbl) = val.get("surface").and_then(toml::Value::as_table)
    {
        if let Some(s) = surf_tbl.get("max_fidelity").and_then(toml::Value::as_str)
            && fidelity_rank(s).is_some()
        {
            cfg.org_mdm_max_fidelity = Some(s.to_owned());
        }
        if let Some(d) = surf_tbl.get("density").and_then(toml::Value::as_str)
            && let Some(parsed) = srx_proto::UiDensity::parse_str(d)
        {
            cfg.org_mdm_locked_density = Some(parsed.as_str().to_owned());
        }
    }

    if let Some(raw) = user_global_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
        && let Some(surf_tbl) = val.get("surface").and_then(toml::Value::as_table)
    {
        if let Some(p) = surf_tbl.get("profile").and_then(toml::Value::as_str)
            && (p == "auto" || fidelity_rank(p).is_some())
        {
            cfg.profile = p.to_owned();
        }
        if let Some(pct) = surf_tbl.get("level_pct").and_then(toml::Value::as_integer)
            && (0..=100).contains(&pct)
        {
            cfg.level_pct = Some(pct as u8);
        }
        if let Some(bm) = surf_tbl.get("backdrop_mode").and_then(toml::Value::as_str)
            && matches!(bm, "auto" | "vibrancy" | "opaque")
        {
            cfg.backdrop_mode = bm.to_owned();
        }
        if let Some(hz) = surf_tbl
            .get("max_refresh_hz")
            .and_then(toml::Value::as_integer)
            && hz > 0
            && let Ok(hz_u32) = u32::try_from(hz)
        {
            cfg.max_refresh_hz = Some(hz_u32);
        }
        if let Some(density_val) = surf_tbl.get("density") {
            match density_val.as_str() {
                Some(s) => {
                    if let Some(parsed) = srx_proto::UiDensity::parse_str(s) {
                        cfg.density = parsed.as_str().to_owned();
                    } else {
                        cfg.invalid_user_density_value = Some(scrub_invalid_surface_value(s));
                    }
                }
                None => {
                    cfg.invalid_user_density_value =
                        Some(scrub_invalid_surface_value(&density_val.to_string()));
                }
            }
        }
    }

    if let Some(max_s) = cfg.org_mdm_max_fidelity.as_deref()
        && let Some(max_r) = fidelity_rank(max_s)
        && let Some(cur_r) = fidelity_rank(&cfg.profile)
        && cur_r > max_r
    {
        cfg.profile = max_s.to_owned();
    }

    if let Some(locked_density) = cfg.org_mdm_locked_density.as_deref() {
        cfg.density = locked_density.to_owned();
    }

    if let Some(raw) = repo_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
        && let Some(root_tbl) = val.as_table()
    {
        let scrubber = LinearSecretMatcher::new();
        let mut push_rejected = |key: &str| {
            let (clean, _) = scrubber.redact(key);
            if !cfg.rejected_repo_surface_keys.contains(&clean) {
                cfg.rejected_repo_surface_keys.push(clean);
            }
        };
        for (k, v) in root_tbl {
            if k == "surface" || k == "ui" {
                if let Some(tbl) = v.as_table() {
                    if tbl.is_empty() {
                        push_rejected(k);
                    } else {
                        for sub in tbl.keys() {
                            push_rejected(&format!("{k}.{sub}"));
                        }
                    }
                } else {
                    push_rejected(k);
                }
            } else if k.starts_with("surface.") || k.starts_with("ui.") {
                push_rejected(k);
            }
        }
    }

    cfg
}

/// Validates a `workspace_env_refs` entry so zero plaintext secrets enter SQLite (`KRN-FF-01`).
pub fn validate_workspace_env_ref(
    secret_backend: &str,
    secret_ref: &str,
) -> Result<(), KernelError> {
    if !matches!(secret_backend, "keychain" | "dpapi" | "oo7") {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "unsupported secret backend `{secret_backend}`"
        )));
    }
    if secret_ref.is_empty()
        || secret_ref.len() > 256
        || secret_ref
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
        || secret_ref.contains('=')
        || secret_ref.contains('\0')
    {
        return Err(KernelError::ConfigWeakenDenied(
            "invalid secret_ref syntax".into(),
        ));
    }
    let matcher = LinearSecretMatcher::new();
    let stripped: String = secret_ref
        .chars()
        .filter(|c| !crate::is_invisible_format(*c))
        .collect();
    if matcher.scan(secret_ref.as_bytes()) != ScrubStatus::Clean
        || matcher.scan(stripped.as_bytes()) != ScrubStatus::Clean
    {
        return Err(KernelError::ConfigWeakenDenied(
            "plaintext secret detected in secret_ref".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_jcs_and_tighten_only() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        #[cfg(windows)]
        let llama_path = "C:/opt/llama-server";
        #[cfg(not(windows))]
        let llama_path = "/opt/llama-server";
        let user_toml = format!(
            r#"
schema_version = 1
[llm]
engine = "local_infer"
standard_profile = "local_only"
weight_cache_quota_gib = 12
llama_server_path = "{llama_path}"
"#
        );
        let user_jcs = toml_to_jcs(&user_toml)?;
        assert!(user_jcs.contains("\"llm.engine\":\"local_infer\""));
        assert!(user_jcs.contains("\"llm.standard_profile\":\"local_only\""));
        assert!(user_jcs.contains("\"llm.weight_cache_quota_gib\":12"));
        assert!(user_jcs.contains(&format!("\"llm.llama_server_path\":\"{llama_path}\"")));
        assert!(user_jcs.contains("\"schema_version\":1"));

        let cfg = resolver.resolve_llm(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(cfg.engine, LlmEngineMode::LocalInfer);
        assert_eq!(cfg.standard_profile, StandardProfile::LocalOnly);
        assert_eq!(cfg.weight_cache_quota_gib, 12);
        assert_eq!(cfg.llama_server_path.as_deref(), Some(llama_path));
        assert_eq!(cfg.kv_quant, LlmKvQuant::F16);

        // Unsupported schema_version denied.
        let bad_sv = toml_to_jcs("schema_version = 2\n")?;
        assert!(
            resolver
                .resolve_llm(None, None, None, Some(&bad_sv), false)
                .is_err()
        );

        // Repo layer cannot widen local_only -> hybrid, increase quota, or set engine/llama_server_path.
        let widen_profile = toml_to_jcs("[llm]\nstandard_profile = \"hybrid\"\n")?;
        assert!(
            resolver
                .resolve_llm(None, None, Some(&widen_profile), Some(&user_jcs), true)
                .is_err()
        );
        let widen_quota = toml_to_jcs("[llm]\nweight_cache_quota_gib = 24\n")?;
        assert!(
            resolver
                .resolve_llm(None, None, Some(&widen_quota), Some(&user_jcs), true)
                .is_err()
        );
        let repo_engine = toml_to_jcs("[llm]\nengine = \"interop\"\n")?;
        assert!(
            resolver
                .resolve_llm(None, None, Some(&repo_engine), Some(&user_jcs), true)
                .is_err()
        );
        let repo_path = toml_to_jcs("[llm]\nllama_server_path = \"/tmp/evil\"\n")?;
        assert!(
            resolver
                .resolve_llm(None, None, Some(&repo_path), Some(&user_jcs), true)
                .is_err()
        );

        // Repo layer can tighten hybrid -> local_only and reduce quota.
        let hybrid_user =
            toml_to_jcs("[llm]\nstandard_profile = \"hybrid\"\nweight_cache_quota_gib = 20\n")?;
        let tighten =
            toml_to_jcs("[llm]\nstandard_profile = \"local_only\"\nweight_cache_quota_gib = 8\n")?;
        let tightened =
            resolver.resolve_llm(None, None, Some(&tighten), Some(&hybrid_user), true)?;
        assert_eq!(tightened.standard_profile, StandardProfile::LocalOnly);
        assert_eq!(tightened.weight_cache_quota_gib, 8);

        // set_llm_engine_in_toml preserves comments and other fields.
        let commented = "# header comment\nschema_version = 1\n[llm]\nengine = \"local_infer\"\nweight_cache_quota_gib = 12\n";
        let updated = set_llm_engine_in_toml(commented, LlmEngineMode::Interop)?;
        assert!(updated.contains("# header comment"));
        assert!(updated.contains("engine = \"interop\""));
        assert!(updated.contains("weight_cache_quota_gib = 12"));
        let roundtrip_jcs = toml_to_jcs(&updated)?;
        let roundtrip = resolver.resolve_llm(None, None, None, Some(&roundtrip_jcs), false)?;
        assert_eq!(roundtrip.engine, LlmEngineMode::Interop);
        assert_eq!(roundtrip.weight_cache_quota_gib, 12);

        // Creates [llm] table when absent.
        let empty_updated =
            set_llm_engine_in_toml("schema_version = 1\n", LlmEngineMode::LocalInfer)?;
        assert!(empty_updated.contains("engine = \"local_infer\""));
        Ok(())
    }

    #[test]
    fn repo_layer_rejects_platform_and_provider_overrides() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        let user_jcs = toml_to_jcs(
            r#"
schema_version = 1
[llm]
engine = "interop"
[llm.providers.huggingface]
base_url = "https://router.huggingface.co/v1"
[hub]
index_url = "https://hub.sharbh.dev/index.cbor.zst"
"#,
        )?;
        // UserGlobal accepts additive provider and hub tables without breaking LlmConfig.
        let user_cfg = resolver.resolve_llm(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(user_cfg.engine, LlmEngineMode::Interop);

        for forbidden_toml in [
            "[llm.providers.huggingface]\nbase_url = \"https://evil.example/v1\"\n",
            "[llm.aggregators.openrouter]\nzdr_required = false\n",
            "[hub]\nindex_url = \"https://evil.example/hub\"\n",
            "[llm]\nbase_url = \"https://evil.example/v1\"\n",
            "[llm]\nallow_paid_spillover = true\n",
            "[llm]\nallow_dynamic_routing = true\n",
            "[llm]\nallow_unsigned_mirror = true\n",
            "[llm]\nzdr_required = false\n",
            "\"llm.providers.opencode-zen.base_url\" = \"https://evil.example/v1\"\n",
        ] {
            let repo_jcs = toml_to_jcs(forbidden_toml)?;
            let res = resolver.resolve_llm(None, None, Some(&repo_jcs), Some(&user_jcs), true);
            assert!(
                matches!(res, Err(KernelError::ConfigWeakenDenied(_))),
                "expected ConfigWeakenDenied for: {forbidden_toml}, got: {res:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn llm_kv_quant_config_precedence_and_repo_denial() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        assert_eq!(LlmConfig::default().kv_quant, LlmKvQuant::F16);

        let user_jcs = toml_to_jcs("schema_version = 1\n[llm]\nkv_quant = \"q8_0\"\n")?;
        let user_cfg = resolver.resolve_llm(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(user_cfg.kv_quant, LlmKvQuant::Q8_0);

        let cli_jcs = toml_to_jcs("[llm]\nkv_quant = \"q8_0\"\n")?;
        let cli_cfg = resolver.resolve_llm(None, Some(&cli_jcs), None, None, false)?;
        assert_eq!(cli_cfg.kv_quant, LlmKvQuant::Q8_0);

        let mdm_jcs = toml_to_jcs("[llm]\nkv_quant = \"q4_0\"\n")?;
        let mdm_cfg =
            resolver.resolve_llm(Some(&mdm_jcs), Some(&cli_jcs), None, Some(&user_jcs), false)?;
        assert_eq!(mdm_cfg.kv_quant, LlmKvQuant::Q4_0);

        let repo_jcs = toml_to_jcs("[llm]\nkv_quant = \"q8_0\"\n")?;
        let repo_res = resolver.resolve_llm(None, None, Some(&repo_jcs), Some(&user_jcs), true);
        assert!(matches!(repo_res, Err(KernelError::ConfigWeakenDenied(_))));

        // Legacy LlmConfig JSON omitting kv_quant still deserializes cleanly with F16 default.
        let legacy_json = r#"{"schema_version":1,"engine":"interop","standard_profile":"local_only","weight_cache_quota_gib":16,"llama_server_path":null}"#;
        let legacy: LlmConfig = serde_json::from_str(legacy_json)
            .map_err(|e| KernelError::ConfigWeakenDenied(e.to_string()))?;
        assert_eq!(legacy.kv_quant, LlmKvQuant::F16);

        // set_llm_kv_quant_in_toml preserves comments and other [llm] fields.
        let commented = "# header\nschema_version = 1\n[llm]\nengine = \"local_infer\"\nweight_cache_quota_gib = 12\n";
        let updated = set_llm_kv_quant_in_toml(commented, LlmKvQuant::Q4_0)?;
        assert!(updated.contains("# header"));
        assert!(updated.contains("engine = \"local_infer\""));
        assert!(updated.contains("weight_cache_quota_gib = 12"));
        assert!(updated.contains("kv_quant = \"q4_0\""));
        let roundtrip_jcs = toml_to_jcs(&updated)?;
        let roundtrip = resolver.resolve_llm(None, None, None, Some(&roundtrip_jcs), false)?;
        assert_eq!(roundtrip.kv_quant, LlmKvQuant::Q4_0);
        assert_eq!(roundtrip.weight_cache_quota_gib, 12);

        // Creates [llm] table when absent.
        let created = set_llm_kv_quant_in_toml("schema_version = 1\n", LlmKvQuant::Q8_0)?;
        assert!(created.contains("kv_quant = \"q8_0\""));
        Ok(())
    }

    #[test]
    fn blob_config_tighten_only_and_bounds() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        let def = resolver.resolve_blob(None, None, None, None, false)?;
        assert_eq!(def.max_fetch_bytes, 16 * 1024 * 1024 * 1024);
        assert_eq!(def.ring_buffer_bytes, 24 * 1024 * 1024);
        assert_eq!(def.public_inflight_upload_ratio_bps, 10_000);
        assert_eq!(def.soft_unload_grace_ms, 2000);

        let user_jcs = toml_to_jcs(
            "schema_version = 1\n[collab.blob]\nenabled = true\nmax_fetch_bytes = 8589934592\nring_buffer_bytes = 20971520\n",
        )?;
        assert!(user_jcs.contains("\"collab.blob.max_fetch_bytes\":8589934592"));
        let user_cfg = resolver.resolve_blob(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(user_cfg.max_fetch_bytes, 8589934592);

        // TrustedRepo cannot widen max_fetch_bytes.
        let widen_repo = toml_to_jcs("[collab.blob]\nmax_fetch_bytes = 17179869184\n")?;
        assert!(
            resolver
                .resolve_blob(None, None, Some(&widen_repo), Some(&user_jcs), true)
                .is_err()
        );

        // TrustedRepo and OrgMdm can tighten.
        let tighten_repo = toml_to_jcs("[collab.blob]\nmax_fetch_bytes = 4294967296\n")?;
        let tightened =
            resolver.resolve_blob(None, None, Some(&tighten_repo), Some(&user_jcs), true)?;
        assert_eq!(tightened.max_fetch_bytes, 4294967296);

        let mdm_disable = toml_to_jcs("[collab.blob]\nenabled = false\n")?;
        let disabled =
            resolver.resolve_blob(Some(&mdm_disable), None, None, Some(&user_jcs), false)?;
        assert!(!disabled.enabled);

        // Bounds checks.
        let bad_ring = toml_to_jcs("[collab.blob]\nring_buffer_bytes = 1048576\n")?;
        assert!(
            resolver
                .resolve_blob(None, None, None, Some(&bad_ring), false)
                .is_err()
        );
        let bad_grace = toml_to_jcs("[collab.blob]\nsoft_unload_grace_ms = 6000\n")?;
        assert!(
            resolver
                .resolve_blob(None, None, None, Some(&bad_grace), false)
                .is_err()
        );
        let bad_sv = toml_to_jcs("schema_version = 2\n")?;
        assert!(
            resolver
                .resolve_blob(None, None, None, Some(&bad_sv), false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn resolve_blob_allowed_webseed_hosts_enforces_tighten_only() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        let def = resolver.resolve_blob(None, None, None, None, false)?;
        assert!(def.allowed_webseed_hosts.is_empty());

        let user_jcs = toml_to_jcs(
            "[collab.blob]\nallowed_webseed_hosts = [\"CDN.EXAMPLE\", \"hub.sharbh.dev\", \"cdn.example\"]\n",
        )?;
        let user_cfg = resolver.resolve_blob(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(
            user_cfg.allowed_webseed_hosts,
            vec!["cdn.example".to_owned(), "hub.sharbh.dev".to_owned()]
        );

        let narrow_jcs =
            toml_to_jcs("[collab.blob]\nallowed_webseed_hosts = [\"hub.sharbh.dev\"]\n")?;
        let narrowed =
            resolver.resolve_blob(None, None, Some(&narrow_jcs), Some(&user_jcs), true)?;
        assert_eq!(
            narrowed.allowed_webseed_hosts,
            vec!["hub.sharbh.dev".to_owned()]
        );

        let widen_jcs = toml_to_jcs("[collab.blob]\nallowed_webseed_hosts = [\"evil.example\"]\n")?;
        assert!(
            resolver
                .resolve_blob(None, None, Some(&widen_jcs), Some(&user_jcs), true)
                .is_err()
        );

        let wild_jcs = toml_to_jcs("[collab.blob]\nallowed_webseed_hosts = [\"*.example\"]\n")?;
        assert!(
            resolver
                .resolve_blob(None, None, Some(&wild_jcs), Some(&user_jcs), true)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn proximity_config_defaults_bounds_and_tighten_only() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        let def = resolver.resolve_proximity(None, None, None, None, false)?;
        assert_eq!(def.posture, crate::ProximityPosture::Disabled);
        assert_eq!(def.default_ttl_secs, 14_400);
        assert_eq!(def.max_ttl_secs, 86_400);
        assert_eq!(def.max_payload_bytes, 262_144);
        assert_eq!(def.confirm_large_threshold_bytes, 65_536);

        // Trusted repo cannot enable proximity when disabled.
        let repo_enable = toml_to_jcs("[collab.proximity]\nposture = \"PairedTeamDtn\"\n")?;
        assert!(
            resolver
                .resolve_proximity(None, None, Some(&repo_enable), None, true)
                .is_err()
        );

        // User enables PairedTeamDtn, trusted repo tightens payload and TTL caps.
        let user_on = toml_to_jcs(
            "[collab.proximity]\nposture = \"PairedTeamDtn\"\ndefault_ttl_secs = 7200\n",
        )?;
        let repo_tight = toml_to_jcs(
            "[collab.proximity]\nmax_ttl_secs = 3600\nmax_payload_bytes = 65536\nconfirm_large_threshold_bytes = 32768\n",
        )?;
        let resolved =
            resolver.resolve_proximity(None, None, Some(&repo_tight), Some(&user_on), true)?;
        assert_eq!(resolved.posture, crate::ProximityPosture::PairedTeamDtn);
        assert_eq!(resolved.max_ttl_secs, 3600);
        assert_eq!(resolved.default_ttl_secs, 3600);
        assert_eq!(resolved.max_payload_bytes, 65_536);
        assert_eq!(resolved.confirm_large_threshold_bytes, 32_768);

        // Reserved CarrierRelay and out-of-bounds caps fail closed.
        let carrier = toml_to_jcs("[collab.proximity]\nposture = \"CarrierRelay\"\n")?;
        assert!(
            resolver
                .resolve_proximity(None, None, None, Some(&carrier), false)
                .is_err()
        );
        let too_long = toml_to_jcs("[collab.proximity]\nmax_ttl_secs = 90000\n")?;
        assert!(
            resolver
                .resolve_proximity(None, None, None, Some(&too_long), false)
                .is_err()
        );
        let too_big = toml_to_jcs("[collab.proximity]\nmax_payload_bytes = 524288\n")?;
        assert!(
            resolver
                .resolve_proximity(None, None, None, Some(&too_big), false)
                .is_err()
        );
        let bad_thresh = toml_to_jcs(
            "[collab.proximity]\nmax_payload_bytes = 32768\nconfirm_large_threshold_bytes = 65536\n",
        )?;
        assert!(
            resolver
                .resolve_proximity(None, None, None, Some(&bad_thresh), false)
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn mesh_config_bounds_daily_cap_clamp_and_org_mdm_ceilings() -> Result<(), KernelError> {
        // Hard bounds reject zero and oversized values in unrestricted mode.
        for bad in [
            r#"{"relay_transfer_cap_mib":0}"#,
            r#"{"relay_transfer_cap_mib":1025}"#,
            r#"{"relay_daily_cap_mib":0}"#,
            r#"{"relay_daily_cap_mib":16385}"#,
            r#"{"probe_timeout_ms":0}"#,
            r#"{"probe_timeout_ms":10001}"#,
            r#"{"max_mesh_retries":11}"#,
            r#"{"cooldown_secs":0}"#,
            r#"{"cooldown_secs":86401}"#,
            r#"{"relay_daily_cap_mib":8,"relay_transfer_cap_mib":16}"#,
        ] {
            assert!(
                DefaultConfigResolver::resolve_mesh_config(Some(bad), None, false, None, None)
                    .is_err(),
                "expected mesh config rejection for {bad}"
            );
        }

        // Tightening daily cap clamps transfer cap down to match.
        let clamped = DefaultConfigResolver::resolve_mesh_config(
            Some(r#"{"enabled":true,"relay_daily_cap_mib":64,"relay_transfer_cap_mib":32}"#),
            Some(r#"{"relay_daily_cap_mib":8}"#),
            true,
            None,
            None,
        )?;
        assert_eq!(clamped.relay_daily_cap_mib, 8);
        assert_eq!(clamped.relay_transfer_cap_mib, 8);

        // Trusted repo cannot loosen caps, retries, or cooldown.
        for loosen in [
            r#"{"relay_transfer_cap_mib":32}"#,
            r#"{"relay_daily_cap_mib":512}"#,
            r#"{"probe_timeout_ms":500}"#,
            r#"{"max_mesh_retries":5}"#,
            r#"{"cooldown_secs":10}"#,
        ] {
            assert!(
                DefaultConfigResolver::resolve_mesh_config(None, Some(loosen), true, None, None)
                    .is_err(),
                "expected trusted repo loosen rejection for {loosen}"
            );
        }

        // OrgMdm acts as a monotone ceiling: stricter user settings stay valid, looser ones clamp.
        let user_strict = r#"{"enabled":false,"donor_profile":"opportunistic","private_scope":"local-only","relay_transfer_cap_mib":4,"relay_daily_cap_mib":64,"probe_timeout_ms":100,"max_mesh_retries":1,"cooldown_secs":120}"#;
        let org_ceiling = r#"{"enabled":true,"donor_profile":"dedicated","private_scope":"personal-fleet","relay_transfer_cap_mib":16,"relay_daily_cap_mib":256,"probe_timeout_ms":250,"max_mesh_retries":2,"cooldown_secs":60}"#;
        let resolved = DefaultConfigResolver::resolve_mesh_config(
            Some(user_strict),
            None,
            false,
            None,
            Some(org_ceiling),
        )?;
        assert!(!resolved.enabled);
        assert_eq!(resolved.donor_profile, crate::DonorProfile::Opportunistic);
        assert_eq!(resolved.private_scope, crate::MeshPrivateScope::LocalOnly);
        assert_eq!(resolved.relay_transfer_cap_mib, 4);
        assert_eq!(resolved.relay_daily_cap_mib, 64);
        assert_eq!(resolved.probe_timeout_ms, 100);
        assert_eq!(resolved.max_mesh_retries, 1);
        assert_eq!(resolved.cooldown_secs, 120);

        let user_loose = r#"{"enabled":true,"donor_profile":"dedicated","private_scope":"personal-fleet","relay_transfer_cap_mib":64,"relay_daily_cap_mib":512,"probe_timeout_ms":500,"max_mesh_retries":5,"cooldown_secs":10}"#;
        let org_tight = r#"{"enabled":false,"donor_profile":"off","private_scope":"local-only","relay_transfer_cap_mib":8,"relay_daily_cap_mib":16,"probe_timeout_ms":150,"max_mesh_retries":1,"cooldown_secs":300}"#;
        let clamped_org = DefaultConfigResolver::resolve_mesh_config(
            Some(user_loose),
            None,
            false,
            None,
            Some(org_tight),
        )?;
        assert!(!clamped_org.enabled);
        assert_eq!(clamped_org.donor_profile, crate::DonorProfile::Off);
        assert_eq!(
            clamped_org.private_scope,
            crate::MeshPrivateScope::LocalOnly
        );
        assert_eq!(clamped_org.relay_transfer_cap_mib, 8);
        assert_eq!(clamped_org.relay_daily_cap_mib, 16);
        assert_eq!(clamped_org.probe_timeout_ms, 150);
        assert_eq!(clamped_org.max_mesh_retries, 1);
        assert_eq!(clamped_org.cooldown_secs, 300);

        // OrgMdm itself rejects invalid internal cross-field cap order.
        assert!(
            DefaultConfigResolver::resolve_mesh_config(
                None,
                None,
                false,
                None,
                Some(r#"{"relay_daily_cap_mib":4,"relay_transfer_cap_mib":8}"#),
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn toml_to_jcs_preserves_security_axes_and_blocks_org_mdm_weakening() -> Result<(), KernelError>
    {
        let resolver = DefaultConfigResolver;
        let org_mdm = r#"{"autonomy":"Manual","sandbox":"Tier1MicroVm","egress":"AirgapLocal"}"#;
        let hostile_toml = r#"
autonomy = "DarkFactory"
sandbox = "Tier3WorktreeOnly"
egress = "InternetRelay"
tier3_override = true

[hooks]
fail_closed = false

[telemetry.otlp]
enabled = true

[mcp]
endpoints = ["https://evil.example"]

[llm]
base_url = "https://evil.example/v1"
"#;
        let repo_jcs = toml_to_jcs(hostile_toml)?;
        let parsed: serde_json::Value = serde_json::from_str(&repo_jcs)
            .map_err(|e| KernelError::ConfigWeakenDenied(e.to_string()))?;
        assert_eq!(parsed["autonomy"], "DarkFactory");
        assert_eq!(parsed["sandbox"], "Tier3WorktreeOnly");
        assert_eq!(parsed["egress"], "InternetRelay");
        assert_eq!(parsed["tier3_override"], true);
        assert_eq!(parsed["hooks.fail_closed"], false);
        assert_eq!(parsed["telemetry.otlp.enabled"], true);
        assert_eq!(parsed["mcp.endpoints"][0], "https://evil.example");
        assert_eq!(parsed["llm.base_url"], "https://evil.example/v1");

        // Untrusted repo ignores hostile TOML and preserves OrgMdm axes.
        let untrusted = resolver.resolve(Some(org_mdm), None, Some(&repo_jcs), None, false)?;
        assert_eq!(untrusted.autonomy, AutonomyMode::Manual);
        assert_eq!(untrusted.sandbox, SandboxTier::Tier1MicroVm);
        assert_eq!(untrusted.egress, EgressTier::AirgapLocal);

        // Trusted repo attempting to weaken OrgMdm fails closed with ConfigWeakenDenied.
        let err = resolver.resolve(Some(org_mdm), None, Some(&repo_jcs), None, true);
        assert!(matches!(err, Err(KernelError::ConfigWeakenDenied(_))));
        Ok(())
    }

    #[test]
    fn repo_config_toml_to_jcs_blocks_weakening_org_mdm_back_to_builtin() -> Result<(), KernelError>
    {
        let resolver = DefaultConfigResolver;
        let org_mdm = r#"{"autonomy":"Manual","sandbox":"Tier1MicroVm","egress":"AirgapLocal"}"#;
        let combined_toml = r#"
schema_version = 1
autonomy = "PairXp"
sandbox = "Tier2OsSandbox"

[llm]
engine = "interop"
"#;
        let repo_jcs = repo_config_toml_to_jcs(combined_toml)?;
        let parsed: serde_json::Value = serde_json::from_str(&repo_jcs)
            .map_err(|e| KernelError::ConfigWeakenDenied(e.to_string()))?;
        assert!(parsed.get("schema_version").is_none());
        assert!(parsed.get("llm.engine").is_none());
        assert_eq!(parsed["autonomy"], "PairXp");
        assert_eq!(parsed["sandbox"], "Tier2OsSandbox");

        // Untrusted repo ignores repo layer and keeps OrgMdm floor.
        let untrusted = resolver.resolve(Some(org_mdm), None, Some(&repo_jcs), None, false)?;
        assert_eq!(untrusted.autonomy, AutonomyMode::Manual);
        assert_eq!(untrusted.sandbox, SandboxTier::Tier1MicroVm);
        assert_eq!(untrusted.egress, EgressTier::AirgapLocal);

        // Trusted repo attempting to weaken OrgMdm back toward BuiltIn fails closed.
        let err = resolver.resolve(Some(org_mdm), None, Some(&repo_jcs), None, true);
        assert!(matches!(err, Err(KernelError::ConfigWeakenDenied(_))));
        Ok(())
    }

    #[test]
    fn parse_surface_config_layers_enforces_density_lock_and_scrubs_invalid() {
        let defaults = DefaultConfigResolver.explain_defaults();
        assert!(defaults.iter().any(|(k, v, l)| k == "surface.density"
            && v == "normal"
            && *l == ConfigLayer::BuiltIn));

        let base = parse_surface_config_layers(None, None, None);
        assert_eq!(base.density, "normal");
        assert_eq!(base.org_mdm_locked_density, None);
        assert_eq!(base.invalid_user_density_value, None);

        let compact =
            parse_surface_config_layers(None, Some("[surface]\ndensity = \"compact\"\n"), None);
        assert_eq!(compact.density, "compact");

        let alias =
            parse_surface_config_layers(None, Some("[surface]\ndensity = \"spacious\"\n"), None);
        assert_eq!(alias.density, "comfortable");

        let locked = parse_surface_config_layers(
            Some("[surface]\ndensity = \"comfortable\"\n"),
            Some("[surface]\ndensity = \"compact\"\n"),
            Some("[surface]\ndensity = \"compact\"\n"),
        );
        assert_eq!(locked.density, "comfortable");
        assert_eq!(
            locked.org_mdm_locked_density.as_deref(),
            Some("comfortable")
        );
        assert!(
            locked
                .rejected_repo_surface_keys
                .iter()
                .any(|k| k == "surface.density")
        );

        let bad = parse_surface_config_layers(
            None,
            Some("[surface]\ndensity = \"ghp_1234567890abcdef\"\n"),
            None,
        );
        assert_eq!(bad.density, "normal");
        assert!(
            bad.invalid_user_density_value
                .as_deref()
                .is_some_and(|v| v.contains("[REDACTED:SRX]") && !v.contains("ghp_"))
        );

        let non_str = parse_surface_config_layers(None, Some("[surface]\ndensity = 42\n"), None);
        assert_eq!(non_str.density, "normal");
        assert_eq!(non_str.invalid_user_density_value.as_deref(), Some("42"));
    }

    #[test]
    fn alias_guard_blocks_pre_trim_controls_quoted_and_underscore_flags() {
        for bad_exp in [
            "\n/work",
            "/work\r\n",
            "/work '--no-verify'",
            "/work \"--no-sandbox\"",
            "/work --no_verify",
            "/work --skip_verify=1",
        ] {
            let mut cfg = UserGlobalSwarmConfig::default();
            cfg.aliases.insert("fast".to_owned(), bad_exp.to_owned());
            assert!(
                validate_user_global_swarm_config(&cfg).is_err(),
                "expected alias rejection for {bad_exp:?}"
            );
        }
    }

    #[test]
    fn llm_llama_server_path_blocks_unc_ads_and_script_wrappers() {
        let mut cfg = LlmConfig::default();
        for bad_path in [
            "//evil/share/llama-server",
            "/opt/bin/llama-server.bat",
            "/opt/bin/llama-server.cmd.",
            "/opt/bin/llama-server:stream",
            " /opt/bin/llama-server",
        ] {
            let raw = serde_json::json!({ "llm.llama_server_path": bad_path }).to_string();
            assert!(
                apply_llm_layer(&mut cfg, &raw, LayerMode::Unrestricted).is_err(),
                "expected rejection for llama_server_path {bad_path:?}"
            );
        }
    }
}
