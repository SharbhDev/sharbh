//! Fail-closed sensible-defaults config resolver (`K-INV-13`) and env-ref validator (`KRN-FF-01`).

use crate::{AutonomyMode, ConfigLayer, EgressTier, KernelError, SandboxTier};
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
pub use srx_proto::{
    ConfigSyncScope, LlmEngineMode, LlmKvQuant, MAX_CONFIG_SYNC_KEY_BYTES, StandardProfile,
    classify_config_sync_scope,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

/// Maximum flattened leaf keys returned by [`classify_config_toml_scopes`].
pub const MAX_CONFIG_SYNC_KEYS: usize = 512;
/// Maximum encoded byte length for a routed config sync value.
pub const MAX_CONFIG_SYNC_VALUE_BYTES: usize = 4_096;
const MAX_CONFIG_TOML_DEPTH: usize = 8;

const MAX_SWARM_ALIASES: usize = 128;
const MAX_MODEL_PRESETS: usize = 64;
const MAX_ALIAS_EXPANSION_BYTES: usize = 512;
const MAX_PRESET_ROTATION: usize = 16;
const MAX_LLAMA_SERVER_PATH_BYTES: usize = 1_024;
/// Maximum accepted byte length for a config TOML document.
pub const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;
const MAX_STYLE_IDENT_BYTES: usize = 64;
const MAX_GATEWAY_BASE_URL_BYTES: usize = 2048;
const MAX_GATEWAY_KEY_ID_BYTES: usize = 128;
const MAX_GATEWAY_TRUSTED_KEYS: usize = 64;
const MAX_GATEWAY_REVOKED_KEYS: usize = 256;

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
        if expansion
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` contains control or invisible character"
            )));
        }
        if expansion.len() > MAX_ALIAS_EXPANSION_BYTES {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` expansion exceeds {MAX_ALIAS_EXPANSION_BYTES} bytes"
            )));
        }
        let trimmed = expansion.trim();
        if !trimmed.starts_with('/') {
            return Err(KernelError::ConfigWeakenDenied(format!(
                "alias `{name}` must start with `/`"
            )));
        }
        for tok in trimmed.split_whitespace() {
            let unquoted = tok.trim_matches(|c| matches!(c, '\'' | '"' | '`'));
            let flag = unquoted
                .split('=')
                .next()
                .unwrap_or(unquoted)
                .trim_matches(|c| matches!(c, '\'' | '"' | '`'))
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

/// Resolved `UserGlobal`/`OrgMdm` configuration for `Sharbh Gateway` (`ADR-0014`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayClientConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<srx_proto::GatewayMode>,
    #[serde(default)]
    pub require_attestation: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub trusted_gateway_keys: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub revoked_gateway_keys: BTreeSet<String>,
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
    #[serde(default)]
    pub gateway: GatewayClientConfig,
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
            gateway: GatewayClientConfig::default(),
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialGatewayClientConfig {
    base_url: Option<String>,
    mode: Option<srx_proto::GatewayMode>,
    require_attestation: Option<bool>,
    trusted_gateway_keys: Option<BTreeMap<String, String>>,
    revoked_gateway_keys: Option<Vec<String>>,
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
    #[serde(rename = "llm.gateway")]
    gateway: Option<PartialGatewayClientConfig>,
}

fn is_unsafe_llama_server_path(path: &str) -> bool {
    const SCRIPT_EXTS: &[&str] = &[
        ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".scr",
        ".com", ".pif",
    ];
    if path.trim().is_empty()
        || path.trim() != path
        || path.len() > MAX_LLAMA_SERVER_PATH_BYTES
        || path.starts_with("//")
        || path.starts_with("\\\\")
        || path.contains('\\')
        || path
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return true;
    }
    let bytes = path.as_bytes();
    let after_drive = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        &path[2..]
    } else {
        path
    };
    if after_drive.contains(':') {
        return true;
    }
    let p = Path::new(path);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return true;
    }
    let file_name = path
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim_end_matches(|c: char| c == '.' || c.is_whitespace())
        .to_ascii_lowercase();
    file_name.is_empty() || SCRIPT_EXTS.iter().any(|ext| file_name.ends_with(ext))
}

fn validate_gateway_key_id(id: &str) -> Result<(), KernelError> {
    if id.is_empty()
        || id.len() > MAX_GATEWAY_KEY_ID_BYTES
        || id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
    {
        return Err(KernelError::ConfigWeakenDenied("llm.gateway.key_id".into()));
    }
    Ok(())
}

fn validate_gateway_ed25519_pubkey_hex(hex: &str) -> Result<(), KernelError> {
    if hex.len() != 64
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(KernelError::ConfigWeakenDenied(
            "llm.gateway.trusted_gateway_keys".into(),
        ));
    }
    let mut bytes = [0u8; 32];
    let raw = hex.as_bytes();
    for i in 0..32 {
        let hi = match raw[i * 2] {
            b'0'..=b'9' => raw[i * 2] - b'0',
            b'a'..=b'f' => raw[i * 2] - b'a' + 10,
            _ => {
                return Err(KernelError::ConfigWeakenDenied(
                    "llm.gateway.trusted_gateway_keys".into(),
                ));
            }
        };
        let lo = match raw[i * 2 + 1] {
            b'0'..=b'9' => raw[i * 2 + 1] - b'0',
            b'a'..=b'f' => raw[i * 2 + 1] - b'a' + 10,
            _ => {
                return Err(KernelError::ConfigWeakenDenied(
                    "llm.gateway.trusted_gateway_keys".into(),
                ));
            }
        };
        bytes[i] = (hi << 4) | lo;
    }
    if bytes == [0u8; 32] {
        return Err(KernelError::ConfigWeakenDenied(
            "llm.gateway.trusted_gateway_keys".into(),
        ));
    }
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
        .map_err(|_| KernelError::ConfigWeakenDenied("llm.gateway.trusted_gateway_keys".into()))?;
    if vk.is_weak() {
        return Err(KernelError::ConfigWeakenDenied(
            "llm.gateway.trusted_gateway_keys".into(),
        ));
    }
    Ok(())
}

fn is_non_global_gateway_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
                || oct[0] == 0
                || oct[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_global_gateway_ip(std::net::IpAddr::V4(v4));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || seg[..6] == [0; 6]
                || (seg[0] == 0x2001 && (seg[1] == 0x0db8 || seg[1] == 0))
                || seg[0] == 0x2002
                || ((seg[0] & 0xfe00) == 0xfc00)
                || ((seg[0] & 0xffc0) == 0xfe80)
        }
    }
}

fn is_valid_gateway_port(port_str: &str) -> bool {
    !port_str.is_empty()
        && !port_str.starts_with('0')
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && matches!(port_str.parse::<u16>(), Ok(1..=u16::MAX))
}

fn is_numeric_ipv4_obfuscation(host: &str) -> bool {
    !host.is_empty()
        && host.split('.').all(|label| {
            !label.is_empty()
                && (label.bytes().all(|b| b.is_ascii_digit())
                    || label
                        .strip_prefix("0x")
                        .or_else(|| label.strip_prefix("0X"))
                        .is_some_and(|hex| {
                            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
                        }))
        })
}

fn validate_gateway_base_url(url: &str) -> Result<(), KernelError> {
    let deny = || KernelError::ConfigWeakenDenied("llm.gateway.base_url".into());
    if url.is_empty()
        || url.len() > MAX_GATEWAY_BASE_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || crate::is_invisible_format(c))
        || url.contains(['@', '?', '#', '\\', '%'])
    {
        return Err(deny());
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err(deny());
    };
    let (authority, path_opt) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if authority.is_empty() {
        return Err(deny());
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_str, tail)) = after_open.split_once(']') else {
            return Err(deny());
        };
        let v6: std::net::Ipv6Addr = v6_str.parse().map_err(|_| deny())?;
        if is_non_global_gateway_ip(std::net::IpAddr::V6(v6)) {
            return Err(deny());
        }
        if !tail.is_empty() {
            let Some(port_str) = tail.strip_prefix(':') else {
                return Err(deny());
            };
            if !is_valid_gateway_port(port_str) {
                return Err(deny());
            }
        }
    } else {
        let host = match authority.split_once(':') {
            Some((h, port_str)) => {
                if port_str.contains(':') || !is_valid_gateway_port(port_str) {
                    return Err(deny());
                }
                h
            }
            None => authority,
        };
        if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
            return Err(deny());
        }
        if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
            if is_non_global_gateway_ip(std::net::IpAddr::V4(v4)) {
                return Err(deny());
            }
        } else {
            if is_numeric_ipv4_obfuscation(host) {
                return Err(deny());
            }
            let lower = host.to_ascii_lowercase();
            if lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(deny());
            }
            for label in host.split('.') {
                if label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                {
                    return Err(deny());
                }
            }
        }
    }
    if let Some(path) = path_opt
        && path.split('/').any(|seg| matches!(seg, "." | ".."))
    {
        return Err(deny());
    }
    Ok(())
}

fn is_forbidden_repo_platform_key(key: &str) -> bool {
    matches!(
        key,
        "llm.base_url"
            | "llm.zdr_required"
            | "llm.allow_dynamic_routing"
            | "llm.allow_paid_spillover"
            | "llm.allow_unsigned_mirror"
            | "llm.trusted_gateway_keys"
            | "llm.revoked_gateway_keys"
    ) || key == "llm.providers"
        || key.starts_with("llm.providers.")
        || key == "llm.aggregators"
        || key.starts_with("llm.aggregators.")
        || key == "llm.gateway"
        || key.starts_with("llm.gateway.")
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
        if parsed.gateway.is_some() {
            return Err(KernelError::ConfigWeakenDenied("llm.gateway".into()));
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
        if is_unsafe_llama_server_path(&path) {
            return Err(KernelError::ConfigWeakenDenied(
                "llm.llama_server_path".into(),
            ));
        }
        cfg.llama_server_path = Some(path);
    }
    if let Some(gw) = parsed.gateway {
        if let Some(url) = gw.base_url {
            validate_gateway_base_url(&url)?;
            cfg.gateway.base_url = Some(url);
        }
        if let Some(gw_mode) = gw.mode {
            cfg.gateway.mode = Some(gw_mode);
        }
        if let Some(req_att) = gw.require_attestation {
            if tighten_only && cfg.gateway.require_attestation && !req_att {
                return Err(KernelError::ConfigWeakenDenied(
                    "llm.gateway.require_attestation".into(),
                ));
            }
            cfg.gateway.require_attestation = req_att;
        }
        if let Some(keys) = gw.trusted_gateway_keys {
            if keys.len() > MAX_GATEWAY_TRUSTED_KEYS {
                return Err(KernelError::ConfigWeakenDenied(
                    "llm.gateway.trusted_gateway_keys".into(),
                ));
            }
            for (kid, pk) in &keys {
                validate_gateway_key_id(kid)?;
                validate_gateway_ed25519_pubkey_hex(pk)?;
            }
            if mode == LayerMode::OrgMdmTightenOnly {
                cfg.gateway.trusted_gateway_keys = keys;
            } else {
                for (kid, pk) in keys {
                    cfg.gateway.trusted_gateway_keys.insert(kid, pk);
                }
                if cfg.gateway.trusted_gateway_keys.len() > MAX_GATEWAY_TRUSTED_KEYS {
                    return Err(KernelError::ConfigWeakenDenied(
                        "llm.gateway.trusted_gateway_keys".into(),
                    ));
                }
            }
        }
        if let Some(revoked) = gw.revoked_gateway_keys {
            if revoked.len() > MAX_GATEWAY_REVOKED_KEYS {
                return Err(KernelError::ConfigWeakenDenied(
                    "llm.gateway.revoked_gateway_keys".into(),
                ));
            }
            for kid in revoked {
                validate_gateway_key_id(&kid)?;
                cfg.gateway.revoked_gateway_keys.insert(kid);
            }
            if cfg.gateway.revoked_gateway_keys.len() > MAX_GATEWAY_REVOKED_KEYS {
                return Err(KernelError::ConfigWeakenDenied(
                    "llm.gateway.revoked_gateway_keys".into(),
                ));
            }
        }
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
const MAX_ANCHOR_PEERS: usize = 64;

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
    #[serde(default)]
    pub anchor_peers: Vec<String>,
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
            anchor_peers: Vec::new(),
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
    #[serde(rename = "collab.blob.anchor_peers")]
    anchor_peers: Option<Vec<String>>,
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
        if inner.is_empty() || inner.contains('%') {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.allowed_webseed_hosts".into(),
            ));
        }
        let ip = inner.parse::<std::net::Ipv6Addr>().map_err(|_| {
            KernelError::ConfigWeakenDenied("collab.blob.allowed_webseed_hosts".into())
        })?;
        return Ok(format!("[{ip}]"));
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
    let labels: Vec<&str> = lower.split('.').collect();
    if labels
        .iter()
        .any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
    {
        return Err(KernelError::ConfigWeakenDenied(
            "collab.blob.allowed_webseed_hosts".into(),
        ));
    }
    if let Ok(ip) = lower.parse::<std::net::Ipv4Addr>() {
        if lower != ip.to_string() {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.allowed_webseed_hosts".into(),
            ));
        }
    } else if labels.iter().all(|l| {
        l.bytes().all(|b| b.is_ascii_digit())
            || l.strip_prefix("0x")
                .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
    }) {
        return Err(KernelError::ConfigWeakenDenied(
            "collab.blob.allowed_webseed_hosts".into(),
        ));
    }
    Ok(lower)
}

fn normalize_anchor_peer_id(raw: &str) -> Result<String, KernelError> {
    if raw.len() != 64
        || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !raw.bytes().any(|b| b != b'0')
    {
        return Err(KernelError::ConfigWeakenDenied(
            "collab.blob.anchor_peers".into(),
        ));
    }
    Ok(raw.to_owned())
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

    if let Some(raw_peers) = parsed.anchor_peers {
        if raw_peers.len() > MAX_ANCHOR_PEERS {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.anchor_peers".into(),
            ));
        }
        let mut normalized = Vec::with_capacity(raw_peers.len());
        for raw in &raw_peers {
            let peer = normalize_anchor_peer_id(raw)?;
            if !normalized.contains(&peer) {
                normalized.push(peer);
            }
        }
        if tighten_only && normalized.iter().any(|p| !cfg.anchor_peers.contains(p)) {
            return Err(KernelError::ConfigWeakenDenied(
                "collab.blob.anchor_peers".into(),
            ));
        }
        cfg.anchor_peers = normalized;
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
                || k.starts_with("host_discovery.")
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
                "anchor_peers",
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
        if let Some(hd_tbl) = root.get("host_discovery").and_then(toml::Value::as_table) {
            for (k, v) in hd_tbl {
                if v.is_table() {
                    return Err(KernelError::ConfigWeakenDenied(format!(
                        "host_discovery.{k} must not be a table"
                    )));
                }
                let json_v = serde_json::to_value(v).map_err(|e| {
                    KernelError::ConfigWeakenDenied(format!("host_discovery.{k}: {e}"))
                })?;
                map.insert(format!("host_discovery.{k}"), json_v);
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
                "gateway",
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
            let norm_k = normalize_repo_key(k);
            if is_forbidden_repo_confinement_ack_key(&norm_k) || is_forbidden_repo_surface_key(k) {
                return Err(KernelError::ConfigWeakenDenied(k.clone()));
            }
            if k == "sandbox"
                && let Some(tbl) = v.as_table()
            {
                for sub_k in tbl.keys() {
                    let norm_sub = normalize_repo_key(sub_k);
                    if matches!(
                        norm_sub.as_str(),
                        "best_effort_acknowledged"
                            | "best_effort_acknowledgment"
                            | "acknowledge_best_effort"
                    ) {
                        return Err(KernelError::ConfigWeakenDenied(format!("sandbox.{sub_k}")));
                    }
                }
            }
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
                    | "llm.gateway"
                    | "host_discovery.enabled"
                    | "host_discovery.allow_account_probes"
                    | "host_discovery.allow_local_llm_probe"
                    | "host_discovery.allow_session_usage_scan"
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
        if let Some(hd_tbl) = root.get("host_discovery").and_then(toml::Value::as_table) {
            for (k, v) in hd_tbl {
                if v.is_table() {
                    return Err(KernelError::ConfigWeakenDenied(format!(
                        "host_discovery.{k} must not be a table"
                    )));
                }
                let json_v = serde_json::to_value(v).map_err(|e| {
                    KernelError::ConfigWeakenDenied(format!("host_discovery.{k}: {e}"))
                })?;
                map.insert(format!("host_discovery.{k}"), json_v);
            }
        }
        if let Some(gateway_tbl) = root
            .get("llm")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get("gateway"))
        {
            let json_v = serde_json::to_value(gateway_tbl)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("llm.gateway: {e}")))?;
            map.insert("llm.gateway".to_owned(), json_v);
        }
    }
    crate::to_jcs(&serde_json::Value::Object(map))
}

fn flatten_toml_scopes(
    table: &toml::map::Map<String, toml::Value>,
    prefix: &str,
    depth: usize,
    out: &mut BTreeMap<String, ConfigSyncScope>,
) -> Result<(), KernelError> {
    if depth > MAX_CONFIG_TOML_DEPTH {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "config nesting depth exceeds {MAX_CONFIG_TOML_DEPTH}"
        )));
    }
    for (k, v) in table {
        let key = if prefix.is_empty() {
            k.to_ascii_lowercase()
        } else {
            format!("{prefix}.{}", k.to_ascii_lowercase())
        };
        if let Some(sub) = v.as_table() {
            flatten_toml_scopes(sub, &key, depth + 1, out)?;
        } else {
            if out.len() >= MAX_CONFIG_SYNC_KEYS {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "config key count exceeds {MAX_CONFIG_SYNC_KEYS}"
                )));
            }
            out.insert(key.clone(), classify_config_sync_scope(&key));
        }
    }
    Ok(())
}

/// Parses a bounded TOML config string and classifies every leaf key into [`ConfigSyncScope`].
pub fn classify_config_toml_scopes(
    raw: &str,
) -> Result<BTreeMap<String, ConfigSyncScope>, KernelError> {
    if raw.len() > MAX_CONFIG_TOML_BYTES {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "config TOML size {} exceeds {MAX_CONFIG_TOML_BYTES}",
            raw.len()
        )));
    }
    let root: toml::Value = toml::from_str(raw)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    let Some(table) = root.as_table() else {
        return Err(KernelError::ConfigWeakenDenied(
            "config root must be a TOML table".into(),
        ));
    };
    let mut out = BTreeMap::new();
    flatten_toml_scopes(table, "", 0, &mut out)?;
    Ok(out)
}

/// Partitioned config sync plan separating vault-routed entries from blocked key names.
///
/// Values for `LocalOnly` and `SensitiveVault` entries are dropped immediately and never stored.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoutedConfigSyncPlan {
    pub appearance_wallboard: BTreeMap<String, String>,
    pub workspace: BTreeMap<String, String>,
    pub blocked_local: Vec<String>,
    pub blocked_sensitive: Vec<String>,
}

impl RoutedConfigSyncPlan {
    /// Returns the routed entries targeted at `vault_id`, or `None` for sensitive `ADR-0027` vaults.
    pub fn entries_for_vault(
        &self,
        vault_id: srx_proto::VaultId,
    ) -> Option<&BTreeMap<String, String>> {
        match vault_id {
            srx_proto::VaultId::AppearanceWallboard => Some(&self.appearance_wallboard),
            srx_proto::VaultId::Workspace => Some(&self.workspace),
            srx_proto::VaultId::SecurityPolicy
            | srx_proto::VaultId::Secrets
            | srx_proto::VaultId::HistoryMemory => None,
        }
    }

    /// Returns total entries eligible for Vault `0` or Vault `1` sync.
    pub fn total_routed(&self) -> usize {
        self.appearance_wallboard.len() + self.workspace.len()
    }

    /// Returns total keys blocked from plain config sync.
    pub fn total_blocked(&self) -> usize {
        self.blocked_local.len() + self.blocked_sensitive.len()
    }
}

fn format_routed_toml_value(val: &toml::Value) -> Result<String, KernelError> {
    let encoded = match val {
        toml::Value::String(s) => s.clone(),
        other => {
            let json_val = serde_json::to_value(other)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("config value: {e}")))?;
            serde_json::to_string(&json_val)
                .map_err(|e| KernelError::ConfigWeakenDenied(format!("config value: {e}")))?
        }
    };
    if encoded.len() > MAX_CONFIG_SYNC_VALUE_BYTES {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "routed config value size {} exceeds {MAX_CONFIG_SYNC_VALUE_BYTES}",
            encoded.len()
        )));
    }
    if encoded
        .chars()
        .any(|c| c.is_control() || srx_proto::is_invisible_or_control(c))
    {
        return Err(KernelError::ConfigWeakenDenied(
            "routed config value contains control or invisible characters".into(),
        ));
    }
    Ok(encoded)
}

fn partition_toml_table_for_sync(
    table: &toml::map::Map<String, toml::Value>,
    prefix: &str,
    depth: usize,
    seen_keys: &mut usize,
    matcher: &LinearSecretMatcher,
    plan: &mut RoutedConfigSyncPlan,
) -> Result<(), KernelError> {
    if depth > MAX_CONFIG_TOML_DEPTH {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "config nesting depth exceeds {MAX_CONFIG_TOML_DEPTH}"
        )));
    }
    for (k, v) in table {
        let key = if prefix.is_empty() {
            k.to_ascii_lowercase()
        } else {
            format!("{prefix}.{}", k.to_ascii_lowercase())
        };
        if let Some(sub) = v.as_table() {
            partition_toml_table_for_sync(sub, &key, depth + 1, seen_keys, matcher, plan)?;
        } else {
            if *seen_keys >= MAX_CONFIG_SYNC_KEYS {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "config key count exceeds {MAX_CONFIG_SYNC_KEYS}"
                )));
            }
            *seen_keys += 1;
            match classify_config_sync_scope(&key) {
                ConfigSyncScope::LocalOnly => {
                    plan.blocked_local.push(key);
                }
                ConfigSyncScope::SensitiveVault => {
                    plan.blocked_sensitive.push(key);
                }
                ConfigSyncScope::AppearanceWallboard => {
                    let encoded = format_routed_toml_value(v)?;
                    if matcher.redact(&encoded).1 > 0 {
                        plan.blocked_sensitive.push(key);
                    } else {
                        plan.appearance_wallboard.insert(key, encoded);
                    }
                }
                ConfigSyncScope::Workspace => {
                    let encoded = format_routed_toml_value(v)?;
                    if matcher.redact(&encoded).1 > 0 {
                        plan.blocked_sensitive.push(key);
                    } else {
                        plan.workspace.insert(key, encoded);
                    }
                }
            }
        }
    }
    Ok(())
}

/// Parses a bounded TOML config string and routes eligible keys into target sync vaults.
///
/// `LocalOnly` and `SensitiveVault` keys (plus any benign-named key whose value triggers
/// [`LinearSecretMatcher`]) are blocked and only their key names are recorded.
pub fn partition_config_toml_for_vault_sync(
    raw: &str,
) -> Result<RoutedConfigSyncPlan, KernelError> {
    if raw.len() > MAX_CONFIG_TOML_BYTES {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "config TOML size {} exceeds {MAX_CONFIG_TOML_BYTES}",
            raw.len()
        )));
    }
    let root: toml::Value = toml::from_str(raw)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    let Some(table) = root.as_table() else {
        return Err(KernelError::ConfigWeakenDenied(
            "config root must be a TOML table".into(),
        ));
    };
    let matcher = LinearSecretMatcher::new();
    let mut plan = RoutedConfigSyncPlan::default();
    let mut seen_keys = 0usize;
    partition_toml_table_for_sync(table, "", 0, &mut seen_keys, &matcher, &mut plan)?;
    plan.blocked_local.sort();
    plan.blocked_sensitive.sort();
    Ok(plan)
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

/// Updates `[host_discovery].allow_session_usage_scan` in a TOML document using `toml_edit`, preserving formatting.
pub fn set_host_discovery_usage_scan_in_toml(
    raw_toml: &str,
    enabled: bool,
) -> Result<String, KernelError> {
    let mut doc = raw_toml
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    if !doc.contains_key("host_discovery") {
        doc["host_discovery"] = toml_edit::table();
    } else if !doc["host_discovery"].is_table() {
        return Err(KernelError::ConfigWeakenDenied(
            "host_discovery must be a TOML table".into(),
        ));
    }
    doc["host_discovery"]["allow_session_usage_scan"] = toml_edit::value(enabled);
    Ok(doc.to_string())
}

/// Parses a user-facing `[network].egress_tier` slug into its canonical slug and [`EgressTier`].
pub fn parse_user_egress_slug(raw: &str) -> Result<(&'static str, EgressTier), KernelError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "airgap-local" | "airgap_local" | "airgaplocal" => {
            Ok(("airgap-local", EgressTier::AirgapLocal))
        }
        "cloud-proxy" | "cloud_proxy" | "internet-relay" | "internet_relay" => {
            Ok(("cloud-proxy", EgressTier::InternetRelay))
        }
        _ => Err(KernelError::ConfigWeakenDenied(
            "egress must be 'airgap-local' or 'cloud-proxy'".into(),
        )),
    }
}

/// Updates `[network].egress_tier` in a TOML document using `toml_edit`, preserving formatting.
pub fn set_network_egress_tier_in_toml(
    raw_toml: &str,
    tier_slug: &str,
) -> Result<(String, EgressTier), KernelError> {
    let (canonical, tier) = parse_user_egress_slug(tier_slug)?;
    let mut doc = raw_toml
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    if !doc.contains_key("network") {
        doc["network"] = toml_edit::table();
    } else if !doc["network"].is_table() {
        return Err(KernelError::ConfigWeakenDenied(
            "network must be a TOML table".into(),
        ));
    }
    doc["network"]["egress_tier"] = toml_edit::value(canonical);
    Ok((doc.to_string(), tier))
}

/// Reads `[network].egress_tier` from a user TOML document if present.
pub fn read_network_egress_tier_from_toml(
    raw_toml: &str,
) -> Result<Option<EgressTier>, KernelError> {
    let doc = raw_toml
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed TOML: {e}")))?;
    let Some(net) = doc.get("network") else {
        return Ok(None);
    };
    let Some(table) = net.as_table() else {
        return Err(KernelError::ConfigWeakenDenied(
            "network must be a TOML table".into(),
        ));
    };
    let Some(item) = table.get("egress_tier") else {
        return Ok(None);
    };
    let Some(raw) = item.as_str() else {
        return Err(KernelError::ConfigWeakenDenied(
            "network.egress_tier must be a string".into(),
        ));
    };
    parse_user_egress_slug(raw).map(|(_, tier)| Some(tier))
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

    /// Resolves `[host_discovery]` settings with tighten-only enforcement across repo and MDM layers.
    fn resolve_host_discovery(
        &self,
        user_global_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        repo_trusted: bool,
        cli_jcs: Option<&str>,
        org_mdm_jcs: Option<&str>,
    ) -> Result<HostDiscoveryConfig, KernelError> {
        DefaultConfigResolver::resolve_host_discovery_config(
            user_global_jcs,
            trusted_repo_head_jcs,
            repo_trusted,
            cli_jcs,
            org_mdm_jcs,
        )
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

/// Tighten-only `[host_discovery]` configuration (`design/autodetect.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostDiscoveryConfig {
    pub schema_version: u32,
    pub enabled: bool,
    pub allow_account_probes: bool,
    pub allow_local_llm_probe: bool,
    /// Strictly opt-in local JSONL session usage rollup scan (`v1.1`, default `false`).
    #[serde(default)]
    pub allow_session_usage_scan: bool,
}

impl Default for HostDiscoveryConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            enabled: true,
            allow_account_probes: true,
            allow_local_llm_probe: true,
            allow_session_usage_scan: false,
        }
    }
}

fn apply_host_discovery_bool(
    current: &mut bool,
    incoming: bool,
    key: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    match mode {
        LayerMode::Unrestricted => {
            *current = incoming;
        }
        LayerMode::TrustedRepoTightenOnly => {
            if !*current && incoming {
                return Err(KernelError::ConfigWeakenDenied(key.to_owned()));
            }
            *current = incoming;
        }
        LayerMode::OrgMdmTightenOnly => {
            *current = *current && incoming;
        }
    }
    Ok(())
}

fn apply_host_discovery_layer(
    cfg: &mut HostDiscoveryConfig,
    raw_jcs: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    let val: serde_json::Value = serde_json::from_str(raw_jcs).map_err(|e| {
        KernelError::ConfigWeakenDenied(format!("malformed host_discovery config layer: {e}"))
    })?;
    let Some(obj) = val.as_object() else {
        return Err(KernelError::ConfigWeakenDenied(
            "host_discovery config layer must be an object".into(),
        ));
    };

    if let Some(sv) = obj.get("schema_version") {
        let Some(v) = sv.as_u64() else {
            return Err(KernelError::ConfigWeakenDenied(
                "host_discovery.schema_version must be integer".into(),
            ));
        };
        if v != 1 {
            return Err(KernelError::ConfigWeakenDenied(
                "unsupported host_discovery schema_version".into(),
            ));
        }
    }

    let parse_bool = |field: &str, v: &serde_json::Value| -> Result<bool, KernelError> {
        v.as_bool()
            .ok_or_else(|| KernelError::ConfigWeakenDenied(format!("{field} must be boolean")))
    };

    for (key, value) in obj {
        match key.as_str() {
            "schema_version" => {}
            "host_discovery.enabled" => {
                let incoming = parse_bool(key, value)?;
                apply_host_discovery_bool(&mut cfg.enabled, incoming, key, mode)?;
            }
            "host_discovery.allow_account_probes" => {
                let incoming = parse_bool(key, value)?;
                apply_host_discovery_bool(&mut cfg.allow_account_probes, incoming, key, mode)?;
            }
            "host_discovery.allow_local_llm_probe" => {
                let incoming = parse_bool(key, value)?;
                apply_host_discovery_bool(&mut cfg.allow_local_llm_probe, incoming, key, mode)?;
            }
            "host_discovery.allow_session_usage_scan" => {
                let incoming = parse_bool(key, value)?;
                apply_host_discovery_bool(&mut cfg.allow_session_usage_scan, incoming, key, mode)?;
            }
            "host_discovery" => {
                let Some(nested) = value.as_object() else {
                    return Err(KernelError::ConfigWeakenDenied(
                        "host_discovery must be a table".into(),
                    ));
                };
                for (nk, nv) in nested {
                    match nk.as_str() {
                        "enabled" => {
                            let incoming = parse_bool("host_discovery.enabled", nv)?;
                            apply_host_discovery_bool(
                                &mut cfg.enabled,
                                incoming,
                                "host_discovery.enabled",
                                mode,
                            )?;
                        }
                        "allow_account_probes" => {
                            let incoming = parse_bool("host_discovery.allow_account_probes", nv)?;
                            apply_host_discovery_bool(
                                &mut cfg.allow_account_probes,
                                incoming,
                                "host_discovery.allow_account_probes",
                                mode,
                            )?;
                        }
                        "allow_local_llm_probe" => {
                            let incoming = parse_bool("host_discovery.allow_local_llm_probe", nv)?;
                            apply_host_discovery_bool(
                                &mut cfg.allow_local_llm_probe,
                                incoming,
                                "host_discovery.allow_local_llm_probe",
                                mode,
                            )?;
                        }
                        "allow_session_usage_scan" => {
                            let incoming =
                                parse_bool("host_discovery.allow_session_usage_scan", nv)?;
                            apply_host_discovery_bool(
                                &mut cfg.allow_session_usage_scan,
                                incoming,
                                "host_discovery.allow_session_usage_scan",
                                mode,
                            )?;
                        }
                        other => {
                            return Err(KernelError::ConfigWeakenDenied(format!(
                                "unknown host_discovery key `{other}`"
                            )));
                        }
                    }
                }
            }
            other if other.starts_with("host_discovery.") => {
                return Err(KernelError::ConfigWeakenDenied(format!(
                    "unknown host_discovery key `{other}`"
                )));
            }
            _ => {}
        }
    }
    Ok(())
}

/// Default daemon-wide concurrent `srx-wasm` PTC worker ceiling.
pub const DEFAULT_PTC_MAX_WORKERS: u32 = 4;
/// Hard ceiling on daemon-wide concurrent `srx-wasm` PTC workers.
pub const HARD_MAX_PTC_WORKERS: u32 = 8;
/// Default checkpoint TTL (`24 h`) for suspended `v0.2.0` PTC executions.
pub const DEFAULT_PTC_CHECKPOINT_TTL_SECS: u64 = 86_400;
/// Hard ceiling on checkpoint TTL (`24 h`) for suspended `v0.2.0` PTC executions.
pub const HARD_MAX_PTC_CHECKPOINT_TTL_SECS: u64 = 86_400;
/// Default per-session cap on active suspended `v0.2.0` PTC checkpoints.
pub const DEFAULT_PTC_MAX_CHECKPOINTS_PER_SESSION: u32 = 16;
/// Hard ceiling on per-session active suspended `v0.2.0` PTC checkpoints.
pub const HARD_MAX_PTC_MAX_CHECKPOINTS_PER_SESSION: u32 = 64;

const fn default_ptc_checkpoint_ttl_secs() -> u64 {
    DEFAULT_PTC_CHECKPOINT_TTL_SECS
}

const fn default_ptc_max_checkpoints_per_session() -> u32 {
    DEFAULT_PTC_MAX_CHECKPOINTS_PER_SESSION
}

/// Tighten-only `[ptc]` configuration (`design/ptc.md` RD-5, `design/codemode.md` RD-1..RD-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcConfig {
    pub schema_version: u32,
    pub enabled: bool,
    pub max_workers: u32,
    pub limits: srx_proto::PtcScriptLimits,
    #[serde(default)]
    pub allow_mutations: bool,
    #[serde(default)]
    pub inbound_mcp_enabled: bool,
    #[serde(default = "default_ptc_checkpoint_ttl_secs")]
    pub checkpoint_ttl_secs: u64,
    #[serde(default = "default_ptc_max_checkpoints_per_session")]
    pub max_checkpoints_per_session: u32,
}

impl Default for PtcConfig {
    fn default() -> Self {
        Self {
            schema_version: 1,
            enabled: true,
            max_workers: DEFAULT_PTC_MAX_WORKERS,
            limits: srx_proto::PtcScriptLimits::default(),
            allow_mutations: false,
            inbound_mcp_enabled: false,
            checkpoint_ttl_secs: DEFAULT_PTC_CHECKPOINT_TTL_SECS,
            max_checkpoints_per_session: DEFAULT_PTC_MAX_CHECKPOINTS_PER_SESSION,
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialPtcLimits {
    max_vm_ops: Option<u64>,
    max_heap_bytes: Option<u64>,
    max_bindings: Option<u32>,
    vm_cpu_timeout_ms: Option<u64>,
    per_host_call_timeout_ms: Option<u64>,
    total_wall_timeout_ms: Option<u64>,
    max_host_calls: Option<u32>,
    max_parallel_fanout: Option<u32>,
    max_output_bytes: Option<u32>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartialPtcConfig {
    schema_version: Option<u32>,
    enabled: Option<bool>,
    max_workers: Option<u32>,
    limits: Option<PartialPtcLimits>,
    allow_mutations: Option<bool>,
    inbound_mcp_enabled: Option<bool>,
    checkpoint_ttl_secs: Option<u64>,
    max_checkpoints_per_session: Option<u32>,
}

fn apply_ptc_layer(
    cfg: &mut PtcConfig,
    raw_json: &str,
    mode: LayerMode,
) -> Result<(), KernelError> {
    let parsed: PartialPtcConfig = serde_json::from_str(raw_json)
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed ptc config layer: {e}")))?;
    if parsed.schema_version.unwrap_or(1) != 1 {
        return Err(KernelError::ConfigWeakenDenied(
            "unsupported ptc schema_version".into(),
        ));
    }
    if let Some(w) = parsed.max_workers
        && (w == 0 || w > HARD_MAX_PTC_WORKERS)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "ptc.max_workers out of bounds (1..={HARD_MAX_PTC_WORKERS})"
        )));
    }
    if let Some(ttl) = parsed.checkpoint_ttl_secs
        && (ttl == 0 || ttl > HARD_MAX_PTC_CHECKPOINT_TTL_SECS)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "ptc.checkpoint_ttl_secs out of bounds (1..={HARD_MAX_PTC_CHECKPOINT_TTL_SECS})"
        )));
    }
    if let Some(max_ckpt) = parsed.max_checkpoints_per_session
        && (max_ckpt == 0 || max_ckpt > HARD_MAX_PTC_MAX_CHECKPOINTS_PER_SESSION)
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "ptc.max_checkpoints_per_session out of bounds (1..={HARD_MAX_PTC_MAX_CHECKPOINTS_PER_SESSION})"
        )));
    }

    // Validate candidate limits against hard bounds first.
    let mut cand = cfg.limits;
    if let Some(ref l) = parsed.limits {
        if let Some(v) = l.max_vm_ops {
            cand.max_vm_ops = v;
        }
        if let Some(v) = l.max_heap_bytes {
            cand.max_heap_bytes = v;
        }
        if let Some(v) = l.max_bindings {
            cand.max_bindings = v;
        }
        if let Some(v) = l.vm_cpu_timeout_ms {
            cand.vm_cpu_timeout_ms = v;
        }
        if let Some(v) = l.per_host_call_timeout_ms {
            cand.per_host_call_timeout_ms = v;
        }
        if let Some(v) = l.total_wall_timeout_ms {
            cand.total_wall_timeout_ms = v;
        }
        if let Some(v) = l.max_host_calls {
            cand.max_host_calls = v;
        }
        if let Some(v) = l.max_parallel_fanout {
            cand.max_parallel_fanout = v;
        }
        if let Some(v) = l.max_output_bytes {
            cand.max_output_bytes = v;
        }
    }
    cand.validate()
        .map_err(|e| KernelError::ConfigWeakenDenied(e.to_string()))?;

    match mode {
        LayerMode::Unrestricted => {
            if let Some(enabled) = parsed.enabled {
                cfg.enabled = enabled;
            }
            if let Some(w) = parsed.max_workers {
                cfg.max_workers = w;
            }
            if let Some(allow_mutations) = parsed.allow_mutations {
                cfg.allow_mutations = allow_mutations;
            }
            if let Some(inbound_mcp_enabled) = parsed.inbound_mcp_enabled {
                cfg.inbound_mcp_enabled = inbound_mcp_enabled;
            }
            if let Some(ttl) = parsed.checkpoint_ttl_secs {
                cfg.checkpoint_ttl_secs = ttl;
            }
            if let Some(max_ckpt) = parsed.max_checkpoints_per_session {
                cfg.max_checkpoints_per_session = max_ckpt;
            }
            cfg.limits = cand;
        }
        LayerMode::TrustedRepoTightenOnly | LayerMode::OrgMdmTightenOnly => {
            if let Some(enabled) = parsed.enabled {
                if !cfg.enabled && enabled {
                    return Err(KernelError::ConfigWeakenDenied("ptc.enabled".into()));
                }
                cfg.enabled = cfg.enabled && enabled;
            }
            if let Some(w) = parsed.max_workers {
                if w > cfg.max_workers {
                    return Err(KernelError::ConfigWeakenDenied("ptc.max_workers".into()));
                }
                cfg.max_workers = w;
            }
            if let Some(allow_mutations) = parsed.allow_mutations {
                if !cfg.allow_mutations && allow_mutations {
                    return Err(KernelError::ConfigWeakenDenied(
                        "ptc.allow_mutations".into(),
                    ));
                }
                cfg.allow_mutations = cfg.allow_mutations && allow_mutations;
            }
            if let Some(inbound_mcp_enabled) = parsed.inbound_mcp_enabled {
                if !cfg.inbound_mcp_enabled && inbound_mcp_enabled {
                    return Err(KernelError::ConfigWeakenDenied(
                        "ptc.inbound_mcp_enabled".into(),
                    ));
                }
                cfg.inbound_mcp_enabled = cfg.inbound_mcp_enabled && inbound_mcp_enabled;
            }
            check_tighten_u64(
                "ptc.checkpoint_ttl_secs",
                cfg.checkpoint_ttl_secs,
                parsed.checkpoint_ttl_secs,
            )?;
            if let Some(ttl) = parsed.checkpoint_ttl_secs {
                cfg.checkpoint_ttl_secs = ttl;
            }
            check_tighten_u64(
                "ptc.max_checkpoints_per_session",
                u64::from(cfg.max_checkpoints_per_session),
                parsed.max_checkpoints_per_session.map(u64::from),
            )?;
            if let Some(max_ckpt) = parsed.max_checkpoints_per_session {
                cfg.max_checkpoints_per_session = max_ckpt;
            }
            if let Some(ref l) = parsed.limits {
                check_tighten_u64("ptc.limits.max_vm_ops", cfg.limits.max_vm_ops, l.max_vm_ops)?;
                check_tighten_u64(
                    "ptc.limits.max_heap_bytes",
                    cfg.limits.max_heap_bytes,
                    l.max_heap_bytes,
                )?;
                check_tighten_u64(
                    "ptc.limits.max_bindings",
                    u64::from(cfg.limits.max_bindings),
                    l.max_bindings.map(u64::from),
                )?;
                check_tighten_u64(
                    "ptc.limits.vm_cpu_timeout_ms",
                    cfg.limits.vm_cpu_timeout_ms,
                    l.vm_cpu_timeout_ms,
                )?;
                check_tighten_u64(
                    "ptc.limits.per_host_call_timeout_ms",
                    cfg.limits.per_host_call_timeout_ms,
                    l.per_host_call_timeout_ms,
                )?;
                check_tighten_u64(
                    "ptc.limits.total_wall_timeout_ms",
                    cfg.limits.total_wall_timeout_ms,
                    l.total_wall_timeout_ms,
                )?;
                check_tighten_u64(
                    "ptc.limits.max_host_calls",
                    u64::from(cfg.limits.max_host_calls),
                    l.max_host_calls.map(u64::from),
                )?;
                check_tighten_u64(
                    "ptc.limits.max_parallel_fanout",
                    u64::from(cfg.limits.max_parallel_fanout),
                    l.max_parallel_fanout.map(u64::from),
                )?;
                check_tighten_u64(
                    "ptc.limits.max_output_bytes",
                    u64::from(cfg.limits.max_output_bytes),
                    l.max_output_bytes.map(u64::from),
                )?;
            }
            cfg.limits = cfg.limits.clamp(&cand);
        }
    }
    Ok(())
}

fn check_tighten_u64(field: &str, current: u64, next: Option<u64>) -> Result<(), KernelError> {
    if let Some(v) = next
        && v > current
    {
        return Err(KernelError::ConfigWeakenDenied(field.to_owned()));
    }
    Ok(())
}

impl DefaultConfigResolver {
    /// Resolves `[ptc]` settings with tighten-only enforcement across repo and MDM layers.
    pub fn resolve_ptc_config(
        user_global_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        repo_trusted: bool,
        cli_jcs: Option<&str>,
        org_mdm_jcs: Option<&str>,
    ) -> Result<PtcConfig, KernelError> {
        let mut cfg = PtcConfig::default();
        if let Some(raw) = user_global_jcs {
            apply_ptc_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_ptc_layer(&mut cfg, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_ptc_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_ptc_layer(&mut cfg, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        Ok(cfg)
    }

    /// Resolves `[host_discovery]` settings with tighten-only enforcement across repo and MDM layers.
    pub fn resolve_host_discovery_config(
        user_global_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        repo_trusted: bool,
        cli_jcs: Option<&str>,
        org_mdm_jcs: Option<&str>,
    ) -> Result<HostDiscoveryConfig, KernelError> {
        let mut cfg = HostDiscoveryConfig::default();
        if let Some(raw) = user_global_jcs {
            apply_host_discovery_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if repo_trusted && let Some(raw) = trusted_repo_head_jcs {
            apply_host_discovery_layer(&mut cfg, raw, LayerMode::TrustedRepoTightenOnly)?;
        }
        if let Some(raw) = cli_jcs {
            apply_host_discovery_layer(&mut cfg, raw, LayerMode::Unrestricted)?;
        }
        if let Some(raw) = org_mdm_jcs {
            apply_host_discovery_layer(&mut cfg, raw, LayerMode::OrgMdmTightenOnly)?;
        }
        Ok(cfg)
    }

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
    #[serde(rename = "llm.gateway")]
    llm_gateway: Option<serde_json::Value>,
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
    host_discovery: Option<serde_json::Value>,
    #[serde(rename = "host_discovery.enabled")]
    host_discovery_enabled: Option<bool>,
    #[serde(rename = "host_discovery.allow_account_probes")]
    host_discovery_allow_account_probes: Option<bool>,
    #[serde(rename = "host_discovery.allow_local_llm_probe")]
    host_discovery_allow_local_llm_probe: Option<bool>,
    #[serde(rename = "host_discovery.allow_session_usage_scan")]
    host_discovery_allow_session_usage_scan: Option<bool>,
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
        // Checked on the resolved axes, so an `OrgMdm` clamp still applies first.
        if !srx_policy::release::permits_autonomy(axes.autonomy) {
            return Err(KernelError::ConfigWeakenDenied(
                srx_policy::release::AUTONOMY_LOCKED_MESSAGE.to_owned(),
            ));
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
                "surface.profile".into(),
                "auto".into(),
                ConfigLayer::BuiltIn,
            ),
            (
                "surface.density".into(),
                "normal".into(),
                ConfigLayer::BuiltIn,
            ),
            (
                "surface.chrome_opacity_pct".into(),
                "100".into(),
                ConfigLayer::BuiltIn,
            ),
        ]
    }
}

fn normalize_repo_key(key: &str) -> String {
    key.chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_forbidden_repo_surface_key(key: &str) -> bool {
    let norm = normalize_repo_key(key);
    matches!(norm.as_str(), "surface" | "graphics" | "shader" | "ui")
        || norm.starts_with("surface.")
        || norm.starts_with("graphics.")
        || norm.starts_with("shader.")
        || norm.starts_with("ui.")
}

fn is_forbidden_repo_confinement_ack_key(key: &str) -> bool {
    matches!(
        key,
        "best_effort_acknowledgment"
            | "best_effort_acknowledged"
            | "acknowledge_best_effort"
            | "confinement"
            | "sandbox.best_effort_acknowledged"
            | "sandbox.best_effort_acknowledgment"
            | "sandbox.acknowledge_best_effort"
    ) || key.starts_with("best_effort")
        || key.starts_with("confinement.")
        || key.starts_with("sandbox.best_effort")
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
                || key.starts_with("theme.")
                || key.starts_with("fonts.")
                || is_forbidden_repo_surface_key(key)
                || is_forbidden_repo_confinement_ack_key(key)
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
        if parsed.llm_gateway.is_some() {
            return Err(KernelError::ConfigWeakenDenied("llm.gateway".into()));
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
        if parsed.host_discovery.is_some()
            || parsed.host_discovery_enabled.is_some()
            || parsed.host_discovery_allow_account_probes.is_some()
            || parsed.host_discovery_allow_local_llm_probe.is_some()
            || parsed.host_discovery_allow_session_usage_scan.is_some()
        {
            let mut probe = HostDiscoveryConfig::default();
            apply_host_discovery_layer(&mut probe, raw_json, LayerMode::TrustedRepoTightenOnly)?;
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

/// Parsed `[surface]` adaptive fidelity, density, and chrome opacity configuration across
/// `ConfigLayer 0..=4` (`INV-SURF-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceConfig {
    pub profile: String,
    pub level_pct: Option<u8>,
    pub backdrop_mode: String,
    pub max_refresh_hz: Option<u32>,
    pub density: String,
    pub chrome_posture: String,
    pub chrome_opacity_pct: Option<u8>,
    pub effective_chrome_opacity_pct: u8,
    pub chrome_opacity_clamp_reason: Option<String>,
    pub safe_graphics: bool,
    pub org_mdm_max_fidelity: Option<String>,
    pub org_mdm_locked_density: Option<String>,
    pub org_mdm_locked_chrome_posture: Option<String>,
    pub org_mdm_min_opacity_pct: Option<u8>,
    pub org_mdm_disable_low_contrast_opt_in: Option<bool>,
    pub invalid_user_density_value: Option<String>,
    pub invalid_user_chrome_posture_value: Option<String>,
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
            chrome_posture: "canvas".to_owned(),
            chrome_opacity_pct: None,
            effective_chrome_opacity_pct: 100,
            chrome_opacity_clamp_reason: None,
            safe_graphics: false,
            org_mdm_max_fidelity: None,
            org_mdm_locked_density: None,
            org_mdm_locked_chrome_posture: None,
            org_mdm_min_opacity_pct: None,
            org_mdm_disable_low_contrast_opt_in: None,
            invalid_user_density_value: None,
            invalid_user_chrome_posture_value: None,
            rejected_repo_surface_keys: Vec::new(),
        }
    }
}

fn parse_chrome_posture_str(raw: &str) -> Option<&'static str> {
    if raw
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return None;
    }
    match raw.trim().to_ascii_lowercase().as_str() {
        "canvas" => Some("canvas"),
        "quiet" => Some("quiet"),
        "pinned" => Some("pinned"),
        _ => None,
    }
}

fn chrome_posture_rank(s: &str) -> Option<u8> {
    match s {
        "canvas" => Some(0),
        "quiet" => Some(1),
        "pinned" => Some(2),
        _ => None,
    }
}

fn scrub_invalid_surface_value(raw: &str) -> String {
    let scrubber = LinearSecretMatcher::new();
    let (clean, _) = scrubber.redact(raw);
    let filtered: String = clean
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .collect();
    filtered.trim().chars().take(64).collect()
}

fn fidelity_rank(s: &str) -> Option<u8> {
    srx_proto::FidelityProfile::parse_str(s).map(srx_proto::FidelityProfile::to_u8)
}

fn parse_strict_pct_item(item: &toml_edit::Item) -> Option<u8> {
    let val = item.as_integer()?;
    if (0..=100).contains(&val) {
        Some(val as u8)
    } else {
        None
    }
}

/// Parses `OrgMdm`, `UserGlobal`, and untrusted repo TOML layers into a [`SurfaceConfig`].
///
/// Repo `[surface]`, `[graphics]`, `[shader]`, and `[ui]` keys are always rejected and scrubbed
/// with [`LinearSecretMatcher`]. `OrgMdm` is tighten-only and never loosens lower layers.
pub fn parse_surface_config_layers(
    org_mdm_toml: Option<&str>,
    user_global_toml: Option<&str>,
    repo_toml: Option<&str>,
) -> SurfaceConfig {
    resolve_surface_config_layers(org_mdm_toml, false, user_global_toml, repo_toml)
}

fn sanitize_kernel_label(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut truncated = false;
    for (count, ch) in raw
        .chars()
        .filter(|c| !c.is_control() && !crate::is_invisible_format(*c))
        .enumerate()
    {
        if count >= max_chars {
            truncated = true;
            break;
        }
        out.push(ch);
    }
    if truncated {
        out.push_str("...");
    }
    out
}

fn apply_org_mdm_malformed_lock(cfg: &mut SurfaceConfig) {
    cfg.profile = srx_proto::FidelityProfile::Flat.as_str().to_owned();
    cfg.backdrop_mode = "opaque".to_owned();
    cfg.org_mdm_max_fidelity = Some(srx_proto::FidelityProfile::Flat.as_str().to_owned());
    cfg.org_mdm_min_opacity_pct = Some(100);
    cfg.effective_chrome_opacity_pct = 100;
    if cfg.chrome_opacity_clamp_reason.is_none() {
        cfg.chrome_opacity_clamp_reason = Some("org_mdm_malformed".to_owned());
    }
}

/// Resolves `[surface]` config across monotonic tighten-only `ConfigLayer 0..=4`:
/// `BuiltIn(0)` -> `UserGlobal(1)` -> `TrustedRepoHead(2)` -> `Cli(3)` -> `OrgMdm(4)`.
///
/// Flat `[surface]` keys are parsed strictly via `toml_edit` outside `PartialConfig`.
/// `OrgMdm` only tightens opacity floor and locks; it never loosens `Cli(3)` `--safe-graphics`.
/// Malformed `OrgMdm` TOML or invalid `org_mdm_min_opacity_pct` fails closed to `flat` / `100%`.
pub fn resolve_surface_config_layers(
    org_mdm_toml: Option<&str>,
    cli_safe_graphics: bool,
    user_global_toml: Option<&str>,
    repo_toml: Option<&str>,
) -> SurfaceConfig {
    let mut cfg = SurfaceConfig::default();

    // ConfigLayer::UserGlobal(1)
    if let Some(raw) = user_global_toml
        && let Ok(doc) = raw.parse::<toml_edit::DocumentMut>()
        && let Some(surf_tbl) = doc.get("surface").and_then(toml_edit::Item::as_table_like)
    {
        if let Some(p) = surf_tbl.get("profile").and_then(toml_edit::Item::as_str) {
            if p.eq_ignore_ascii_case("auto") {
                cfg.profile = "auto".to_owned();
            } else if let Some(parsed) = srx_proto::FidelityProfile::parse_str(p) {
                cfg.profile = parsed.as_str().to_owned();
            }
        }
        if let Some(item) = surf_tbl.get("level_pct")
            && let Some(pct) = parse_strict_pct_item(item)
        {
            cfg.level_pct = Some(pct);
        }
        if let Some(item) = surf_tbl.get("chrome_opacity_pct")
            && let Some(pct) = parse_strict_pct_item(item)
        {
            cfg.chrome_opacity_pct = Some(pct);
            cfg.effective_chrome_opacity_pct = pct;
        }
        if let Some(bm) = surf_tbl
            .get("backdrop_mode")
            .and_then(toml_edit::Item::as_str)
            && matches!(bm, "auto" | "vibrancy" | "opaque")
        {
            cfg.backdrop_mode = bm.to_owned();
        }
        if let Some(hz) = surf_tbl
            .get("max_refresh_hz")
            .and_then(toml_edit::Item::as_integer)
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
        if let Some(cp_val) = surf_tbl.get("chrome_posture") {
            match cp_val.as_str() {
                Some(s) => {
                    if let Some(parsed) = parse_chrome_posture_str(s) {
                        cfg.chrome_posture = parsed.to_owned();
                    } else {
                        cfg.invalid_user_chrome_posture_value =
                            Some(scrub_invalid_surface_value(s));
                    }
                }
                None => {
                    cfg.invalid_user_chrome_posture_value =
                        Some(scrub_invalid_surface_value(&cp_val.to_string()));
                }
            }
        }
    }

    // ConfigLayer::TrustedRepoHead(2) — reject all surface/graphics/shader/ui keys
    if let Some(raw) = repo_toml {
        const MAX_REJECTED_REPO_SURFACE_KEYS: usize = 64;
        const MAX_REJECTED_REPO_KEY_CHARS: usize = 128;
        match raw.parse::<toml_edit::DocumentMut>() {
            Ok(doc) => {
                let scrubber = LinearSecretMatcher::new();
                let mut push_rejected = |key: &str| {
                    if cfg.rejected_repo_surface_keys.len() >= MAX_REJECTED_REPO_SURFACE_KEYS {
                        return;
                    }
                    let (redacted, _) = scrubber.redact(key);
                    let clean = sanitize_kernel_label(&redacted, MAX_REJECTED_REPO_KEY_CHARS);
                    if !cfg.rejected_repo_surface_keys.contains(&clean) {
                        cfg.rejected_repo_surface_keys.push(clean);
                    }
                };
                for (k, v) in doc.iter() {
                    let norm = normalize_repo_key(k);
                    if matches!(norm.as_str(), "surface" | "graphics" | "shader" | "ui") {
                        if let Some(tbl) = v.as_table_like() {
                            if tbl.is_empty() {
                                push_rejected(&norm);
                            } else {
                                for (sub, _) in tbl.iter() {
                                    let sub_norm = normalize_repo_key(sub);
                                    push_rejected(&format!("{norm}.{sub_norm}"));
                                }
                            }
                        } else {
                            push_rejected(&norm);
                        }
                    } else if is_forbidden_repo_surface_key(k) {
                        push_rejected(&norm);
                    }
                }
            }
            Err(_) => {
                cfg.rejected_repo_surface_keys
                    .push("__repo_toml_parse_error__".to_owned());
            }
        }
    }

    // ConfigLayer::Cli(3) — --safe-graphics kill-switch locks F2 Flat opaque
    if cli_safe_graphics {
        cfg.safe_graphics = true;
        cfg.profile = srx_proto::FidelityProfile::Flat.as_str().to_owned();
        cfg.backdrop_mode = "opaque".to_owned();
        cfg.effective_chrome_opacity_pct = 100;
        cfg.chrome_opacity_clamp_reason = Some("safe_graphics".to_owned());
    }

    // ConfigLayer::OrgMdm(4) — strictly tighten-only, never loosens Cli(3); fail-closed on parse error.
    if let Some(raw) = org_mdm_toml {
        match raw.parse::<toml_edit::DocumentMut>() {
            Ok(doc) => {
                if let Some(surf_item) = doc.get("surface") {
                    if let Some(surf_tbl) = surf_item.as_table_like() {
                        if let Some(mf_item) = surf_tbl.get("max_fidelity") {
                            cfg.org_mdm_max_fidelity = Some(
                                mf_item
                                    .as_str()
                                    .and_then(srx_proto::FidelityProfile::parse_str)
                                    .unwrap_or(srx_proto::FidelityProfile::Flat)
                                    .as_str()
                                    .to_owned(),
                            );
                        }
                        if let Some(d) = surf_tbl.get("density").and_then(toml_edit::Item::as_str)
                            && let Some(parsed) = srx_proto::UiDensity::parse_str(d)
                        {
                            cfg.org_mdm_locked_density = Some(parsed.as_str().to_owned());
                        }
                        if let Some(cp_item) = surf_tbl.get("chrome_posture") {
                            cfg.org_mdm_locked_chrome_posture = Some(
                                cp_item
                                    .as_str()
                                    .and_then(parse_chrome_posture_str)
                                    .unwrap_or("pinned")
                                    .to_owned(),
                            );
                        }
                        if let Some(item) = surf_tbl.get("org_mdm_min_opacity_pct") {
                            if let Some(min_pct) = parse_strict_pct_item(item) {
                                cfg.org_mdm_min_opacity_pct = Some(min_pct);
                            } else {
                                cfg.org_mdm_min_opacity_pct = Some(100);
                                cfg.effective_chrome_opacity_pct = 100;
                                if cfg.chrome_opacity_clamp_reason.is_none() {
                                    cfg.chrome_opacity_clamp_reason =
                                        Some("org_mdm_invalid_opacity".to_owned());
                                }
                            }
                        }
                        if let Some(lc_item) = surf_tbl.get("org_mdm_disable_low_contrast_opt_in") {
                            let disable_lc = lc_item.as_bool().unwrap_or(true);
                            cfg.org_mdm_disable_low_contrast_opt_in = Some(
                                cfg.org_mdm_disable_low_contrast_opt_in.unwrap_or(false)
                                    || disable_lc,
                            );
                        }
                    } else {
                        apply_org_mdm_malformed_lock(&mut cfg);
                    }
                }
            }
            Err(_) => {
                apply_org_mdm_malformed_lock(&mut cfg);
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

    if let Some(locked_cp) = cfg.org_mdm_locked_chrome_posture.as_deref()
        && let Some(locked_r) = chrome_posture_rank(locked_cp)
        && let Some(cur_r) = chrome_posture_rank(&cfg.chrome_posture)
        && cur_r < locked_r
    {
        cfg.chrome_posture = locked_cp.to_owned();
    }

    if let Some(min_pct) = cfg.org_mdm_min_opacity_pct
        && cfg.effective_chrome_opacity_pct < min_pct
    {
        cfg.effective_chrome_opacity_pct = min_pct;
        if cfg.chrome_opacity_clamp_reason.is_none() {
            cfg.chrome_opacity_clamp_reason = Some("org_mdm_min_opacity".to_owned());
        }
    }

    cfg
}

/// Result of resolving `[surface]` config against an OS `OrgMdm` policy loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurfaceConfigResolution {
    pub config: SurfaceConfig,
    pub org_mdm_loaded: bool,
    pub org_mdm_failed_closed: bool,
}

#[derive(Default)]
struct ExtractedMdmSurface {
    max_fidelity: Option<String>,
    density: Option<String>,
    chrome_posture: Option<String>,
    min_opacity_pct: Option<u8>,
    disable_low_contrast_opt_in: Option<bool>,
}

impl ExtractedMdmSurface {
    fn set_max_fidelity(&mut self, raw: &str) -> Result<(), KernelError> {
        let parsed = srx_proto::FidelityProfile::parse_str(raw).ok_or_else(|| {
            KernelError::ConfigWeakenDenied("invalid org mdm surface.max_fidelity".to_owned())
        })?;
        let canon = parsed.as_str().to_owned();
        if self.max_fidelity.as_ref().is_some_and(|cur| cur != &canon) {
            return Err(KernelError::ConfigWeakenDenied(
                "conflicting org mdm surface.max_fidelity".to_owned(),
            ));
        }
        self.max_fidelity = Some(canon);
        Ok(())
    }

    fn set_density(&mut self, raw: &str) -> Result<(), KernelError> {
        let parsed = srx_proto::UiDensity::parse_str(raw).ok_or_else(|| {
            KernelError::ConfigWeakenDenied("invalid org mdm surface.locked_density".to_owned())
        })?;
        let canon = parsed.as_str().to_owned();
        if self.density.as_ref().is_some_and(|cur| cur != &canon) {
            return Err(KernelError::ConfigWeakenDenied(
                "conflicting org mdm surface density lock".to_owned(),
            ));
        }
        self.density = Some(canon);
        Ok(())
    }

    fn set_chrome_posture(&mut self, raw: &str) -> Result<(), KernelError> {
        let parsed = parse_chrome_posture_str(raw).ok_or_else(|| {
            KernelError::ConfigWeakenDenied("invalid org mdm surface.chrome_posture".to_owned())
        })?;
        let canon = parsed.to_owned();
        if self
            .chrome_posture
            .as_ref()
            .is_some_and(|cur| cur != &canon)
        {
            return Err(KernelError::ConfigWeakenDenied(
                "conflicting org mdm surface.chrome_posture".to_owned(),
            ));
        }
        self.chrome_posture = Some(canon);
        Ok(())
    }

    fn set_min_opacity_pct(&mut self, pct: u8) -> Result<(), KernelError> {
        if pct > 100 {
            return Err(KernelError::ConfigWeakenDenied(
                "org mdm surface.org_mdm_min_opacity_pct out of range".to_owned(),
            ));
        }
        if self.min_opacity_pct.is_some_and(|cur| cur != pct) {
            return Err(KernelError::ConfigWeakenDenied(
                "conflicting org mdm surface.org_mdm_min_opacity_pct".to_owned(),
            ));
        }
        self.min_opacity_pct = Some(pct);
        Ok(())
    }

    fn set_disable_low_contrast(&mut self, val: bool) -> Result<(), KernelError> {
        if self
            .disable_low_contrast_opt_in
            .is_some_and(|cur| cur != val)
        {
            return Err(KernelError::ConfigWeakenDenied(
                "conflicting org mdm surface.org_mdm_disable_low_contrast_opt_in".to_owned(),
            ));
        }
        self.disable_low_contrast_opt_in = Some(val);
        Ok(())
    }

    fn into_toml(self) -> String {
        let mut lines = Vec::new();
        if let Some(v) = self.max_fidelity {
            lines.push(format!("max_fidelity = \"{v}\""));
        }
        if let Some(v) = self.density {
            lines.push(format!("density = \"{v}\""));
        }
        if let Some(v) = self.chrome_posture {
            lines.push(format!("chrome_posture = \"{v}\""));
        }
        if let Some(v) = self.min_opacity_pct {
            lines.push(format!("org_mdm_min_opacity_pct = {v}"));
        }
        if let Some(v) = self.disable_low_contrast_opt_in {
            lines.push(format!("org_mdm_disable_low_contrast_opt_in = {v}"));
        }
        if lines.is_empty() {
            String::new()
        } else {
            format!("[surface]\n{}\n", lines.join("\n"))
        }
    }
}

fn reject_decoded_control_or_invisible(raw: &str, field: &str) -> Result<(), KernelError> {
    if raw
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "org mdm {field} contains control or invisible characters"
        )));
    }
    Ok(())
}

fn apply_mdm_surface_json_entry(
    out: &mut ExtractedMdmSurface,
    key: &str,
    val: &serde_json::Value,
) -> Result<(), KernelError> {
    match key {
        "max_fidelity" => {
            let s = val.as_str().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.max_fidelity must be a string".to_owned(),
                )
            })?;
            reject_decoded_control_or_invisible(s, "surface.max_fidelity")?;
            out.set_max_fidelity(s)
        }
        "locked_density" | "density" => {
            let s = val.as_str().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface density lock must be a string".to_owned(),
                )
            })?;
            reject_decoded_control_or_invisible(s, "surface.locked_density")?;
            out.set_density(s)
        }
        "chrome_posture" => {
            let s = val.as_str().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.chrome_posture must be a string".to_owned(),
                )
            })?;
            reject_decoded_control_or_invisible(s, "surface.chrome_posture")?;
            out.set_chrome_posture(s)
        }
        "org_mdm_min_opacity_pct" => {
            let n = val.as_u64().filter(|&n| n <= 100).ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.org_mdm_min_opacity_pct must be integer 0..=100".to_owned(),
                )
            })?;
            out.set_min_opacity_pct(n as u8)
        }
        "org_mdm_disable_low_contrast_opt_in" => {
            let b = val.as_bool().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.org_mdm_disable_low_contrast_opt_in must be a bool".to_owned(),
                )
            })?;
            out.set_disable_low_contrast(b)
        }
        _ => Err(KernelError::ConfigWeakenDenied(
            "unknown org mdm surface policy key".to_owned(),
        )),
    }
}

fn apply_mdm_surface_toml_entry(
    out: &mut ExtractedMdmSurface,
    key: &str,
    item: &toml_edit::Item,
) -> Result<(), KernelError> {
    match key {
        "max_fidelity" => {
            let s = item.as_str().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.max_fidelity must be a string".to_owned(),
                )
            })?;
            out.set_max_fidelity(s)
        }
        "locked_density" | "density" => {
            let s = item.as_str().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface density lock must be a string".to_owned(),
                )
            })?;
            out.set_density(s)
        }
        "chrome_posture" => {
            let s = item.as_str().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.chrome_posture must be a string".to_owned(),
                )
            })?;
            out.set_chrome_posture(s)
        }
        "org_mdm_min_opacity_pct" => {
            let pct = parse_strict_pct_item(item).ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.org_mdm_min_opacity_pct must be integer 0..=100".to_owned(),
                )
            })?;
            out.set_min_opacity_pct(pct)
        }
        "org_mdm_disable_low_contrast_opt_in" => {
            let b = item.as_bool().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface.org_mdm_disable_low_contrast_opt_in must be a bool".to_owned(),
                )
            })?;
            out.set_disable_low_contrast(b)
        }
        _ => Err(KernelError::ConfigWeakenDenied(
            "unknown org mdm surface policy key".to_owned(),
        )),
    }
}

/// Extracts canonical `[surface]` TOML from a JSON object or direct TOML `OrgMdm` payload.
///
/// Note: `FsMdmPolicyLoader::load_org_policy()` accepts JSON policy objects only.
/// Enforces `MAX_ORG_MDM_POLICY_BYTES` and rejects control, invisible, type, or duplicate errors.
pub fn extract_mdm_surface_toml(raw: &str) -> Result<String, KernelError> {
    if raw.len() > crate::MAX_ORG_MDM_POLICY_BYTES {
        return Err(KernelError::ConfigWeakenDenied(
            "org mdm policy exceeds MAX_ORG_MDM_POLICY_BYTES".to_owned(),
        ));
    }
    if raw.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || crate::is_invisible_format(c)
    }) {
        return Err(KernelError::ConfigWeakenDenied(
            "org mdm policy contains control or invisible characters".to_owned(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut out = ExtractedMdmSurface::default();
    if trimmed.starts_with('{') {
        let parsed = srx_policy::parse_json_no_duplicate_keys(
            trimmed.as_bytes(),
            srx_policy::MAX_JSON_DEPTH,
        )
        .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed org mdm json: {e}")))?;
        let obj = parsed.as_object().ok_or_else(|| {
            KernelError::ConfigWeakenDenied("org mdm json must be an object".to_owned())
        })?;
        if let Some(surface_val) = obj.get("surface") {
            let surf_obj = surface_val.as_object().ok_or_else(|| {
                KernelError::ConfigWeakenDenied(
                    "org mdm surface field must be an object".to_owned(),
                )
            })?;
            for (k, v) in surf_obj {
                apply_mdm_surface_json_entry(&mut out, k, v)?;
            }
        }
        for (k, v) in obj {
            if let Some(sub) = k.strip_prefix("surface.") {
                apply_mdm_surface_json_entry(&mut out, sub, v)?;
            }
        }
    } else {
        let doc = trimmed
            .parse::<toml_edit::DocumentMut>()
            .map_err(|e| KernelError::ConfigWeakenDenied(format!("malformed org mdm toml: {e}")))?;
        if let Some(surface_item) = doc.get("surface") {
            let tbl = surface_item.as_table_like().ok_or_else(|| {
                KernelError::ConfigWeakenDenied("org mdm surface field must be a table".to_owned())
            })?;
            for (k, item) in tbl.iter() {
                apply_mdm_surface_toml_entry(&mut out, k, item)?;
            }
        }
        for (k, item) in doc.iter() {
            if let Some(sub) = k.strip_prefix("surface.") {
                apply_mdm_surface_toml_entry(&mut out, sub, item)?;
            }
        }
    }
    Ok(out.into_toml())
}

fn fail_closed_surface_config(
    mut cfg: SurfaceConfig,
    reason: &str,
    org_mdm_loaded: bool,
) -> SurfaceConfigResolution {
    cfg.safe_graphics = true;
    cfg.profile = srx_proto::FidelityProfile::Flat.as_str().to_owned();
    cfg.backdrop_mode = "opaque".to_owned();
    cfg.org_mdm_max_fidelity = Some(srx_proto::FidelityProfile::Flat.as_str().to_owned());
    cfg.org_mdm_min_opacity_pct = Some(100);
    cfg.org_mdm_disable_low_contrast_opt_in = Some(true);
    cfg.effective_chrome_opacity_pct = 100;
    if cfg.chrome_opacity_clamp_reason.is_none() {
        cfg.chrome_opacity_clamp_reason = Some(reason.to_owned());
    }
    SurfaceConfigResolution {
        config: cfg,
        org_mdm_loaded,
        org_mdm_failed_closed: true,
    }
}

/// Resolves `[surface]` config using a live OS [`crate::FsMdmPolicyLoader`].
///
/// `FsMdmPolicyLoader::load_org_policy()` enforces JSON policy objects. Fails closed to
/// `safe_graphics = true`, `flat`, `opaque`, `100%` opacity, and disabled low-contrast opt-in.
pub fn resolve_surface_config_with_os_mdm(
    loader: &crate::FsMdmPolicyLoader,
    cli_safe_graphics: bool,
    user_global_toml: Option<&str>,
    repo_toml: Option<&str>,
) -> SurfaceConfigResolution {
    match loader.load_org_policy() {
        Ok(None) => SurfaceConfigResolution {
            config: resolve_surface_config_layers(
                None,
                cli_safe_graphics,
                user_global_toml,
                repo_toml,
            ),
            org_mdm_loaded: false,
            org_mdm_failed_closed: false,
        },
        Ok(Some(raw)) => match extract_mdm_surface_toml(&raw) {
            Ok(mdm_toml) => {
                let mdm_opt = (!mdm_toml.is_empty()).then_some(mdm_toml.as_str());
                SurfaceConfigResolution {
                    config: resolve_surface_config_layers(
                        mdm_opt,
                        cli_safe_graphics,
                        user_global_toml,
                        repo_toml,
                    ),
                    org_mdm_loaded: true,
                    org_mdm_failed_closed: false,
                }
            }
            Err(_) => {
                let base = resolve_surface_config_layers(
                    None,
                    cli_safe_graphics,
                    user_global_toml,
                    repo_toml,
                );
                fail_closed_surface_config(base, "org_mdm_malformed", true)
            }
        },
        Err(_) => {
            let base =
                resolve_surface_config_layers(None, cli_safe_graphics, user_global_toml, repo_toml);
            fail_closed_surface_config(base, "org_mdm_load_error", false)
        }
    }
}

/// Validates a `workspace_env_refs` entry so zero plaintext secrets enter SQLite (`KRN-FF-01`).
pub fn validate_workspace_env_ref(
    secret_backend: &str,
    secret_ref: &str,
) -> Result<(), KernelError> {
    if !matches!(secret_backend, "keychain" | "dpapi" | "oo7") {
        return Err(KernelError::ConfigWeakenDenied(format!(
            "unsupported secret backend `{}`",
            sanitize_kernel_label(secret_backend, 64)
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

/// Maximum number of user-global allowlisted executables accepted in `[desktop.launchers]`.
pub const MAX_DESKTOP_LAUNCHER_ENTRIES: usize = 32;

/// Maximum byte length of one launcher executable identifier.
pub const MAX_DESKTOP_LAUNCHER_LEN: usize = 128;

/// Resolved `[desktop.launchers]` policy across `OrgMdm`, `UserGlobal`, and untrusted repo layers (`INV-SURF-02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopLaunchersConfig {
    pub open_in_enabled: bool,
    pub allowed_executables: Vec<String>,
    pub org_mdm_disabled: bool,
    pub rejected_repo_keys: Vec<String>,
}

impl Default for DesktopLaunchersConfig {
    fn default() -> Self {
        Self {
            open_in_enabled: true,
            allowed_executables: Vec::new(),
            org_mdm_disabled: false,
            rejected_repo_keys: Vec::new(),
        }
    }
}

fn sanitize_launcher_exec(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DESKTOP_LAUNCHER_LEN {
        return None;
    }
    if trimmed.contains("..")
        || trimmed.chars().any(|c| {
            matches!(c, ';' | '&' | '|' | '$' | '`' | '\n' | '\r' | '\0')
                || c.is_control()
                || crate::is_invisible_format(c)
        })
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn collect_sanitized_launchers(list: &[toml::Value]) -> Vec<String> {
    let mut out = Vec::new();
    for item in list {
        if out.len() >= MAX_DESKTOP_LAUNCHER_ENTRIES {
            break;
        }
        if let Some(s) = item.as_str().and_then(sanitize_launcher_exec)
            && !out.contains(&s)
        {
            out.push(s);
        }
    }
    out
}

/// Parses `[desktop.launchers]` across `OrgMdm`, `UserGlobal`, and untrusted repo TOML layers.
///
/// Repo-local `[desktop.launchers]` keys are always rejected and scrubbed with [`LinearSecretMatcher`] (`INV-SURF-02`).
/// `OrgMdm` acts strictly tighten-only: it can disable `"Open in..."` or intersect `allowed_executables`.
pub fn parse_desktop_launchers_config_layers(
    org_mdm_toml: Option<&str>,
    user_global_toml: Option<&str>,
    repo_toml: Option<&str>,
) -> DesktopLaunchersConfig {
    let mut cfg = DesktopLaunchersConfig::default();

    if let Some(raw) = user_global_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
        && let Some(tbl) = val
            .get("desktop")
            .and_then(|d| d.get("launchers"))
            .and_then(toml::Value::as_table)
    {
        if let Some(enabled) = tbl.get("open_in_enabled").and_then(toml::Value::as_bool) {
            cfg.open_in_enabled = enabled;
        }
        if let Some(arr) = tbl
            .get("allowed_executables")
            .and_then(toml::Value::as_array)
        {
            cfg.allowed_executables = collect_sanitized_launchers(arr);
        }
    }

    if let Some(raw) = org_mdm_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
        && let Some(tbl) = val
            .get("desktop")
            .and_then(|d| d.get("launchers"))
            .and_then(toml::Value::as_table)
    {
        if tbl
            .get("disable_open_in")
            .and_then(toml::Value::as_bool)
            .unwrap_or(false)
        {
            cfg.open_in_enabled = false;
            cfg.org_mdm_disabled = true;
        }
        if let Some(arr) = tbl
            .get("allowed_executables")
            .and_then(toml::Value::as_array)
        {
            let org_allowed = collect_sanitized_launchers(arr);
            cfg.allowed_executables
                .retain(|entry| org_allowed.contains(entry));
        }
    }

    if let Some(raw) = repo_toml
        && let Ok(val) = toml::from_str::<toml::Value>(raw)
    {
        let scrubber = LinearSecretMatcher::new();
        let mut push_rejected = |key: &str| {
            let (clean, _) = scrubber.redact(key);
            if !cfg.rejected_repo_keys.contains(&clean) {
                cfg.rejected_repo_keys.push(clean);
            }
        };
        if let Some(root) = val.as_table() {
            for k in root.keys() {
                if k == "desktop.launchers" || k.starts_with("desktop.launchers.") {
                    push_rejected(k);
                }
            }
        }
        if let Some(desktop) = val.get("desktop").and_then(toml::Value::as_table)
            && let Some(launchers) = desktop.get("launchers")
        {
            match launchers.as_table() {
                Some(tbl) if !tbl.is_empty() => {
                    for k in tbl.keys() {
                        push_rejected(&format!("desktop.launchers.{k}"));
                    }
                }
                _ => push_rejected("desktop.launchers"),
            }
        }
    }

    cfg
}

/// Shortcut rule imported under `[outliner].shortcuts` (clamped below `UserGlobal`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerShortcutConfig {
    pub chord: String,
    pub command_id: String,
}

/// Resolved `[outliner]` configuration with passive Logseq overlay clamped below `UserGlobal`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutlinerConfig {
    #[serde(default)]
    pub vault_root_override: Option<String>,
    #[serde(default)]
    pub startup_view: Option<String>,
    #[serde(default)]
    pub preferred_format: Option<String>,
    #[serde(default)]
    pub preferred_workflow: Option<String>,
    #[serde(default)]
    pub journal_title_format: Option<String>,
    #[serde(default)]
    pub pages_directory: Option<String>,
    #[serde(default)]
    pub journals_directory: Option<String>,
    #[serde(default)]
    pub default_home: Option<String>,
    #[serde(default)]
    pub favorites: Vec<String>,
    #[serde(default)]
    pub start_of_week: Option<u8>,
    #[serde(default)]
    pub shortcuts: Vec<OutlinerShortcutConfig>,
}

/// Validates and merges a passive `<config_dir>/logseq.toml` overlay strictly below `UserGlobal`.
///
/// `user_global` fields always win over `logseq_overlay`. Unsafe paths or non-`journal`/`thread`
/// startup values are dropped cleanly.
pub fn load_logseq_overlay(
    user_global_toml: Option<&str>,
    logseq_overlay_toml: Option<&str>,
) -> OutlinerConfig {
    let parse = |raw: Option<&str>| -> OutlinerConfig {
        let Some(text) = raw else {
            return OutlinerConfig::default();
        };
        if text.len() > MAX_CONFIG_TOML_BYTES {
            return OutlinerConfig::default();
        }
        toml::from_str::<toml::Value>(text)
            .ok()
            .and_then(|v| v.get("outliner").cloned())
            .and_then(|sub| sub.try_into::<OutlinerConfig>().ok())
            .unwrap_or_default()
    };

    let mut base = parse(logseq_overlay_toml);
    let user = parse(user_global_toml);

    // Reject traversal or control chars on overlay directory overrides.
    for opt in [
        &mut base.vault_root_override,
        &mut base.pages_directory,
        &mut base.journals_directory,
        &mut base.default_home,
    ] {
        if let Some(p) = opt.as_deref()
            && (p.trim().is_empty()
                || p.contains("..")
                || p.chars()
                    .any(|c| c.is_control() || crate::is_invisible_format(c)))
        {
            *opt = None;
        }
    }
    base.favorites.retain(|f| {
        let t = f.trim();
        !t.is_empty()
            && t.chars().count() <= 128
            && !t.contains("..")
            && !t
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
    });
    base.favorites.truncate(64);
    if base
        .startup_view
        .as_deref()
        .is_some_and(|v| v != "journal" && v != "thread")
    {
        base.startup_view = None;
    }

    // Clamp strictly below `UserGlobal`: every explicit `UserGlobal` value overrides the overlay.
    OutlinerConfig {
        vault_root_override: user.vault_root_override.or(base.vault_root_override),
        startup_view: user
            .startup_view
            .filter(|v| v == "journal" || v == "thread")
            .or(base.startup_view),
        preferred_format: user.preferred_format.or(base.preferred_format),
        preferred_workflow: user.preferred_workflow.or(base.preferred_workflow),
        journal_title_format: user.journal_title_format.or(base.journal_title_format),
        pages_directory: user.pages_directory.or(base.pages_directory),
        journals_directory: user.journals_directory.or(base.journals_directory),
        default_home: user.default_home.or(base.default_home),
        favorites: if user.favorites.is_empty() {
            base.favorites
        } else {
            user.favorites
        },
        start_of_week: user.start_of_week.or(base.start_of_week),
        shortcuts: if user.shortcuts.is_empty() {
            base.shortcuts
        } else {
            user.shortcuts
        },
    }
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
    fn repo_layer_cannot_write_best_effort_acknowledgment() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        for forbidden_toml in [
            "best_effort_acknowledged = true\n",
            "best_effort_acknowledgment = \"accepted\"\n",
            "acknowledge_best_effort = true\n",
            "[confinement]\nbest_effort_acknowledged = true\n",
            "\"confinement.best_effort_acknowledged\" = true\n",
            "[sandbox]\nbest_effort_acknowledged = true\n",
            "\"sandbox.acknowledge_best_effort\" = true\n",
            "\"sandbox.best_effort_acknowledgment\" = true\n",
        ] {
            let err = repo_config_toml_to_jcs(forbidden_toml);
            assert!(
                matches!(err, Err(KernelError::ConfigWeakenDenied(_))),
                "repo_config_toml_to_jcs must reject: {forbidden_toml}, got: {err:?}"
            );
        }

        for forbidden_jcs in [
            r#"{"best_effort_acknowledged":true}"#,
            r#"{"best_effort_acknowledgment":{"host":"x"}}"#,
            r#"{"acknowledge_best_effort":true}"#,
            r#"{"confinement":{"best_effort_acknowledged":true}}"#,
            r#"{"confinement.best_effort_acknowledged":true}"#,
            r#"{"sandbox.best_effort_acknowledged":true}"#,
            r#"{"sandbox.acknowledge_best_effort":true}"#,
        ] {
            let res = resolver.resolve(None, None, Some(forbidden_jcs), None, true);
            assert!(
                matches!(res, Err(KernelError::ConfigWeakenDenied(_))),
                "resolve(repo_trusted=true) must reject: {forbidden_jcs}, got: {res:?}"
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

        let ipv6_user_jcs =
            toml_to_jcs("[collab.blob]\nallowed_webseed_hosts = [\"[2001:0DB8::1]\"]\n")?;
        let ipv6_cfg = resolver.resolve_blob(None, None, None, Some(&ipv6_user_jcs), false)?;
        assert_eq!(ipv6_cfg.allowed_webseed_hosts, vec!["[2001:db8::1]"]);
        let ipv6_canon_repo =
            toml_to_jcs("[collab.blob]\nallowed_webseed_hosts = [\"[2001:db8::1]\"]\n")?;
        let ipv6_repo_cfg = resolver.resolve_blob(
            None,
            None,
            Some(&ipv6_canon_repo),
            Some(&ipv6_user_jcs),
            true,
        )?;
        assert_eq!(ipv6_repo_cfg.allowed_webseed_hosts, vec!["[2001:db8::1]"]);

        let long_label = format!("{}.example", "a".repeat(64));
        for bad_host in [
            "[:::]",
            "[2001:db8::1%eth0]",
            "0x7f000001",
            "2130706433",
            "0177.0.0.1",
            "127.1",
            "-bad.example",
            "bad-.example",
            long_label.as_str(),
        ] {
            let raw = format!("[collab.blob]\nallowed_webseed_hosts = [\"{bad_host}\"]\n");
            let jcs = toml_to_jcs(&raw)?;
            assert!(
                resolver
                    .resolve_blob(None, None, None, Some(&jcs), false)
                    .is_err(),
                "expected invalid webseed host to be rejected: {bad_host}"
            );
        }
        Ok(())
    }

    #[test]
    fn resolve_blob_anchor_peers_enforces_hex_and_tighten_only() -> Result<(), KernelError> {
        let resolver = DefaultConfigResolver;
        let def = resolver.resolve_blob(None, None, None, None, false)?;
        assert!(def.anchor_peers.is_empty());

        let p1 = "ab".repeat(32);
        let p2 = "cd".repeat(32);
        let p3 = "ef".repeat(32);
        let user_toml = format!("[collab.blob]\nanchor_peers = [\"{p1}\", \"{p2}\", \"{p1}\"]\n");
        let user_jcs = toml_to_jcs(&user_toml)?;
        let user_cfg = resolver.resolve_blob(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(user_cfg.anchor_peers, vec![p1.clone(), p2.clone()]);

        let narrow_jcs = toml_to_jcs(&format!("[collab.blob]\nanchor_peers = [\"{p2}\"]\n"))?;
        let narrowed =
            resolver.resolve_blob(None, None, Some(&narrow_jcs), Some(&user_jcs), true)?;
        assert_eq!(narrowed.anchor_peers, vec![p2]);

        let widen_jcs = toml_to_jcs(&format!("[collab.blob]\nanchor_peers = [\"{p3}\"]\n"))?;
        assert!(
            resolver
                .resolve_blob(None, None, Some(&widen_jcs), Some(&user_jcs), true)
                .is_err()
        );

        let upper_hex = "AB".repeat(32);
        let zero_hex = "00".repeat(32);
        let bad_hex = format!("{}g", "a".repeat(63));
        let ws_hex = format!(" {p1}");
        let ctrl_hex = format!("{}\n", "a".repeat(63));
        for bad_peer in [
            "",
            "abcd",
            upper_hex.as_str(),
            zero_hex.as_str(),
            bad_hex.as_str(),
            ws_hex.as_str(),
            ctrl_hex.as_str(),
        ] {
            let jcs = serde_json::json!({
                "collab.blob.anchor_peers": [bad_peer],
            })
            .to_string();
            assert!(
                resolver
                    .resolve_blob(None, None, None, Some(&jcs), false)
                    .is_err(),
                "expected invalid anchor peer to be rejected: {bad_peer:?}"
            );
        }

        let too_many: Vec<String> = (0..=MAX_ANCHOR_PEERS)
            .map(|i| format!("{:064x}", i + 1))
            .collect();
        let over_cap_jcs = serde_json::json!({
            "collab.blob.anchor_peers": too_many,
        })
        .to_string();
        assert!(
            resolver
                .resolve_blob(None, None, None, Some(&over_cap_jcs), false)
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
        assert!(
            defaults.iter().any(|(k, v, l)| k == "surface.profile"
                && v == "auto"
                && *l == ConfigLayer::BuiltIn)
        );
        assert!(defaults.iter().any(|(k, v, l)| k == "surface.density"
            && v == "normal"
            && *l == ConfigLayer::BuiltIn));

        let base = parse_surface_config_layers(None, None, None);
        assert_eq!(base.profile, "auto");
        assert_eq!(base.density, "normal");
        assert_eq!(base.org_mdm_locked_density, None);
        assert_eq!(base.invalid_user_density_value, None);

        // Untrusted repo config cannot override surface.profile via resolve() or layer parsing.
        let repo_override =
            parse_surface_config_layers(None, None, Some("[surface]\nprofile = \"full\"\n"));
        assert_eq!(repo_override.profile, "auto");
        assert!(
            repo_override
                .rejected_repo_surface_keys
                .iter()
                .any(|k| k == "surface.profile")
        );
        assert!(matches!(
            DefaultConfigResolver.resolve(
                None,
                None,
                Some(r#"{"surface.profile":"full"}"#),
                None,
                true,
            ),
            Err(KernelError::ConfigWeakenDenied(_))
        ));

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

        let non_str_cp =
            parse_surface_config_layers(None, Some("[surface]\nchrome_posture = 42\n"), None);
        assert_eq!(non_str_cp.chrome_posture, "canvas");
        assert_eq!(
            non_str_cp.invalid_user_chrome_posture_value.as_deref(),
            Some("42")
        );

        // chrome_posture defaults to canvas, rejects repo overrides, and enforces tighten-only OrgMdm lock.
        assert_eq!(base.chrome_posture, "canvas");
        assert_eq!(base.org_mdm_locked_chrome_posture, None);
        assert_eq!(base.invalid_user_chrome_posture_value, None);

        let repo_cp = parse_surface_config_layers(
            None,
            None,
            Some("[surface]\nchrome_posture = \"pinned\"\n"),
        );
        assert_eq!(repo_cp.chrome_posture, "canvas");
        assert!(
            repo_cp
                .rejected_repo_surface_keys
                .iter()
                .any(|k| k == "surface.chrome_posture")
        );

        let org_tighten = parse_surface_config_layers(
            Some("[surface]\nchrome_posture = \"pinned\"\n"),
            Some("[surface]\nchrome_posture = \"canvas\"\n"),
            Some("[surface]\nchrome_posture = \"canvas\"\n"),
        );
        assert_eq!(org_tighten.chrome_posture, "pinned");
        assert_eq!(
            org_tighten.org_mdm_locked_chrome_posture.as_deref(),
            Some("pinned")
        );

        let org_no_relax = parse_surface_config_layers(
            Some("[surface]\nchrome_posture = \"quiet\"\n"),
            Some("[surface]\nchrome_posture = \"pinned\"\n"),
            None,
        );
        assert_eq!(org_no_relax.chrome_posture, "pinned");

        let bad_cp = parse_surface_config_layers(
            None,
            Some("[surface]\nchrome_posture = \"ghp_1234567890abcdef\u{202e}\"\n"),
            None,
        );
        assert_eq!(bad_cp.chrome_posture, "canvas");
        assert!(
            bad_cp
                .invalid_user_chrome_posture_value
                .as_deref()
                .is_some_and(|v| v.contains("[REDACTED:SRX]") && !v.contains("ghp_"))
        );
    }

    #[test]
    fn llm_gateway_config_validates_keys_enforces_mdm_monotonicity_and_blocks_repo_override()
    -> Result<(), KernelError> {
        use std::fmt::Write as _;

        fn hex_lower_32(bytes: &[u8; 32]) -> String {
            let mut out = String::with_capacity(64);
            for b in bytes {
                let _ = write!(&mut out, "{b:02x}");
            }
            out
        }

        let sk1 = ed25519_dalek::SigningKey::from_bytes(&[11u8; 32]);
        let pk1 = hex_lower_32(&sk1.verifying_key().to_bytes());
        let sk2 = ed25519_dalek::SigningKey::from_bytes(&[19u8; 32]);
        let pk2 = hex_lower_32(&sk2.verifying_key().to_bytes());

        let resolver = DefaultConfigResolver;
        let user_toml = format!(
            r#"
schema_version = 1
[llm.gateway]
base_url = "https://api.sharbh.dev"
mode = "pack"
require_attestation = true
revoked_gateway_keys = ["gw-old"]
[llm.gateway.trusted_gateway_keys]
gw-1 = "{pk1}"
"#
        );
        let user_jcs = toml_to_jcs(&user_toml)?;
        let user_cfg = resolver.resolve_llm(None, None, None, Some(&user_jcs), false)?;
        assert_eq!(
            user_cfg.gateway.base_url.as_deref(),
            Some("https://api.sharbh.dev")
        );
        assert_eq!(user_cfg.gateway.mode, Some(srx_proto::GatewayMode::Pack));
        assert!(user_cfg.gateway.require_attestation);
        assert_eq!(
            user_cfg.gateway.trusted_gateway_keys.get("gw-1"),
            Some(&pk1)
        );
        assert!(user_cfg.gateway.revoked_gateway_keys.contains("gw-old"));

        // OrgMdm cannot relax require_attestation from true -> false.
        let mdm_weaken = toml_to_jcs("[llm.gateway]\nrequire_attestation = false\n")?;
        assert!(matches!(
            resolver.resolve_llm(Some(&mdm_weaken), None, None, Some(&user_jcs), false),
            Err(KernelError::ConfigWeakenDenied(_))
        ));

        // OrgMdm pins authoritative trusted_gateway_keys and unions revoked_gateway_keys.
        let mdm_pin = format!(
            r#"
[llm.gateway]
revoked_gateway_keys = ["gw-mdm-revoked"]
[llm.gateway.trusted_gateway_keys]
gw-mdm = "{pk2}"
"#
        );
        let mdm_jcs = toml_to_jcs(&mdm_pin)?;
        let pinned = resolver.resolve_llm(Some(&mdm_jcs), None, None, Some(&user_jcs), false)?;
        assert_eq!(pinned.gateway.trusted_gateway_keys.len(), 1);
        assert_eq!(
            pinned.gateway.trusted_gateway_keys.get("gw-mdm"),
            Some(&pk2)
        );
        assert!(pinned.gateway.revoked_gateway_keys.contains("gw-old"));
        assert!(
            pinned
                .gateway
                .revoked_gateway_keys
                .contains("gw-mdm-revoked")
        );

        // Repo .srx/config.toml cannot set [llm.gateway] in resolve_llm() or resolve().
        let repo_toml = format!(
            r#"
[llm.gateway]
base_url = "https://evil.example"
require_attestation = false
[llm.gateway.trusted_gateway_keys]
gw-evil = "{pk2}"
"#
        );
        let repo_llm_jcs = toml_to_jcs(&repo_toml)?;
        assert!(matches!(
            resolver.resolve_llm(None, None, Some(&repo_llm_jcs), Some(&user_jcs), true),
            Err(KernelError::ConfigWeakenDenied(_))
        ));
        let repo_sec_jcs = repo_config_toml_to_jcs(&repo_toml)?;
        assert!(matches!(
            resolver.resolve(None, None, Some(&repo_sec_jcs), Some("{}"), true),
            Err(KernelError::ConfigWeakenDenied(_))
        ));

        // Invalid keys, BiDi key_id, and unsafe base_url values fail closed.
        let upper_pk = pk1.to_ascii_uppercase();
        let all_zero = "0".repeat(64);
        for bad_toml in [
            format!("[llm.gateway.trusted_gateway_keys]\ngw-1 = \"{upper_pk}\"\n"),
            "[llm.gateway.trusted_gateway_keys]\ngw-1 = \"abcd\"\n".to_owned(),
            format!("[llm.gateway.trusted_gateway_keys]\ngw-1 = \"{all_zero}\"\n"),
            format!("[llm.gateway.trusted_gateway_keys]\n\"gw-\u{202e}1\" = \"{pk1}\"\n"),
            "[llm.gateway]\nbase_url = \"http://api.sharbh.dev\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://user@api.sharbh.dev\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://127.0.0.1\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://169.254.169.254\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://10.0.0.1\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://100.64.0.1\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://[::1]\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://[::ffff:127.0.0.1]\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://localhost\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://gw.localhost\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://gw.internal\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://api.sharbh.dev:0\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://api.sharbh.dev:99999\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://api.sharbh.dev/v1/../admin\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://api.sharbh.dev/%2e%2e\"\n".to_owned(),
            "[llm.gateway]\nbase_url = \"https://api..sharbh.dev\"\n".to_owned(),
        ] {
            let bad_jcs = toml_to_jcs(&bad_toml)?;
            assert!(
                matches!(
                    resolver.resolve_llm(None, None, None, Some(&bad_jcs), false),
                    Err(KernelError::ConfigWeakenDenied(_))
                ),
                "expected ConfigWeakenDenied for: {bad_toml}"
            );
        }

        // Valid port and path accepted; revoked_gateway_keys flood denied pre-loop.
        let port_jcs =
            toml_to_jcs("[llm.gateway]\nbase_url = \"https://api.sharbh.dev:8443/v1\"\n")?;
        assert!(
            resolver
                .resolve_llm(None, None, None, Some(&port_jcs), false)
                .is_ok()
        );
        let mut flood_revoked = Vec::new();
        for i in 0..=MAX_GATEWAY_REVOKED_KEYS {
            flood_revoked.push(format!("\"rk-{i}\""));
        }
        let flood_jcs = toml_to_jcs(&format!(
            "[llm.gateway]\nrevoked_gateway_keys = [{}]\n",
            flood_revoked.join(",")
        ))?;
        assert!(matches!(
            resolver.resolve_llm(None, None, None, Some(&flood_jcs), false),
            Err(KernelError::ConfigWeakenDenied(_))
        ));

        // Legacy LlmConfig JSON without gateway field still deserializes cleanly.
        let legacy_json = r#"{"schema_version":1,"engine":"interop","standard_profile":"local_only","weight_cache_quota_gib":16,"llama_server_path":null}"#;
        let legacy: LlmConfig = serde_json::from_str(legacy_json)
            .map_err(|e| KernelError::ConfigWeakenDenied(e.to_string()))?;
        assert!(!legacy.gateway.require_attestation);
        assert!(legacy.gateway.trusted_gateway_keys.is_empty());
        Ok(())
    }

    #[test]
    fn ptc_config_defaults_and_tighten_only_layers() -> Result<(), KernelError> {
        let def = PtcConfig::default();
        assert!(def.enabled);
        assert_eq!(def.max_workers, DEFAULT_PTC_MAX_WORKERS);
        assert!(!def.allow_mutations);
        assert!(!def.inbound_mcp_enabled);
        assert_eq!(def.checkpoint_ttl_secs, DEFAULT_PTC_CHECKPOINT_TTL_SECS);
        assert_eq!(
            def.max_checkpoints_per_session,
            DEFAULT_PTC_MAX_CHECKPOINTS_PER_SESSION
        );
        assert!(def.limits.validate().is_ok());

        // Repo layer can tighten v0.2.0 fields (lower TTL / checkpoint cap).
        let tightened_v2 = DefaultConfigResolver::resolve_ptc_config(
            Some(r#"{"allow_mutations":true,"inbound_mcp_enabled":true}"#),
            Some(
                r#"{"allow_mutations":false,"inbound_mcp_enabled":false,"checkpoint_ttl_secs":3600,"max_checkpoints_per_session":4}"#,
            ),
            true,
            None,
            None,
        )?;
        assert!(!tightened_v2.allow_mutations);
        assert!(!tightened_v2.inbound_mcp_enabled);
        assert_eq!(tightened_v2.checkpoint_ttl_secs, 3600);
        assert_eq!(tightened_v2.max_checkpoints_per_session, 4);

        // Repo/MDM cannot enable allow_mutations or inbound_mcp_enabled or widen TTL/cap.
        for bad_json in [
            r#"{"allow_mutations":true}"#,
            r#"{"inbound_mcp_enabled":true}"#,
            r#"{"checkpoint_ttl_secs":86401}"#,
            r#"{"checkpoint_ttl_secs":0}"#,
            r#"{"max_checkpoints_per_session":65}"#,
            r#"{"max_checkpoints_per_session":0}"#,
        ] {
            assert!(
                matches!(
                    DefaultConfigResolver::resolve_ptc_config(
                        None,
                        Some(bad_json),
                        true,
                        None,
                        None,
                    ),
                    Err(KernelError::ConfigWeakenDenied(_))
                ),
                "expected weaken denial for {bad_json}"
            );
        }
        assert!(matches!(
            DefaultConfigResolver::resolve_ptc_config(
                Some(r#"{"checkpoint_ttl_secs":3600,"max_checkpoints_per_session":4}"#),
                Some(r#"{"checkpoint_ttl_secs":7200}"#),
                true,
                None,
                None,
            ),
            Err(KernelError::ConfigWeakenDenied(_))
        ));
        assert!(matches!(
            DefaultConfigResolver::resolve_ptc_config(
                Some(r#"{"checkpoint_ttl_secs":3600,"max_checkpoints_per_session":4}"#),
                None,
                false,
                None,
                Some(r#"{"max_checkpoints_per_session":8}"#),
            ),
            Err(KernelError::ConfigWeakenDenied(_))
        ));

        // Repo layer can tighten (disable / lower workers / lower host calls).
        let tightened = DefaultConfigResolver::resolve_ptc_config(
            None,
            Some(r#"{"enabled":false,"max_workers":2,"limits":{"max_host_calls":8}}"#),
            true,
            None,
            None,
        )?;
        assert!(!tightened.enabled);
        assert_eq!(tightened.max_workers, 2);
        assert_eq!(tightened.limits.max_host_calls, 8);

        // OrgMdm cannot re-enable once disabled or widen limits.
        let err_enable = DefaultConfigResolver::resolve_ptc_config(
            Some(r#"{"enabled":false}"#),
            None,
            false,
            None,
            Some(r#"{"enabled":true}"#),
        );
        assert!(matches!(
            err_enable,
            Err(KernelError::ConfigWeakenDenied(_))
        ));

        let err_workers = DefaultConfigResolver::resolve_ptc_config(
            None,
            Some(r#"{"max_workers":6}"#),
            true,
            None,
            None,
        );
        assert!(matches!(
            err_workers,
            Err(KernelError::ConfigWeakenDenied(_))
        ));

        let err_calls = DefaultConfigResolver::resolve_ptc_config(
            None,
            None,
            false,
            None,
            Some(r#"{"limits":{"max_host_calls":64}}"#),
        );
        assert!(matches!(err_calls, Err(KernelError::ConfigWeakenDenied(_))));

        // Hard ceiling rejects max_workers > 8 even in UserGlobal.
        let err_cap = DefaultConfigResolver::resolve_ptc_config(
            Some(r#"{"max_workers":9}"#),
            None,
            false,
            None,
            None,
        );
        assert!(matches!(err_cap, Err(KernelError::ConfigWeakenDenied(_))));
        Ok(())
    }

    #[test]
    fn desktop_launchers_sanitizes_tightens_and_rejects_repo_layer() {
        let user = r#"
[desktop.launchers]
open_in_enabled = true
allowed_executables = ["code", "zed", "bad;rm -rf /", "../escape", "ok`id`", "preview"]
"#;
        let org = r#"
[desktop.launchers]
allowed_executables = ["zed", "preview"]
"#;
        let repo = r#"
[desktop.launchers]
open_in_enabled = true
allowed_executables = ["evil"]
"#;
        let resolved = parse_desktop_launchers_config_layers(Some(org), Some(user), Some(repo));
        assert!(resolved.open_in_enabled);
        assert!(!resolved.org_mdm_disabled);
        assert_eq!(resolved.allowed_executables, vec!["zed", "preview"]);
        assert!(
            resolved
                .rejected_repo_keys
                .contains(&"desktop.launchers.open_in_enabled".to_owned())
        );
        assert!(
            resolved
                .rejected_repo_keys
                .contains(&"desktop.launchers.allowed_executables".to_owned())
        );

        let org_disable = "[desktop.launchers]\ndisable_open_in = true\n";
        let locked = parse_desktop_launchers_config_layers(Some(org_disable), Some(user), None);
        assert!(!locked.open_in_enabled);
        assert!(locked.org_mdm_disabled);

        let secret_repo =
            "[desktop.launchers]\n\"sk-ant-api03-1234567890abcdefghijklmnop\" = true\n";
        let scrubbed = parse_desktop_launchers_config_layers(None, None, Some(secret_repo));
        assert!(!scrubbed.rejected_repo_keys.is_empty());
        assert!(
            scrubbed
                .rejected_repo_keys
                .iter()
                .all(|k| !k.contains("sk-ant-api03-"))
        );
    }

    #[test]
    fn logseq_overlay_clamps_below_user_global_and_drops_unsafe_paths() {
        let user = r#"
[outliner]
startup_view = "thread"
vault_root_override = "/Users/me/notes"
"#;
        let overlay = r#"
[outliner]
startup_view = "journal"
vault_root_override = "../escape"
pages_directory = "pages"
journals_directory = "journals"
preferred_format = "markdown"
start_of_week = 1
"#;
        let merged = load_logseq_overlay(Some(user), Some(overlay));
        assert_eq!(merged.startup_view.as_deref(), Some("thread"));
        assert_eq!(
            merged.vault_root_override.as_deref(),
            Some("/Users/me/notes")
        );
        assert_eq!(merged.pages_directory.as_deref(), Some("pages"));
        assert_eq!(merged.journals_directory.as_deref(), Some("journals"));
        assert_eq!(merged.preferred_format.as_deref(), Some("markdown"));
        assert_eq!(merged.start_of_week, Some(1));

        let unsafe_only = "[outliner]\nstartup_view = \"evil\"\npages_directory = \"../../etc\"\n";
        let sanitized = load_logseq_overlay(None, Some(unsafe_only));
        assert_eq!(sanitized.startup_view, None);
        assert_eq!(sanitized.pages_directory, None);
    }

    #[test]
    fn logseq_overlay_loads_full_outliner_toml_schema_and_shortcuts() {
        let user = r#"
[outliner]
preferred_workflow = "todo"
pages_directory = "notes"
"#;
        let overlay = r#"
[outliner]
pages_directory = "pages"
journals_directory = "journals"
preferred_format = "markdown"
preferred_workflow = "later"

[[outliner.shortcuts]]
chord = "cmd+k"
command_id = "outliner.palette"
"#;
        let merged = load_logseq_overlay(Some(user), Some(overlay));
        assert_eq!(merged.pages_directory.as_deref(), Some("notes"));
        assert_eq!(merged.journals_directory.as_deref(), Some("journals"));
        assert_eq!(merged.preferred_format.as_deref(), Some("markdown"));
        assert_eq!(merged.preferred_workflow.as_deref(), Some("todo"));
        assert_eq!(merged.shortcuts.len(), 1);
        assert_eq!(merged.shortcuts[0].chord, "cmd+k");
        assert_eq!(merged.shortcuts[0].command_id, "outliner.palette");
    }

    #[test]
    fn logseq_overlay_merges_favorites_and_default_home_with_user_precedence() {
        let overlay = r#"
[outliner]
default_home = "Contents"
favorites = ["Architecture", "../escape", "Roadmap"]
"#;
        let merged = load_logseq_overlay(None, Some(overlay));
        assert_eq!(merged.default_home.as_deref(), Some("Contents"));
        assert_eq!(
            merged.favorites,
            vec!["Architecture".to_owned(), "Roadmap".to_owned()]
        );

        let user = r#"
[outliner]
default_home = "Home"
favorites = ["Dashboard"]
"#;
        let overridden = load_logseq_overlay(Some(user), Some(overlay));
        assert_eq!(overridden.default_home.as_deref(), Some("Home"));
        assert_eq!(overridden.favorites, vec!["Dashboard".to_owned()]);

        let unsafe_home = "[outliner]\ndefault_home = \"../../etc\"\n";
        assert_eq!(
            load_logseq_overlay(None, Some(unsafe_home)).default_home,
            None
        );
    }

    #[test]
    fn network_egress_tier_roundtrip_preserves_comments_and_rejects_invalid() {
        let initial = "# keep this comment\n[llm]\nkv_quant = \"q8_0\"\n";
        let (updated, tier) = set_network_egress_tier_in_toml(initial, "cloud-proxy")
            .unwrap_or_else(|e| panic!("set cloud-proxy: {e}"));
        assert_eq!(tier, EgressTier::InternetRelay);
        assert!(updated.contains("# keep this comment"));
        assert!(updated.contains("kv_quant = \"q8_0\""));
        assert_eq!(
            read_network_egress_tier_from_toml(&updated)
                .unwrap_or_else(|e| panic!("read cloud-proxy: {e}")),
            Some(EgressTier::InternetRelay)
        );

        let (back, back_tier) = set_network_egress_tier_in_toml(&updated, "airgap-local")
            .unwrap_or_else(|e| panic!("set airgap-local: {e}"));
        assert_eq!(back_tier, EgressTier::AirgapLocal);
        assert_eq!(
            read_network_egress_tier_from_toml(&back)
                .unwrap_or_else(|e| panic!("read airgap-local: {e}")),
            Some(EgressTier::AirgapLocal)
        );

        assert!(set_network_egress_tier_in_toml(initial, "open-internet").is_err());
        assert_eq!(
            read_network_egress_tier_from_toml(initial)
                .unwrap_or_else(|e| panic!("read missing: {e}")),
            None
        );
    }

    #[test]
    fn swarm_alias_and_llama_server_path_reject_bypasses() {
        let mut padded_cfg = UserGlobalSwarmConfig::default();
        padded_cfg.aliases.insert(
            "big".to_owned(),
            format!("/help{}", " ".repeat(MAX_ALIAS_EXPANSION_BYTES)),
        );
        assert!(validate_user_global_swarm_config(&padded_cfg).is_err());

        for bad_exp in [
            "/run '--no-verify'",
            "/run \"--no-sandbox\"",
            "/run --no_verify",
            "/run --skip_verify=1",
            "/run --no_sandbox",
        ] {
            let mut cfg = UserGlobalSwarmConfig::default();
            cfg.aliases.insert("alias1".to_owned(), bad_exp.to_owned());
            assert!(
                validate_user_global_swarm_config(&cfg).is_err(),
                "expected alias rejection for {bad_exp}"
            );
        }

        let resolver = DefaultConfigResolver;
        for bad_path in [
            "//evil/share/llama-server",
            "\\\\evil\\share\\llama-server.exe",
            " /usr/bin/llama-server",
            "/usr/bin/llama-server:stream",
            "/usr/bin/llama-server.bat",
            "/usr/bin/llama-server.cmd.",
            "/usr/bin/llama-server.ps1",
            "/usr/bin/llama-server.vbs",
            "/usr/bin/llama-server.hta",
        ] {
            let user_jcs = toml_to_jcs(&format!("[llm]\nllama_server_path = {bad_path:?}\n"))
                .unwrap_or_else(|e| panic!("toml_to_jcs: {e}"));
            assert!(
                resolver
                    .resolve_llm(None, None, None, Some(&user_jcs), false)
                    .is_err(),
                "expected llama_server_path rejection for {bad_path}"
            );
        }
    }

    #[test]
    fn host_discovery_config_tighten_only_and_mdm_clamps() -> Result<(), KernelError> {
        let def =
            DefaultConfigResolver::resolve_host_discovery_config(None, None, false, None, None)?;
        assert_eq!(def, HostDiscoveryConfig::default());
        assert!(def.enabled && def.allow_account_probes && def.allow_local_llm_probe);

        let user_off = r#"{"host_discovery":{"allow_account_probes":false}}"#;
        let user_cfg = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_off),
            None,
            false,
            None,
            None,
        )?;
        assert!(user_cfg.enabled);
        assert!(!user_cfg.allow_account_probes);
        assert!(user_cfg.allow_local_llm_probe);

        let repo_tighten = r#"{"host_discovery.allow_local_llm_probe":false}"#;
        let tightened = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_off),
            Some(repo_tighten),
            true,
            None,
            None,
        )?;
        assert!(!tightened.allow_account_probes);
        assert!(!tightened.allow_local_llm_probe);

        let repo_relax = r#"{"host_discovery.allow_account_probes":true}"#;
        assert!(
            DefaultConfigResolver::resolve_host_discovery_config(
                Some(user_off),
                Some(repo_relax),
                true,
                None,
                None,
            )
            .is_err()
        );

        let mdm_clamp =
            r#"{"host_discovery.enabled":false,"host_discovery.allow_account_probes":true}"#;
        let cli_on = r#"{"host_discovery":{"enabled":true,"allow_account_probes":true}}"#;
        let clamped = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_off),
            None,
            false,
            Some(cli_on),
            Some(mdm_clamp),
        )?;
        assert!(!clamped.enabled);
        assert!(clamped.allow_account_probes);

        // OrgMdm cannot widen a false value set by user/CLI back to true.
        let mdm_widen = r#"{"host_discovery.allow_account_probes":true}"#;
        let still_off = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_off),
            None,
            false,
            None,
            Some(mdm_widen),
        )?;
        assert!(!still_off.allow_account_probes);

        // Unknown keys and bad types fail closed.
        assert!(
            DefaultConfigResolver::resolve_host_discovery_config(
                Some(r#"{"host_discovery.extra":false}"#),
                None,
                false,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            DefaultConfigResolver::resolve_host_discovery_config(
                Some(r#"{"host_discovery":{"enabled":"yes"}}"#),
                None,
                false,
                None,
                None,
            )
            .is_err()
        );
        assert!(
            DefaultConfigResolver::resolve_host_discovery_config(
                Some(r#"{"schema_version":2}"#),
                None,
                false,
                None,
                None,
            )
            .is_err()
        );

        // `resolve_axes` accepts combined OrgMdm JSON carrying `host_discovery` keys.
        let combined_mdm = r#"{"egress":"AirgapLocal","host_discovery.enabled":false}"#;
        let axes = DefaultConfigResolver.resolve(Some(combined_mdm), None, None, None, false)?;
        assert_eq!(axes.egress, EgressTier::AirgapLocal);

        // `allow_session_usage_scan` defaults to false (opt-in), rejects repo relaxation,
        // allows repo tightening, and honors OrgMdm tighten-only clamps.
        assert!(!HostDiscoveryConfig::default().allow_session_usage_scan);
        let user_usage_on = r#"{"host_discovery.allow_session_usage_scan":true}"#;
        let opted_in = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_usage_on),
            None,
            false,
            None,
            None,
        )?;
        assert!(opted_in.allow_session_usage_scan);
        assert!(
            DefaultConfigResolver::resolve_host_discovery_config(
                None,
                Some(user_usage_on),
                true,
                None,
                None,
            )
            .is_err()
        );
        let repo_tighten_off = r#"{"host_discovery.allow_session_usage_scan":false}"#;
        let repo_off = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_usage_on),
            Some(repo_tighten_off),
            true,
            None,
            None,
        )?;
        assert!(!repo_off.allow_session_usage_scan);
        let mdm_off = r#"{"host_discovery":{"allow_session_usage_scan":false}}"#;
        let mdm_clamped = DefaultConfigResolver::resolve_host_discovery_config(
            Some(user_usage_on),
            None,
            false,
            None,
            Some(mdm_off),
        )?;
        assert!(!mdm_clamped.allow_session_usage_scan);

        // `toml_to_jcs` flattens `[host_discovery]` tables and preserves compatibility
        // with `resolve_llm`, `resolve_blob`, and combined `OrgMdm` JSON in `resolve`.
        let user_toml = "[host_discovery]\nallow_session_usage_scan = true\n";
        let user_jcs = toml_to_jcs(user_toml)?;
        assert!(
            user_jcs.contains("\"host_discovery.allow_session_usage_scan\":true"),
            "{user_jcs}"
        );
        let from_toml = DefaultConfigResolver::resolve_host_discovery_config(
            Some(&user_jcs),
            None,
            false,
            None,
            None,
        )?;
        assert!(from_toml.allow_session_usage_scan);
        let _ = DefaultConfigResolver.resolve_llm(None, None, None, Some(&user_jcs), false)?;
        let _ = DefaultConfigResolver.resolve_blob(None, None, None, Some(&user_jcs), false)?;

        let combined_usage_mdm =
            r#"{"egress":"AirgapLocal","host_discovery.allow_session_usage_scan":false}"#;
        let _ = DefaultConfigResolver.resolve(Some(combined_usage_mdm), None, None, None, false)?;

        // Repo `.srx/config.toml` cannot silently drop or widen `allow_session_usage_scan = true`,
        // while tightening `allow_account_probes = false` succeeds.
        let repo_widen_jcs =
            repo_config_toml_to_jcs("[host_discovery]\nallow_session_usage_scan = true\n")?;
        assert!(
            DefaultConfigResolver
                .resolve(None, None, Some(&repo_widen_jcs), None, true)
                .is_err()
        );
        assert!(
            DefaultConfigResolver::resolve_host_discovery_config(
                None,
                Some(&repo_widen_jcs),
                true,
                None,
                None,
            )
            .is_err()
        );
        let repo_tighten_jcs =
            repo_config_toml_to_jcs("[host_discovery]\nallow_account_probes = false\n")?;
        let repo_tightened = DefaultConfigResolver::resolve_host_discovery_config(
            None,
            Some(&repo_tighten_jcs),
            true,
            None,
            None,
        )?;
        assert!(!repo_tightened.allow_account_probes);
        assert!(toml_to_jcs("[host_discovery.nested]\nallow_session_usage_scan = true\n").is_err());
        assert!(
            repo_config_toml_to_jcs("[host_discovery.nested]\nallow_session_usage_scan = true\n")
                .is_err()
        );

        // `set_host_discovery_usage_scan_in_toml` preserves comments/tables and round-trips.
        let base_toml =
            "# keep comment\n[surface]\ndensity = \"compact\"\n[llm]\nkv_quant = \"q8_0\"\n";
        let toggled_on = set_host_discovery_usage_scan_in_toml(base_toml, true)?;
        assert!(toggled_on.contains("# keep comment"));
        assert!(toggled_on.contains("density = \"compact\""));
        assert!(toggled_on.contains("kv_quant = \"q8_0\""));
        let on_jcs = toml_to_jcs(&toggled_on)?;
        let on_cfg = DefaultConfigResolver::resolve_host_discovery_config(
            Some(&on_jcs),
            None,
            false,
            None,
            None,
        )?;
        assert!(on_cfg.allow_session_usage_scan);

        let toggled_off = set_host_discovery_usage_scan_in_toml(&toggled_on, false)?;
        let off_jcs = toml_to_jcs(&toggled_off)?;
        let off_cfg = DefaultConfigResolver::resolve_host_discovery_config(
            Some(&off_jcs),
            None,
            false,
            None,
            None,
        )?;
        assert!(!off_cfg.allow_session_usage_scan);
        assert!(set_host_discovery_usage_scan_in_toml("host_discovery = true\n", true).is_err());
        assert!(set_host_discovery_usage_scan_in_toml("[broken", true).is_err());
        Ok(())
    }

    #[test]
    fn classify_config_toml_scopes_flattens_and_bounds() -> Result<(), KernelError> {
        let raw = r#"
[surface]
theme = "dark"
[ui]
density = "compact"
secret = "nope"
[agent]
compact_buffer = 16000
[pty]
clipboard_read = false
[sandbox]
tier = "tier2"
[llm.local]
server_path = "/opt/llama-server"
[secrets]
token = "redacted"
[custom]
experimental = true
"#;
        let scopes = classify_config_toml_scopes(raw)?;
        assert_eq!(
            scopes.get("surface.theme"),
            Some(&ConfigSyncScope::AppearanceWallboard)
        );
        assert_eq!(
            scopes.get("ui.density"),
            Some(&ConfigSyncScope::AppearanceWallboard)
        );
        assert_eq!(
            scopes.get("ui.secret"),
            Some(&ConfigSyncScope::SensitiveVault)
        );
        assert_eq!(
            scopes.get("agent.compact_buffer"),
            Some(&ConfigSyncScope::Workspace)
        );
        assert_eq!(
            scopes.get("pty.clipboard_read"),
            Some(&ConfigSyncScope::Workspace)
        );
        assert_eq!(
            scopes.get("sandbox.tier"),
            Some(&ConfigSyncScope::LocalOnly)
        );
        assert_eq!(
            scopes.get("llm.local.server_path"),
            Some(&ConfigSyncScope::LocalOnly)
        );
        assert_eq!(
            scopes.get("secrets.token"),
            Some(&ConfigSyncScope::SensitiveVault)
        );
        assert_eq!(
            scopes.get("custom.experimental"),
            Some(&ConfigSyncScope::LocalOnly)
        );

        // Enforce nesting depth cap.
        let deep = "[a.b.c.d.e.f.g.h.i.j]\nk = 1\n";
        assert!(classify_config_toml_scopes(deep).is_err());

        // Enforce leaf key count cap.
        let mut many = String::from("[custom]\n");
        for i in 0..=MAX_CONFIG_SYNC_KEYS {
            many.push_str(&format!("k{i} = {i}\n"));
        }
        assert!(classify_config_toml_scopes(&many).is_err());
        Ok(())
    }

    #[test]
    fn partition_config_toml_for_vault_sync_routes_and_blocks_secrets() -> Result<(), KernelError> {
        let raw = r#"
[surface]
theme = "ghp_1234567890abcdef1234567890abcdef1234"
[ui]
density = "compact"
secret = "nope"
[agent]
compact_buffer = 16000
[pty]
clipboard_read = false
[sandbox]
tier = "tier2"
[llm.local]
server_path = "/opt/llama-server"
[security]
autonomy = "pair"
[secrets]
token = "redacted"
[custom]
unknown = true
"#;
        let plan = partition_config_toml_for_vault_sync(raw)?;
        assert_eq!(
            plan.appearance_wallboard
                .get("ui.density")
                .map(String::as_str),
            Some("compact")
        );
        assert!(!plan.appearance_wallboard.contains_key("surface.theme"));
        assert!(!plan.appearance_wallboard.contains_key("ui.secret"));
        assert_eq!(
            plan.workspace
                .get("agent.compact_buffer")
                .map(String::as_str),
            Some("16000")
        );
        assert_eq!(
            plan.workspace.get("pty.clipboard_read").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            plan.blocked_local,
            vec!["custom.unknown", "llm.local.server_path", "sandbox.tier"]
        );
        assert_eq!(
            plan.blocked_sensitive,
            vec![
                "secrets.token",
                "security.autonomy",
                "surface.theme",
                "ui.secret",
            ]
        );
        assert_eq!(plan.total_routed(), 3);
        assert_eq!(plan.total_blocked(), 7);
        assert!(
            plan.entries_for_vault(srx_proto::VaultId::AppearanceWallboard)
                .is_some()
        );
        assert!(
            plan.entries_for_vault(srx_proto::VaultId::Workspace)
                .is_some()
        );
        assert!(
            plan.entries_for_vault(srx_proto::VaultId::SecurityPolicy)
                .is_none()
        );
        assert!(
            plan.entries_for_vault(srx_proto::VaultId::Secrets)
                .is_none()
        );
        assert!(
            plan.entries_for_vault(srx_proto::VaultId::HistoryMemory)
                .is_none()
        );

        // BiDi/control characters in routed values fail closed.
        let bidi = "[surface]\ntheme = \"dark\\u202E\"\n";
        assert!(partition_config_toml_for_vault_sync(bidi).is_err());

        // Oversized routed values fail closed.
        let huge = format!(
            "[surface]\ntheme = \"{}\"\n",
            "a".repeat(MAX_CONFIG_SYNC_VALUE_BYTES + 1)
        );
        assert!(partition_config_toml_for_vault_sync(&huge).is_err());
        Ok(())
    }
}
