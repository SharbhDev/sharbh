//! Unified `plugin.toml` manifest parser, RFC 8785 `JCS` serializer, regular-file `BLAKE3` Merkle
//! verifier, legacy `plugin.json` bridge, and highest-assurance witness age-gate (`ADR-0015`).

use crate::customizations::PluginBundleManifest;
use crate::policy::{McpError, is_bidi_or_invisible_control};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::TrustRank;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};

/// Active `plugin.toml` schema version (`ADR-0015`, `FF-167`).
pub const PLUGIN_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Maximum raw `plugin.toml` byte length (`256 KiB`).
pub const MAX_PLUGIN_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum regular files permitted inside one plugin bundle.
pub const MAX_BUNDLE_FILES: usize = 1_024;
const MAX_BUNDLE_VISITED_ENTRIES: usize = MAX_BUNDLE_FILES * 8;
/// Maximum total uncompressed bytes permitted inside one plugin bundle (`100 MiB`).
pub const MAX_BUNDLE_TOTAL_BYTES: u64 = 100 * 1024 * 1024;
/// Maximum relative directory nesting depth inside one plugin bundle.
pub const MAX_BUNDLE_DEPTH: usize = 16;
/// Default minimum age period for remote updates (`72 h`).
pub const DEFAULT_AGE_GATE_SECS: i64 = 72 * 3600;
/// Maximum RFC 8785 `JCS` nesting depth.
pub const MAX_PLUGIN_JCS_DEPTH: usize = 64;
const MAX_MANIFEST_LIST_ENTRIES: usize = 128;
const MAX_MANIFEST_PATH_BYTES: usize = 256;
const MAX_MANIFEST_NAME_BYTES: usize = 128;
const MAX_MANIFEST_VERSION_BYTES: usize = 64;
const MAX_MANIFEST_DESC_BYTES: usize = 1_024;
const MAX_MANIFEST_FEATURE_BYTES: usize = 128;
const MAX_BYPASS_REASON_BYTES: usize = 512;

const LFS_POINTER_PREFIX: &str = "version https://git-lfs.github.com/spec/v1";
const MERKLE_FILE_DOMAIN: &[u8] = b"srx.plugin.merkle.file.v1\0";
const MERKLE_ROOT_DOMAIN: &[u8] = b"srx.plugin.merkle.root.v1\0";

/// Authoritative `plugin.toml` manifest (`schema_version = 1`, zero YAML dependencies).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifestToml {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub spdx_license: String,
    #[serde(default)]
    pub required_features: Vec<String>,
    #[serde(default)]
    pub optional_features: Vec<String>,
    #[serde(default)]
    pub skills: Vec<String>,
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(default)]
    pub subagents: Vec<String>,
    #[serde(default)]
    pub hooks: Vec<String>,
    #[serde(default)]
    pub mcp_servers: Vec<String>,
    #[serde(default)]
    pub themes: Vec<String>,
    #[serde(default)]
    pub languages: Vec<String>,
    #[serde(default)]
    pub ui_slots: Vec<String>,
    #[serde(default)]
    pub wasm_components: Vec<String>,
    #[serde(default)]
    pub ext: BTreeMap<String, Value>,
}

/// Normalized manifest output with canonical `JCS` JSON and compatibility flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPluginManifest {
    pub manifest: PluginManifestToml,
    pub canonical_jcs_json: String,
    pub manifest_jcs_sha256: String,
    pub spdx_allowlisted: bool,
    pub deprecated_plugin_json: bool,
    pub upgrade_warnings: Vec<String>,
}

/// Transpiler provenance tuple pinned for foreign bundle imports (`v0.2.0`, `FF-171`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranspilerLockTuple {
    pub upstream_source_digest: String,
    pub transpiler_rule_version: String,
    pub resolved_capabilities_jcs_sha256: String,
}

/// Single resolved entry in `plugins.lock`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginLockEntry {
    pub id: String,
    pub version: String,
    pub manifest_jcs_sha256: String,
    pub bundle_merkle_blake3: String,
    pub spdx_license: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_ecosystem: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_portable_blake3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transpiler_tuple: Option<TranspilerLockTuple>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_first_seen_ns: Option<i64>,
}

/// Canonical `plugins.lock` file structure (`ADR-0015`, `FF-167`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginLockfile {
    pub schema_version: u32,
    pub plugins: BTreeMap<String, PluginLockEntry>,
}

/// Witness sources for age-gate evaluation (never forgeable Git commit dates).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WitnessAgeGateInput {
    pub now_ns: i64,
    pub min_age_secs: i64,
    pub is_direct_user_local: bool,
    pub rekor_integrated_ns: Option<i64>,
    pub official_tap_first_seen_ns: Option<i64>,
    pub local_first_seen_ns: Option<i64>,
    pub bypass_reason: Option<String>,
}

/// Assurance rank selected by [`evaluate_witness_age_gate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessSource {
    ExemptLocal,
    Rekor,
    OfficialTap,
    LocalFirstSeen,
    Missing,
}

/// Decision returned by [`evaluate_witness_age_gate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessAgeGateOutcome {
    pub allowed: bool,
    pub bypassed: bool,
    pub source: WitnessSource,
    pub selected_witness_ns: Option<i64>,
    pub age_secs: Option<i64>,
    pub reason: String,
}

fn has_unsafe_str(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
}

fn has_unsafe_str_multiline(s: &str) -> bool {
    s.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_bidi_or_invisible_control(c)
    })
}

fn deny(reason: impl Into<String>) -> McpError {
    McpError::PolicyDenied {
        reason: reason.into(),
    }
}

fn sha256_prefixed(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256:");
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Validates a namespaced `<ns>/<name>` plugin ID (`srx/*` reserved unless `allow_builtin`).
pub fn validate_plugin_id(id: &str, allow_builtin: bool) -> Result<(), McpError> {
    if id.is_empty() || id.len() > 128 || has_unsafe_str(id) {
        return Err(deny(
            "plugin id is empty, oversized, or contains unsafe characters",
        ));
    }
    let Some((ns, name)) = id.split_once('/') else {
        return Err(deny("plugin id must use <namespace>/<name> format"));
    };
    if ns.is_empty() || name.is_empty() || name.contains('/') {
        return Err(deny("plugin id must contain exactly one '/' separator"));
    }
    let valid_part = |part: &str| {
        let Some(&first) = part.as_bytes().first() else {
            return false;
        };
        (first.is_ascii_lowercase() || first.is_ascii_digit())
            && part
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    };
    if !valid_part(ns) || !valid_part(name) {
        return Err(deny(
            "plugin id segments must use lowercase ASCII [a-z0-9_-]",
        ));
    }
    if ns == "srx" && !allow_builtin {
        return Err(deny("namespace 'srx/*' is reserved for built-in plugins"));
    }
    Ok(())
}

fn toml_to_json_no_floats_or_dates(val: &toml::Value, depth: usize) -> Result<Value, McpError> {
    if depth > MAX_PLUGIN_JCS_DEPTH {
        return Err(deny("plugin.toml nesting depth exceeded"));
    }
    match val {
        toml::Value::String(s) => Ok(Value::String(s.clone())),
        toml::Value::Integer(i) => Ok(Value::Number((*i).into())),
        toml::Value::Boolean(b) => Ok(Value::Bool(*b)),
        toml::Value::Float(_) => Err(deny("TOML floats are forbidden in plugin.toml")),
        toml::Value::Datetime(_) => Err(deny("TOML datetimes are forbidden in plugin.toml")),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_to_json_no_floats_or_dates(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        toml::Value::Table(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k.clone(), toml_to_json_no_floats_or_dates(v, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
    }
}

/// Pure-Rust RFC 8785 JCS canonical serializer for plugin manifests (rejects floats and deep nesting).
pub fn canonical_jcs_json(value: &Value) -> Result<String, McpError> {
    let mut out = String::new();
    write_jcs_value(value, &mut out, 0)?;
    Ok(out)
}

fn write_jcs_value(value: &Value, out: &mut String, depth: usize) -> Result<(), McpError> {
    if depth > MAX_PLUGIN_JCS_DEPTH {
        return Err(deny("plugin manifest JCS nesting depth exceeded"));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = num.as_u64() {
                out.push_str(&u.to_string());
            } else {
                return Err(deny(
                    "floating-point JSON numbers are forbidden in plugin JCS",
                ));
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 Section 3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs_value(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(input: &str, out: &mut String) {
    out.push('"');
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn validate_bundle_rel_paths(field: &str, items: &[String]) -> Result<(), McpError> {
    if items.len() > MAX_MANIFEST_LIST_ENTRIES {
        return Err(deny(format!(
            "plugin manifest field '{field}' exceeds {MAX_MANIFEST_LIST_ENTRIES} entries"
        )));
    }
    for item in items {
        if item.is_empty()
            || item.len() > MAX_MANIFEST_PATH_BYTES
            || has_unsafe_str(item)
            || item.starts_with('/')
            || item.contains('\\')
            || item.contains(':')
            || item
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(deny(format!(
                "plugin manifest field '{field}' contains invalid relative path '{item}'"
            )));
        }
    }
    Ok(())
}

fn finalize_manifest(
    manifest: PluginManifestToml,
    known_features: &BTreeSet<&str>,
    allow_builtin: bool,
    deprecated_plugin_json: bool,
) -> Result<ParsedPluginManifest, McpError> {
    if manifest.schema_version != PLUGIN_MANIFEST_SCHEMA_VERSION {
        return Err(deny(format!(
            "unsupported plugin.toml schema_version {}",
            manifest.schema_version
        )));
    }
    validate_plugin_id(&manifest.id, allow_builtin)?;
    if manifest.name.trim().is_empty()
        || manifest.name.len() > MAX_MANIFEST_NAME_BYTES
        || manifest.version.trim().is_empty()
        || manifest.version.len() > MAX_MANIFEST_VERSION_BYTES
        || manifest.description.len() > MAX_MANIFEST_DESC_BYTES
        || manifest.spdx_license.trim().is_empty()
        || manifest.spdx_license.len() > MAX_MANIFEST_NAME_BYTES
        || has_unsafe_str(&manifest.name)
        || has_unsafe_str(&manifest.version)
        || has_unsafe_str(&manifest.description)
        || has_unsafe_str(&manifest.spdx_license)
    {
        return Err(deny(
            "plugin metadata fields must be non-empty, bounded, and Bidi-clean",
        ));
    }

    if manifest.required_features.len() > MAX_MANIFEST_LIST_ENTRIES
        || manifest.optional_features.len() > MAX_MANIFEST_LIST_ENTRIES
    {
        return Err(deny("plugin feature list exceeds entry cap"));
    }
    for feat in &manifest.required_features {
        if feat.is_empty()
            || feat.len() > MAX_MANIFEST_FEATURE_BYTES
            || has_unsafe_str(feat)
            || !known_features.contains(feat.as_str())
        {
            return Err(deny(format!("unsupported required plugin feature: {feat}")));
        }
    }

    let mut upgrade_warnings = Vec::new();
    for feat in &manifest.optional_features {
        if feat.is_empty() || feat.len() > MAX_MANIFEST_FEATURE_BYTES || has_unsafe_str(feat) {
            return Err(deny("optional_features contains invalid or unsafe entry"));
        }
        if !known_features.contains(feat.as_str()) {
            upgrade_warnings.push(format!(
                "optional feature '{feat}' requires a newer Sharbh version"
            ));
        }
    }

    validate_bundle_rel_paths("skills", &manifest.skills)?;
    validate_bundle_rel_paths("rules", &manifest.rules)?;
    validate_bundle_rel_paths("subagents", &manifest.subagents)?;
    validate_bundle_rel_paths("hooks", &manifest.hooks)?;
    validate_bundle_rel_paths("mcp_servers", &manifest.mcp_servers)?;
    validate_bundle_rel_paths("themes", &manifest.themes)?;
    validate_bundle_rel_paths("languages", &manifest.languages)?;
    validate_bundle_rel_paths("wasm_components", &manifest.wasm_components)?;
    if manifest
        .wasm_components
        .iter()
        .any(|p| p.to_ascii_lowercase().ends_with(".cwasm"))
    {
        return Err(deny(
            "plugin manifest forbids precompiled .cwasm artifact; pin portable .wasm only",
        ));
    }

    if manifest.ui_slots.len() > MAX_MANIFEST_LIST_ENTRIES {
        return Err(deny("plugin ui_slots exceeds entry cap"));
    }
    for slot in &manifest.ui_slots {
        if slot.trim().is_empty() || slot.len() > MAX_MANIFEST_FEATURE_BYTES || has_unsafe_str(slot)
        {
            return Err(deny(
                "plugin ui_slots contains empty, oversized, or unsafe entry",
            ));
        }
    }

    let hub_class = if !manifest.wasm_components.is_empty() {
        srx_proto::HubArtifactClass::WasiPlugin
    } else if !manifest.themes.is_empty()
        && manifest.skills.is_empty()
        && manifest.rules.is_empty()
        && manifest.mcp_servers.is_empty()
    {
        srx_proto::HubArtifactClass::Theme
    } else {
        srx_proto::HubArtifactClass::Skill
    };
    let spdx_allowlisted = srx_policy::is_allowed_hub_spdx(&manifest.spdx_license, hub_class);
    let value = serde_json::to_value(&manifest)
        .map_err(|e| deny(format!("failed to normalize plugin manifest: {e}")))?;
    let canonical_jcs_json = canonical_jcs_json(&value)?;
    let manifest_jcs_sha256 = sha256_prefixed(canonical_jcs_json.as_bytes());

    Ok(ParsedPluginManifest {
        manifest,
        canonical_jcs_json,
        manifest_jcs_sha256,
        spdx_allowlisted,
        deprecated_plugin_json,
        upgrade_warnings,
    })
}

/// Parses and canonicalizes a `plugin.toml` document with zero YAML dependencies.
pub fn parse_plugin_toml(
    raw: &str,
    known_features: &BTreeSet<&str>,
    allow_builtin: bool,
) -> Result<ParsedPluginManifest, McpError> {
    if raw.len() > MAX_PLUGIN_MANIFEST_BYTES {
        return Err(deny("plugin.toml exceeds 256 KiB cap"));
    }
    if has_unsafe_str_multiline(raw) {
        return Err(deny("plugin.toml contains control or Bidi characters"));
    }
    let toml_value: toml::Value =
        toml::from_str(raw).map_err(|e| deny(format!("invalid plugin.toml: {e}")))?;
    let json_value = toml_to_json_no_floats_or_dates(&toml_value, 0)?;
    let manifest: PluginManifestToml = serde_json::from_value(json_value)
        .map_err(|e| deny(format!("plugin.toml schema error: {e}")))?;
    finalize_manifest(manifest, known_features, allow_builtin, false)
}

/// Bridges a legacy `customizations.rs` `plugin.json` manifest into canonical `plugin.toml` form.
pub fn from_legacy_plugin_json(
    legacy: &PluginBundleManifest,
    default_namespace: &str,
    default_spdx_license: &str,
    known_features: &BTreeSet<&str>,
) -> Result<ParsedPluginManifest, McpError> {
    legacy.validate()?;
    let id = if legacy.id.contains('/') {
        legacy.id.clone()
    } else {
        format!("{default_namespace}/{}", legacy.id.to_ascii_lowercase())
    };
    let manifest = PluginManifestToml {
        schema_version: PLUGIN_MANIFEST_SCHEMA_VERSION,
        id,
        name: legacy.name.clone(),
        version: legacy.version.clone(),
        description: legacy.description.clone(),
        spdx_license: default_spdx_license.to_owned(),
        required_features: Vec::new(),
        optional_features: Vec::new(),
        skills: legacy.skills.clone(),
        rules: legacy.rules.clone(),
        subagents: Vec::new(),
        hooks: Vec::new(),
        mcp_servers: legacy.mcp_servers.clone(),
        themes: Vec::new(),
        languages: Vec::new(),
        ui_slots: Vec::new(),
        wasm_components: Vec::new(),
        ext: BTreeMap::new(),
    };
    let mut parsed = finalize_manifest(manifest, known_features, false, true)?;
    parsed.upgrade_warnings.push(
        "legacy plugin.json is deprecated; migrate to plugin.toml (schema_version = 1)".to_owned(),
    );
    Ok(parsed)
}

#[cfg(unix)]
fn plugin_o_nonblock_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn canonical_path_collision_key(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        // Strip Unicode combining marks so NFC/NFD variants fold to the same collision key.
        if matches!(
            ch,
            '\u{0300}'..='\u{036F}'
                | '\u{1AB0}'..='\u{1AFF}'
                | '\u{1DC0}'..='\u{1DFF}'
                | '\u{20D0}'..='\u{20FF}'
                | '\u{FE20}'..='\u{FE2F}'
        ) {
            continue;
        }
        let folded = match ch {
            'À'..='Å' | 'à'..='å' => 'a',
            'Ç' | 'ç' => 'c',
            'È'..='Ë' | 'è'..='ë' => 'e',
            'Ì'..='Ï' | 'ì'..='ï' => 'i',
            'Ñ' | 'ñ' => 'n',
            'Ò'..='Ö' | 'Ø' | 'ò'..='ö' | 'ø' => 'o',
            'Ù'..='Ü' | 'ù'..='ü' => 'u',
            'Ý' | 'ý' | 'ÿ' => 'y',
            other => {
                for lower in other.to_lowercase() {
                    out.push(lower);
                }
                continue;
            }
        };
        out.push(folded);
    }
    out
}

fn collect_bundle_files(
    root: &Path,
    rel: &str,
    depth: usize,
    visited_entries: &mut usize,
    total_bytes: &mut u64,
    seen_lower: &mut BTreeSet<String>,
    out: &mut Vec<(String, [u8; 32])>,
) -> Result<(), McpError> {
    if depth > MAX_BUNDLE_DEPTH {
        return Err(deny("plugin bundle exceeds maximum directory depth"));
    }
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let entries = fs::read_dir(&dir)
        .map_err(|e| deny(format!("failed to read plugin bundle directory: {e}")))?;

    for entry in entries {
        if *visited_entries >= MAX_BUNDLE_VISITED_ENTRIES {
            return Err(deny("plugin bundle exceeds directory entry traversal cap"));
        }
        *visited_entries = visited_entries.saturating_add(1);
        let entry = entry.map_err(|e| deny(format!("failed to read bundle entry: {e}")))?;
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            return Err(deny("plugin bundle contains non-UTF-8 filename"));
        };
        if has_unsafe_str(name_str)
            || name_str.is_empty()
            || name_str == "."
            || name_str == ".."
            || name_str.contains('/')
            || name_str.contains('\\')
        {
            return Err(deny("plugin bundle contains unsafe filename"));
        }
        let lower_name = name_str.to_ascii_lowercase();
        if matches!(
            lower_name.as_str(),
            ".git" | ".gitmodules" | ".gitattributes"
        ) {
            return Err(deny(format!(
                "plugin bundle forbids metadata entry '{name_str}'"
            )));
        }
        if lower_name.ends_with(".cwasm") {
            return Err(deny(format!(
                "plugin bundle forbids precompiled .cwasm artifact '{name_str}'"
            )));
        }
        let child_rel = if rel.is_empty() {
            name_str.to_owned()
        } else {
            format!("{rel}/{name_str}")
        };
        if !seen_lower.insert(canonical_path_collision_key(&child_rel)) {
            return Err(deny(format!(
                "plugin bundle contains case- or normalization-colliding path '{child_rel}'"
            )));
        }

        let child_path = entry.path();
        let meta = fs::symlink_metadata(&child_path)
            .map_err(|e| deny(format!("stat failed for '{child_rel}': {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(deny(format!("plugin bundle forbids symlink '{child_rel}'")));
        }
        if meta.file_type().is_dir() {
            collect_bundle_files(
                root,
                &child_rel,
                depth + 1,
                visited_entries,
                total_bytes,
                seen_lower,
                out,
            )?;
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(deny(format!(
                "plugin bundle forbids non-regular file '{child_rel}'"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if meta.nlink() > 1 {
                return Err(deny(format!(
                    "plugin bundle forbids hardlink '{child_rel}'"
                )));
            }
        }
        if out.len() >= MAX_BUNDLE_FILES {
            return Err(deny("plugin bundle exceeds file count cap"));
        }
        let remaining = MAX_BUNDLE_TOTAL_BYTES.saturating_sub(*total_bytes);

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(
                crate::customizations::customizations_o_nofollow_flag() | plugin_o_nonblock_flag(),
            );
        }
        let file = opts
            .open(&child_path)
            .map_err(|e| deny(format!("open failed for '{child_rel}': {e}")))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| deny(format!("fstat failed for '{child_rel}': {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(deny(format!(
                "plugin bundle forbids non-regular file '{child_rel}'"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(deny(format!(
                    "plugin bundle file changed during open '{child_rel}'"
                )));
            }
            if opened_meta.nlink() > 1 {
                return Err(deny(format!(
                    "plugin bundle forbids hardlink '{child_rel}'"
                )));
            }
        }
        let init_cap =
            usize::try_from(opened_meta.len().min(remaining).min(64 * 1024)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(init_cap);
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| deny(format!("read failed for '{child_rel}': {e}")))?;
        if bytes.len() as u64 > remaining {
            return Err(deny("plugin bundle exceeds 100 MiB cap"));
        }
        *total_bytes = total_bytes.saturating_add(bytes.len() as u64);

        if bytes.starts_with(LFS_POINTER_PREFIX.as_bytes()) {
            return Err(deny(format!(
                "plugin bundle forbids Git LFS pointer '{child_rel}'"
            )));
        }

        let mut hasher = blake3::Hasher::new();
        hasher.update(MERKLE_FILE_DOMAIN);
        let rel_len = u64::try_from(child_rel.len()).unwrap_or(u64::MAX);
        hasher.update(&rel_len.to_le_bytes());
        hasher.update(child_rel.as_bytes());
        let data_len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        hasher.update(&data_len.to_le_bytes());
        hasher.update(&bytes);
        out.push((child_rel, *hasher.finalize().as_bytes()));
    }
    Ok(())
}

/// Computes a canonical regular-file-only `BLAKE3` Merkle root (`blake3:<hex>`) inside `srx-mcp`.
pub fn compute_bundle_merkle_blake3(root: &Path) -> Result<String, McpError> {
    let root_meta = fs::symlink_metadata(root)
        .map_err(|e| deny(format!("plugin bundle root stat failed: {e}")))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(deny("plugin bundle root must be a regular directory"));
    }
    let mut leaves = Vec::new();
    let mut seen_lower = BTreeSet::new();
    let mut visited_entries = 0usize;
    let mut total_bytes = 0u64;
    collect_bundle_files(
        root,
        "",
        0,
        &mut visited_entries,
        &mut total_bytes,
        &mut seen_lower,
        &mut leaves,
    )?;
    leaves.sort_by(|(a, _), (b, _)| a.as_bytes().cmp(b.as_bytes()));

    let mut root_hasher = blake3::Hasher::new();
    root_hasher.update(MERKLE_ROOT_DOMAIN);
    let count = u64::try_from(leaves.len()).unwrap_or(u64::MAX);
    root_hasher.update(&count.to_le_bytes());
    for (rel, digest) in leaves {
        let len = u64::try_from(rel.len()).unwrap_or(u64::MAX);
        root_hasher.update(&len.to_le_bytes());
        root_hasher.update(rel.as_bytes());
        root_hasher.update(&digest);
    }
    Ok(format!("blake3:{}", root_hasher.finalize().to_hex()))
}

/// Evaluates package age using highest-assurance witness precedence (never `min()`).
///
/// Order: `rekor_integrated_ns` > `official_tap_first_seen_ns` > `local_first_seen_ns`.
pub fn evaluate_witness_age_gate(input: &WitnessAgeGateInput) -> WitnessAgeGateOutcome {
    if input.is_direct_user_local {
        return WitnessAgeGateOutcome {
            allowed: true,
            bypassed: false,
            source: WitnessSource::ExemptLocal,
            selected_witness_ns: None,
            age_secs: None,
            reason: "direct UserGlobal local install is exempt from age-gate".to_owned(),
        };
    }

    if input.min_age_secs < 0 {
        return WitnessAgeGateOutcome {
            allowed: false,
            bypassed: false,
            source: WitnessSource::Missing,
            selected_witness_ns: None,
            age_secs: None,
            reason: "negative min_age_secs is forbidden".to_owned(),
        };
    }
    if input.now_ns <= 0 {
        return WitnessAgeGateOutcome {
            allowed: false,
            bypassed: false,
            source: WitnessSource::Missing,
            selected_witness_ns: None,
            age_secs: None,
            reason: "current witness clock must be positive".to_owned(),
        };
    }

    let (source, ts_opt) = if let Some(ts) = input.rekor_integrated_ns {
        (WitnessSource::Rekor, Some(ts))
    } else if let Some(ts) = input.official_tap_first_seen_ns {
        (WitnessSource::OfficialTap, Some(ts))
    } else if let Some(ts) = input.local_first_seen_ns {
        (WitnessSource::LocalFirstSeen, Some(ts))
    } else {
        (WitnessSource::Missing, None)
    };

    let age_secs = ts_opt
        .filter(|&ts| ts > 0)
        .map(|ts| input.now_ns.saturating_sub(ts) / 1_000_000_000);
    let required = input.min_age_secs;
    let passes = age_secs.is_some_and(|age| age >= required);
    if passes {
        return WitnessAgeGateOutcome {
            allowed: true,
            bypassed: false,
            source,
            selected_witness_ns: ts_opt,
            age_secs,
            reason: format!("witness age satisfies {required}s minimum"),
        };
    }

    if let Some(reason) = input.bypass_reason.as_deref()
        && !reason.trim().is_empty()
        && reason.len() <= MAX_BYPASS_REASON_BYTES
        && !has_unsafe_str(reason)
    {
        return WitnessAgeGateOutcome {
            allowed: true,
            bypassed: true,
            source,
            selected_witness_ns: ts_opt,
            age_secs,
            reason: format!("audited age-gate bypass: {}", reason.trim()),
        };
    }

    WitnessAgeGateOutcome {
        allowed: false,
        bypassed: false,
        source,
        selected_witness_ns: ts_opt,
        age_secs,
        reason: match age_secs {
            Some(age) => format!("package age {age}s is below required {required}s minimum"),
            None => "no cryptographic witness timestamp available".to_owned(),
        },
    }
}

/// Supported foreign plugin bundle vendors for declarative-only imports (`FF-101`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForeignVendor {
    Claude,
    Cursor,
    Antigravity,
    Codex,
}

impl ForeignVendor {
    /// Returns the canonical lowercase vendor slug.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
        }
    }
}

/// Four-bucket classification reported by [`import_foreign_bundle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ForeignImportBucket {
    ImportedClean,
    NeedsSecretSlot,
    QuarantinedShellHook,
    Unsupported,
}

/// One classified item emitted during a declarative foreign bundle scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForeignImportItem {
    pub bucket: ForeignImportBucket,
    pub source_path: String,
    pub kind: String,
    pub detail: String,
}

/// Complete four-bucket report returned by [`import_foreign_bundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForeignImportReport {
    pub vendor: ForeignVendor,
    pub dry_run: bool,
    pub trust_rank: TrustRank,
    pub transpiler: TranspilerLockTuple,
    pub imported_clean_count: usize,
    pub needs_secret_slot_count: usize,
    pub quarantined_shell_hook_count: usize,
    pub unsupported_count: usize,
    pub items: Vec<ForeignImportItem>,
}

fn strip_ansi_and_bidi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for esc in chars.by_ref() {
                    if esc.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
            continue;
        }
        if is_bidi_or_invisible_control(ch) {
            continue;
        }
        out.push(ch);
    }
    out
}

fn classify_foreign_mcp_json(rel: &str, text: &str, items: &mut Vec<ForeignImportItem>) {
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        items.push(ForeignImportItem {
            bucket: ForeignImportBucket::Unsupported,
            source_path: rel.to_owned(),
            kind: "mcp_config".to_owned(),
            detail: "invalid JSON in foreign MCP config".to_owned(),
        });
        return;
    };
    let lower = text.to_ascii_lowercase();
    let has_dynamic_launcher = [
        "\"npx\"",
        "\"uvx\"",
        "\"bunx\"",
        "\"sh\"",
        "\"bash\"",
        "\"powershell\"",
        "sh -c",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    let has_env_expansion = text.contains("${");
    if has_dynamic_launcher {
        items.push(ForeignImportItem {
            bucket: ForeignImportBucket::Unsupported,
            source_path: rel.to_owned(),
            kind: "mcp_launcher".to_owned(),
            detail: "dynamic launcher (npx/uvx/bunx/shell) must be pinned to a local binary"
                .to_owned(),
        });
    } else if has_env_expansion || val.pointer("/mcpServers").is_some() && lower.contains("_key") {
        items.push(ForeignImportItem {
            bucket: ForeignImportBucket::NeedsSecretSlot,
            source_path: rel.to_owned(),
            kind: "mcp_env".to_owned(),
            detail: "environment expansion or credential key requires srx-proxy SecretSlot"
                .to_owned(),
        });
    } else {
        items.push(ForeignImportItem {
            bucket: ForeignImportBucket::ImportedClean,
            source_path: rel.to_owned(),
            kind: "mcp_config".to_owned(),
            detail: "declarative MCP metadata ready for operator review".to_owned(),
        });
    }
}

fn collect_foreign_files(
    root: &Path,
    rel: &str,
    depth: usize,
    visited_entries: &mut usize,
    total_bytes: &mut u64,
    file_count: &mut usize,
    out: &mut Vec<(String, String)>,
) -> Result<(), McpError> {
    if depth > MAX_BUNDLE_DEPTH {
        return Err(deny("foreign bundle exceeds maximum directory depth"));
    }
    let dir = if rel.is_empty() {
        root.to_path_buf()
    } else {
        root.join(rel)
    };
    let entries = fs::read_dir(&dir)
        .map_err(|e| deny(format!("failed to read foreign bundle directory: {e}")))?;
    for entry in entries {
        if *visited_entries >= MAX_BUNDLE_VISITED_ENTRIES {
            return Err(deny("foreign bundle exceeds directory entry traversal cap"));
        }
        *visited_entries = visited_entries.saturating_add(1);
        let entry = entry.map_err(|e| deny(format!("failed to read foreign bundle entry: {e}")))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| deny("foreign bundle path must be valid UTF-8"))?;
        if name == ".git" {
            continue;
        }
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        let child_path = entry.path();
        let meta = fs::symlink_metadata(&child_path)
            .map_err(|e| deny(format!("stat failed for '{child_rel}': {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(deny(format!(
                "foreign bundle forbids symlink '{child_rel}'"
            )));
        }
        if meta.file_type().is_dir() {
            collect_foreign_files(
                root,
                &child_rel,
                depth + 1,
                visited_entries,
                total_bytes,
                file_count,
                out,
            )?;
            continue;
        }
        if !meta.file_type().is_file() {
            return Err(deny(format!(
                "foreign bundle forbids non-regular file '{child_rel}'"
            )));
        }
        if *file_count >= MAX_BUNDLE_FILES {
            return Err(deny("foreign bundle exceeds file count cap"));
        }
        *file_count += 1;
        let size = meta.len();
        if size > MAX_PLUGIN_MANIFEST_BYTES as u64 {
            out.push((child_rel, String::new()));
            continue;
        }
        *total_bytes = total_bytes.saturating_add(size);
        if *total_bytes > MAX_BUNDLE_TOTAL_BYTES {
            return Err(deny("foreign bundle exceeds total size cap"));
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(
                crate::customizations::customizations_o_nofollow_flag() | plugin_o_nonblock_flag(),
            );
        }
        let mut file = opts
            .open(&child_path)
            .map_err(|e| deny(format!("open failed for '{child_rel}': {e}")))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| deny(format!("fstat failed for '{child_rel}': {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(deny(format!(
                "foreign bundle forbids non-regular file '{child_rel}'"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if (opened_meta.dev(), opened_meta.ino()) != (meta.dev(), meta.ino()) {
                return Err(deny(format!(
                    "foreign bundle file changed during open '{child_rel}'"
                )));
            }
        }
        let mut buf = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        let limit = (MAX_PLUGIN_MANIFEST_BYTES as u64).saturating_add(1);
        file.by_ref()
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| deny(format!("read failed for '{child_rel}': {e}")))?;
        if buf.len() > MAX_PLUGIN_MANIFEST_BYTES {
            out.push((child_rel, String::new()));
            continue;
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        out.push((child_rel, text));
    }
    Ok(())
}

/// Scans a foreign vendor bundle offline with zero execution (`v0.2.0`, `FF-101`).
///
/// Strips ANSI/Bidi controls, checks for leaked secrets (`K-INV-12`), clamps trust to
/// [`TrustRank::UntrustedExternal`], and quarantines every shell hook without lifting it.
pub fn import_foreign_bundle(
    vendor: ForeignVendor,
    bundle_root: &Path,
    dry_run: bool,
) -> Result<ForeignImportReport, McpError> {
    let root_meta = fs::symlink_metadata(bundle_root)
        .map_err(|e| deny(format!("cannot stat foreign bundle root: {e}")))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(deny(
            "foreign bundle root must be a regular non-symlink directory",
        ));
    }
    let mut visited_entries = 0usize;
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;
    let mut files = Vec::new();
    collect_foreign_files(
        bundle_root,
        "",
        0,
        &mut visited_entries,
        &mut total_bytes,
        &mut file_count,
        &mut files,
    )?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let matcher = LinearSecretMatcher::default();
    let mut items = Vec::new();
    let mut rules_hasher = Sha256::new();
    rules_hasher.update(vendor.as_str().as_bytes());
    rules_hasher.update(b":declarative-v1");

    for (rel, raw_text) in files {
        rules_hasher.update(rel.as_bytes());
        let cleaned = strip_ansi_and_bidi(&raw_text);
        let lower = rel.to_ascii_lowercase();
        let file_name = lower.rsplit('/').next().unwrap_or(&lower);

        // Scan every text file for leaked secret literals before classifying.
        if !cleaned.is_empty() {
            let scrub = matcher.scan(cleaned.as_bytes());
            if scrub != ScrubStatus::Clean {
                items.push(ForeignImportItem {
                    bucket: ForeignImportBucket::NeedsSecretSlot,
                    source_path: rel,
                    kind: "secret_literal".to_owned(),
                    detail:
                        "redacted potential secret literal; move value into srx-proxy SecretSlot"
                            .to_owned(),
                });
                continue;
            }
        }

        // All foreign shell hooks stay Quarantined — zero automatic shell-hook lifting.
        let is_shell_hook = file_name.ends_with(".sh")
            || file_name.ends_with(".bash")
            || file_name.ends_with(".zsh")
            || file_name.ends_with(".ps1")
            || file_name == "hooks.json"
            || lower.contains("/hooks/")
            || lower.starts_with("hooks/");
        if is_shell_hook {
            items.push(ForeignImportItem {
                bucket: ForeignImportBucket::QuarantinedShellHook,
                source_path: rel,
                kind: "shell_hook".to_owned(),
                detail: "foreign shell hook quarantined; migrate manually to declarative policy"
                    .to_owned(),
            });
            continue;
        }

        if file_name == "mcp.json" || file_name == ".mcp.json" || file_name == "mcp-servers.json" {
            classify_foreign_mcp_json(&rel, &cleaned, &mut items);
            continue;
        }

        if file_name == "skill.md"
            || file_name.ends_with(".mdc")
            || file_name.ends_with(".md")
            || file_name.ends_with(".scm")
            || file_name == "plugin.json"
            || file_name == "plugin.toml"
        {
            items.push(ForeignImportItem {
                bucket: ForeignImportBucket::ImportedClean,
                source_path: rel,
                kind: "declarative_asset".to_owned(),
                detail: format!(
                    "{} declarative artifact clamped to UntrustedExternal",
                    vendor.as_str()
                ),
            });
            continue;
        }

        items.push(ForeignImportItem {
            bucket: ForeignImportBucket::Unsupported,
            source_path: rel,
            kind: "unsupported_asset".to_owned(),
            detail: "artifact format is not supported by declarative importer".to_owned(),
        });
    }

    let mut imported_clean_count = 0usize;
    let mut needs_secret_slot_count = 0usize;
    let mut quarantined_shell_hook_count = 0usize;
    let mut unsupported_count = 0usize;
    for item in &items {
        match item.bucket {
            ForeignImportBucket::ImportedClean => imported_clean_count += 1,
            ForeignImportBucket::NeedsSecretSlot => needs_secret_slot_count += 1,
            ForeignImportBucket::QuarantinedShellHook => quarantined_shell_hook_count += 1,
            ForeignImportBucket::Unsupported => unsupported_count += 1,
        }
    }

    let rules_digest = rules_hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in rules_digest {
        hex.push_str(&format!("{b:02x}"));
    }

    Ok(ForeignImportReport {
        vendor,
        dry_run,
        trust_rank: TrustRank::UntrustedExternal,
        transpiler: TranspilerLockTuple {
            upstream_source_digest: format!("sha256:{hex}"),
            transpiler_rule_version: format!("srx-import-{}-v1", vendor.as_str()),
            resolved_capabilities_jcs_sha256: format!("sha256:{hex}"),
        },
        imported_clean_count,
        needs_secret_slot_count,
        quarantined_shell_hook_count,
        unsupported_count,
        items,
    })
}

/// Pinned repository plugin declaration inside `.srx/plugins.toml` (`v0.2.0`, `TrustedRepoHead`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoPluginPin {
    pub id: String,
    pub digest: String,
    pub source: String,
    #[serde(default)]
    pub optional: bool,
}

/// Parsed `.srx/plugins.toml` file (bans `PlainFolder`/`path:` and repo-level `taps`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoPluginsConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub plugins: Vec<RepoPluginPin>,
}

/// Parses and validates repository `.srx/plugins.toml` under `ADR-0015` rules.
pub fn parse_repo_plugins_toml(raw: &str) -> Result<RepoPluginsConfig, McpError> {
    if raw.len() > MAX_PLUGIN_MANIFEST_BYTES {
        return Err(deny("repo plugins.toml exceeds maximum size"));
    }
    if raw.chars().any(is_bidi_or_invisible_control) {
        return Err(deny(
            "repo plugins.toml contains forbidden control characters",
        ));
    }
    let table: toml::Value =
        toml::from_str(raw).map_err(|e| deny(format!("invalid repo plugins.toml syntax: {e}")))?;
    if let Some(root) = table.as_table()
        && (root.contains_key("taps") || root.contains_key("tap"))
    {
        return Err(deny(
            "repo plugins.toml cannot override taps (ConfigWeakenDenied)",
        ));
    }
    let cfg: RepoPluginsConfig =
        toml::from_str(raw).map_err(|e| deny(format!("invalid repo plugins.toml schema: {e}")))?;
    if cfg.schema_version != PLUGIN_MANIFEST_SCHEMA_VERSION {
        return Err(deny(format!(
            "unsupported repo plugins.toml schema_version {}",
            cfg.schema_version
        )));
    }
    let mut seen = BTreeSet::new();
    for pin in &cfg.plugins {
        validate_plugin_id(&pin.id, false)?;
        if !seen.insert(pin.id.clone()) {
            return Err(deny(format!(
                "duplicate plugin id '{}' in repo plugins.toml",
                pin.id
            )));
        }
        let lower_src = pin.source.to_ascii_lowercase();
        if lower_src.starts_with("path:") || lower_src.starts_with("plainfolder:") {
            return Err(deny(format!(
                "repo plugins.toml forbids unhashed local source for '{}'",
                pin.id
            )));
        }
        if !pin.digest.starts_with("blake3:") && !pin.digest.starts_with("sha256:") {
            return Err(deny(format!(
                "repo plugins.toml requires algorithm-prefixed digest for '{}'",
                pin.id
            )));
        }
    }
    Ok(cfg)
}

/// Builds a canonical [`PluginLockEntry`] from a verified manifest and regular-file Merkle root.
pub fn build_plugin_lock_entry(
    parsed: &ParsedPluginManifest,
    bundle_merkle_blake3: &str,
) -> Result<PluginLockEntry, McpError> {
    if !bundle_merkle_blake3.starts_with("blake3:")
        || bundle_merkle_blake3.len() > 256
        || has_unsafe_str(bundle_merkle_blake3)
    {
        return Err(deny(
            "bundle_merkle_blake3 must be a clean blake3:-prefixed digest",
        ));
    }
    let entry = PluginLockEntry {
        id: parsed.manifest.id.clone(),
        version: parsed.manifest.version.clone(),
        manifest_jcs_sha256: parsed.manifest_jcs_sha256.clone(),
        bundle_merkle_blake3: bundle_merkle_blake3.to_owned(),
        spdx_license: parsed.manifest.spdx_license.clone(),
        origin_ecosystem: None,
        wasm_portable_blake3: None,
        transpiler_tuple: None,
        witness_first_seen_ns: None,
    };
    let mut single = BTreeMap::new();
    single.insert(entry.id.clone(), entry.clone());
    validate_plugins_lock(&PluginLockfile {
        schema_version: PLUGIN_MANIFEST_SCHEMA_VERSION,
        plugins: single,
    })?;
    Ok(entry)
}

/// Validates a [`PluginLockfile`] (`schema_version = 1`, key alignment, digests, zero `.cwasm`).
pub fn validate_plugins_lock(lock: &PluginLockfile) -> Result<(), McpError> {
    if lock.schema_version != PLUGIN_MANIFEST_SCHEMA_VERSION {
        return Err(deny(format!(
            "unsupported plugins.lock schema_version {}",
            lock.schema_version
        )));
    }
    if lock.plugins.len() > 512 {
        return Err(deny("plugins.lock exceeds 512 entries"));
    }
    for (key, entry) in &lock.plugins {
        if key != &entry.id {
            return Err(deny(format!(
                "plugins.lock key '{key}' does not match entry id '{}'",
                entry.id
            )));
        }
        validate_plugin_id(&entry.id, true)?;
        if entry.version.trim().is_empty()
            || entry.version.len() > 64
            || has_unsafe_str(&entry.version)
            || entry.spdx_license.trim().is_empty()
            || entry.spdx_license.len() > 128
            || has_unsafe_str(&entry.spdx_license)
        {
            return Err(deny(format!(
                "plugins.lock entry '{}' has invalid version or spdx_license",
                entry.id
            )));
        }
        if !entry.manifest_jcs_sha256.starts_with("sha256:")
            || entry.manifest_jcs_sha256.len() > 256
            || has_unsafe_str(&entry.manifest_jcs_sha256)
            || !entry.bundle_merkle_blake3.starts_with("blake3:")
            || entry.bundle_merkle_blake3.len() > 256
            || has_unsafe_str(&entry.bundle_merkle_blake3)
        {
            return Err(deny(format!(
                "plugins.lock entry '{}' requires clean sha256:/blake3: digests",
                entry.id
            )));
        }
        if let Some(wasm_digest) = entry.wasm_portable_blake3.as_deref()
            && (!wasm_digest.starts_with("blake3:")
                || wasm_digest.len() > 256
                || has_unsafe_str(wasm_digest)
                || wasm_digest.to_ascii_lowercase().contains(".cwasm"))
        {
            return Err(deny(format!(
                "plugins.lock entry '{}' has invalid wasm_portable_blake3 digest",
                entry.id
            )));
        }
        if let Some(eco) = entry.origin_ecosystem.as_deref()
            && (eco.trim().is_empty() || eco.len() > 64 || has_unsafe_str(eco))
        {
            return Err(deny(format!(
                "plugins.lock entry '{}' has invalid origin_ecosystem",
                entry.id
            )));
        }
        if let Some(tuple) = &entry.transpiler_tuple
            && (tuple.upstream_source_digest.trim().is_empty()
                || tuple.upstream_source_digest.len() > 256
                || has_unsafe_str(&tuple.upstream_source_digest)
                || tuple.transpiler_rule_version.trim().is_empty()
                || tuple.transpiler_rule_version.len() > 256
                || has_unsafe_str(&tuple.transpiler_rule_version)
                || tuple.resolved_capabilities_jcs_sha256.trim().is_empty()
                || tuple.resolved_capabilities_jcs_sha256.len() > 256
                || has_unsafe_str(&tuple.resolved_capabilities_jcs_sha256))
        {
            return Err(deny(format!(
                "plugins.lock entry '{}' has invalid transpiler_tuple",
                entry.id
            )));
        }
    }
    Ok(())
}

/// Parses and validates a canonical `plugins.lock` TOML document (no floats or datetimes).
pub fn parse_plugins_lock(raw: &str) -> Result<PluginLockfile, McpError> {
    if raw.len() > MAX_PLUGIN_MANIFEST_BYTES {
        return Err(deny("plugins.lock exceeds 256 KiB cap"));
    }
    if has_unsafe_str_multiline(raw) {
        return Err(deny("plugins.lock contains control or Bidi characters"));
    }
    let toml_val: toml::Value =
        toml::from_str(raw).map_err(|e| deny(format!("invalid plugins.lock: {e}")))?;
    let json_val = toml_to_json_no_floats_or_dates(&toml_val, 0)?;
    let lock: PluginLockfile = serde_json::from_value(json_val)
        .map_err(|e| deny(format!("plugins.lock schema error: {e}")))?;
    validate_plugins_lock(&lock)?;
    Ok(lock)
}

/// Validates and serializes a canonical `plugins.lock` TOML document.
pub fn serialize_plugins_lock(lock: &PluginLockfile) -> Result<String, McpError> {
    validate_plugins_lock(lock)?;
    toml::to_string_pretty(lock).map_err(|e| deny(format!("failed to serialize plugins.lock: {e}")))
}

/// Maximum raw theme token file size (`256 KiB`, `INV-SURF-02`).
pub const MAX_THEME_FILE_BYTES: usize = 256 * 1024;
/// Minimum WCAG 2.1 AA contrast ratio for normal text in plugin themes.
pub const MIN_THEME_WCAG_CONTRAST_RATIO: f64 = 4.5;
/// Maximum JSON/TOML nesting depth allowed inside a plugin theme file.
const MAX_THEME_DOC_DEPTH: usize = 16;
/// Immutable `SafetyCapsuleLock` token and table keys forbidden in third-party themes (`INV-SURF-02`).
pub const SAFETY_CAPSULE_LOCKED_KEYS: &[&str] = &[
    "safety_capsule",
    "safety_capsules",
    "safety_locked",
    "modal_scrim_min_alpha",
    "outer_halo_px",
    "outer_halo",
    "cedar_bg",
    "cedar_fg",
    "cedar_border",
    "cedar_non_reversible",
    "cedar_deny",
    "cedar_allow",
    "tainted_bg",
    "tainted_fg",
    "tainted_border",
    "tier1_bg",
    "tier1_fg",
    "tier1_border",
    "tier2_bg",
    "tier2_fg",
    "tier2_border",
    "tier3_bg",
    "tier3_fg",
    "tier3_border",
    "egress_bg",
    "egress_fg",
    "egress_border",
    "breaker_bg",
    "breaker_fg",
    "breaker_border",
];

fn parse_hex_rgb(hex: &str) -> Result<(u8, u8, u8), McpError> {
    let b = hex.as_bytes();
    if b.len() != 7 || b[0] != b'#' || !b[1..].iter().all(u8::is_ascii_hexdigit) {
        return Err(deny(format!(
            "theme color '{hex}' must use strict #RRGGBB hex format"
        )));
    }
    let parse_byte = |slice: &str| {
        u8::from_str_radix(slice, 16)
            .map_err(|_| deny(format!("theme color '{hex}' contains invalid hex digit")))
    };
    Ok((
        parse_byte(&hex[1..3])?,
        parse_byte(&hex[3..5])?,
        parse_byte(&hex[5..7])?,
    ))
}

fn srgb_channel_luminance(channel: u8) -> f64 {
    let c = f64::from(channel) / 255.0;
    if c <= 0.04045 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

/// Computes WCAG 2.1 relative contrast ratio between two `#RRGGBB` colors.
pub fn wcag_contrast_ratio_hex(fg_hex: &str, bg_hex: &str) -> Result<f64, McpError> {
    let (fr, fg, fb) = parse_hex_rgb(fg_hex)?;
    let (br, bg, bb) = parse_hex_rgb(bg_hex)?;
    let l1 = 0.2126 * srgb_channel_luminance(fr)
        + 0.7152 * srgb_channel_luminance(fg)
        + 0.0722 * srgb_channel_luminance(fb);
    let l2 = 0.2126 * srgb_channel_luminance(br)
        + 0.7152 * srgb_channel_luminance(bg)
        + 0.0722 * srgb_channel_luminance(bb);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    Ok((hi + 0.05) / (lo + 0.05))
}

fn toml_theme_value_to_json(val: toml::Value, depth: usize) -> Result<Value, McpError> {
    if depth > MAX_THEME_DOC_DEPTH {
        return Err(deny("theme file nesting exceeds maximum depth (16)"));
    }
    match val {
        toml::Value::String(s) => Ok(Value::String(s)),
        toml::Value::Integer(n) => Ok(Value::Number(serde_json::Number::from(n))),
        toml::Value::Float(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .ok_or_else(|| deny("theme TOML file must not contain non-finite float values")),
        toml::Value::Boolean(b) => Ok(Value::Bool(b)),
        toml::Value::Datetime(_) => Err(deny("theme TOML file must not contain datetime values")),
        toml::Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(toml_theme_value_to_json(item, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        toml::Value::Table(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(k, toml_theme_value_to_json(v, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
    }
}

fn walk_theme_value(
    value: &Value,
    depth: usize,
    pair_count: &mut usize,
    min_ratio: &mut f64,
) -> Result<(), McpError> {
    if depth > MAX_THEME_DOC_DEPTH {
        return Err(deny("theme file nesting exceeds maximum depth (16)"));
    }
    const FG_KEYS: &[&str] = &["fg", "foreground", "text", "text_primary", "fg_primary"];
    const BG_KEYS: &[&str] = &["bg", "background", "canvas", "surface_bg", "bg_canvas"];
    match value {
        Value::String(s) => {
            if has_unsafe_str(s) {
                return Err(deny(
                    "theme file contains unsafe BiDi or control characters",
                ));
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                walk_theme_value(item, depth + 1, pair_count, min_ratio)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            let mut fgs = Vec::new();
            let mut bgs = Vec::new();
            for (k, v) in map {
                if has_unsafe_str(k) {
                    return Err(deny("theme key contains unsafe BiDi or control characters"));
                }
                let lower = k.to_ascii_lowercase();
                if lower.starts_with("safety_capsule")
                    || SAFETY_CAPSULE_LOCKED_KEYS.contains(&lower.as_str())
                {
                    return Err(deny(format!(
                        "theme key '{k}' violates INV-SURF-02: SafetyCapsuleLock tokens cannot be overridden"
                    )));
                }
                if let Value::String(s) = v {
                    if FG_KEYS.contains(&lower.as_str()) {
                        fgs.push(s.as_str());
                    }
                    if BG_KEYS.contains(&lower.as_str()) {
                        bgs.push(s.as_str());
                    }
                }
                walk_theme_value(v, depth + 1, pair_count, min_ratio)?;
            }
            if !fgs.is_empty() && !bgs.is_empty() {
                for fg in &fgs {
                    for bg in &bgs {
                        let ratio = wcag_contrast_ratio_hex(fg, bg)?;
                        *pair_count += 1;
                        if ratio < *min_ratio {
                            *min_ratio = ratio;
                        }
                    }
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validates a theme token document (`.toml`/`.json`) against `SafetyCapsuleLock` (`INV-SURF-02`)
/// and WCAG 2.1 `>= 4.5:1` contrast, returning the lowest measured contrast ratio.
pub fn validate_theme_token_document(file_name: &str, raw: &str) -> Result<f64, McpError> {
    if raw.len() > MAX_THEME_FILE_BYTES {
        return Err(deny(format!(
            "theme file '{file_name}' exceeds {MAX_THEME_FILE_BYTES} bytes"
        )));
    }
    let lower = file_name.to_ascii_lowercase();
    let doc = if lower.ends_with(".toml") {
        let parsed: toml::Value = toml::from_str(raw)
            .map_err(|e| deny(format!("invalid TOML in theme file '{file_name}': {e}")))?;
        toml_theme_value_to_json(parsed, 0)?
    } else if lower.ends_with(".json") {
        serde_json::from_str::<Value>(raw)
            .map_err(|e| deny(format!("invalid JSON in theme file '{file_name}': {e}")))?
    } else {
        return Err(deny(format!(
            "theme plugin file '{file_name}' must be .toml or .json"
        )));
    };
    let mut pair_count = 0usize;
    let mut min_ratio = f64::INFINITY;
    walk_theme_value(&doc, 0, &mut pair_count, &mut min_ratio)?;
    if pair_count == 0 {
        return Err(deny(format!(
            "theme file '{file_name}' must declare at least one foreground/background #RRGGBB pair"
        )));
    }
    if min_ratio < MIN_THEME_WCAG_CONTRAST_RATIO {
        return Err(deny(format!(
            "theme contrast ratio {min_ratio:.2}:1 is below WCAG 4.5:1 minimum in '{file_name}'"
        )));
    }
    Ok(min_ratio)
}

fn validate_safe_bundle_rel_path(rel: &str) -> Result<(), McpError> {
    if rel.is_empty()
        || rel.len() > MAX_MANIFEST_PATH_BYTES
        || rel.starts_with('/')
        || rel.contains('\\')
        || has_unsafe_str(rel)
    {
        return Err(deny(format!("invalid theme relative path '{rel}'")));
    }
    for seg in rel.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(deny(format!("unsafe segment in theme path '{rel}'")));
        }
    }
    Ok(())
}

fn resolve_confined_bundle_file(
    bundle_root: &Path,
    rel: &str,
    label: &str,
) -> Result<PathBuf, McpError> {
    let root_meta = fs::metadata(bundle_root)
        .map_err(|e| deny(format!("cannot stat bundle root for {label} '{rel}': {e}")))?;
    if !root_meta.is_dir() {
        return Err(deny(format!(
            "bundle root for {label} '{rel}' must be a directory"
        )));
    }
    let segments: Vec<&str> = rel.split('/').collect();
    let mut cursor = bundle_root.to_path_buf();
    for (idx, seg) in segments.iter().enumerate() {
        cursor.push(seg);
        let meta = fs::symlink_metadata(&cursor)
            .map_err(|e| deny(format!("cannot stat {label} '{rel}': {e}")))?;
        let is_last = idx + 1 == segments.len();
        if meta.file_type().is_symlink() {
            return Err(deny(format!(
                "{label} '{rel}' must not traverse or reference symlinks"
            )));
        }
        if is_last {
            if !meta.file_type().is_file() {
                return Err(deny(format!(
                    "{label} '{rel}' must be a regular non-symlink file"
                )));
            }
        } else if !meta.file_type().is_dir() {
            return Err(deny(format!(
                "{label} '{rel}' intermediate component must be a regular directory"
            )));
        }
    }
    Ok(cursor)
}

/// Validates declared `wasm_components` files on disk against symlinks and disguised
/// native or precompiled `.cwasm` binaries (`WASM-01`, `FF-172`).
pub fn validate_wasm_components_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<(), McpError> {
    for rel in &parsed.manifest.wasm_components {
        validate_safe_bundle_rel_path(rel)?;
        if !rel.to_ascii_lowercase().ends_with(".wasm") {
            return Err(deny(format!(
                "wasm component '{rel}' must use portable .wasm extension"
            )));
        }
        let full = resolve_confined_bundle_file(bundle_root, rel, "wasm component")?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(
                crate::customizations::customizations_o_nofollow_flag() | plugin_o_nonblock_flag(),
            );
        }
        let mut file = opts
            .open(&full)
            .map_err(|e| deny(format!("cannot open wasm component '{rel}': {e}")))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| deny(format!("cannot stat opened wasm component '{rel}': {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(deny(format!(
                "wasm component '{rel}' must be a regular non-symlink file"
            )));
        }
        if opened_meta.len() < 8 {
            return Err(deny(format!(
                "wasm component '{rel}' is too short to be a valid portable WebAssembly binary"
            )));
        }
        if opened_meta.len() > MAX_BUNDLE_TOTAL_BYTES {
            return Err(deny(format!(
                "wasm component '{rel}' exceeds {MAX_BUNDLE_TOTAL_BYTES} bytes"
            )));
        }
        let mut header = [0u8; 8];
        file.read_exact(&mut header)
            .map_err(|e| deny(format!("cannot read wasm component '{rel}' header: {e}")))?;
        let is_elf = header[0..4] == *b"\x7fELF";
        let is_macho = matches!(
            &header[0..4],
            [0xFE, 0xED, 0xFA, 0xCE]
                | [0xCE, 0xFA, 0xED, 0xFE]
                | [0xFE, 0xED, 0xFA, 0xCF]
                | [0xCF, 0xFA, 0xED, 0xFE]
                | [0xCA, 0xFE, 0xBA, 0xBE]
                | [0xBE, 0xBA, 0xFE, 0xCA]
        );
        let is_pe = header[0..2] == *b"MZ";
        if is_elf || is_macho || is_pe {
            return Err(deny(format!(
                "wasm component '{rel}' precompiled native or .cwasm binary rejected"
            )));
        }
        let valid_magic = header[0..4] == [0x00, 0x61, 0x73, 0x6D];
        let valid_version =
            header[4..8] == [0x01, 0x00, 0x00, 0x00] || header[4..8] == [0x0D, 0x00, 0x01, 0x00];
        if !valid_magic || !valid_version {
            return Err(deny(format!(
                "wasm component '{rel}' must be a valid portable WebAssembly binary"
            )));
        }
    }
    Ok(())
}

/// Validates a theme plugin bundle's manifest and every declared on-disk token file (`INV-SURF-02`).
pub fn validate_theme_plugin_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<(), McpError> {
    validate_theme_plugin_manifest(parsed)?;
    for rel in &parsed.manifest.themes {
        validate_safe_bundle_rel_path(rel)?;
        let full = resolve_confined_bundle_file(bundle_root, rel, "theme file")?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(
                crate::customizations::customizations_o_nofollow_flag() | plugin_o_nonblock_flag(),
            );
        }
        let file = opts
            .open(&full)
            .map_err(|e| deny(format!("cannot open theme file '{rel}': {e}")))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| deny(format!("cannot stat opened theme file '{rel}': {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(deny(format!(
                "theme file '{rel}' must be a regular non-symlink file"
            )));
        }
        if opened_meta.len() > MAX_THEME_FILE_BYTES as u64 {
            return Err(deny(format!(
                "theme file '{rel}' exceeds {MAX_THEME_FILE_BYTES} bytes"
            )));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(opened_meta.len()).unwrap_or(0));
        file.take((MAX_THEME_FILE_BYTES as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| deny(format!("cannot read theme file '{rel}': {e}")))?;
        if bytes.len() > MAX_THEME_FILE_BYTES {
            return Err(deny(format!(
                "theme file '{rel}' exceeds {MAX_THEME_FILE_BYTES} bytes"
            )));
        }
        let raw = String::from_utf8(bytes)
            .map_err(|e| deny(format!("theme file '{rel}' is not valid UTF-8: {e}")))?;
        validate_theme_token_document(rel, &raw)?;
    }
    Ok(())
}

/// Enforces the `INV-SURF-02` passive theme-plugin data wall (`FF-169`).
///
/// Theme plugins may ship passive `.toml`/`.json` token files only — zero code, hooks, MCP, or UI slots.
pub fn validate_theme_plugin_manifest(parsed: &ParsedPluginManifest) -> Result<(), McpError> {
    let m = &parsed.manifest;
    if m.themes.is_empty() {
        return Err(deny("theme plugin must declare at least one theme file"));
    }
    if !m.hooks.is_empty()
        || !m.mcp_servers.is_empty()
        || !m.wasm_components.is_empty()
        || !m.subagents.is_empty()
        || !m.rules.is_empty()
        || !m.skills.is_empty()
        || !m.languages.is_empty()
        || !m.ui_slots.is_empty()
    {
        return Err(deny(
            "theme plugin violates INV-SURF-02: passive theme tokens cannot declare code, hooks, MCP servers, or UI slots",
        ));
    }
    for theme in &m.themes {
        let lower = theme.to_ascii_lowercase();
        if !lower.ends_with(".toml") && !lower.ends_with(".json") {
            return Err(deny(format!(
                "theme plugin file '{theme}' must be .toml or .json"
            )));
        }
    }
    Ok(())
}

/// Rejects repo-scoped activation of theme plugins (`INV-SURF-02`, `FF-169`).
pub fn repo_plugin_forbids_theme_activation(parsed: &ParsedPluginManifest) -> Result<(), McpError> {
    if !parsed.manifest.themes.is_empty() {
        return Err(deny(
            "INV-SURF-02: repo-scoped plugin cannot activate themes; install to UserGlobal instead",
        ));
    }
    Ok(())
}

/// Builds hardened `git fetch` arguments disabling fsmonitor, hooks, and LFS filters (`ADR-0015`).
pub fn safe_git_fetch_args(url: &str, commit_oid: &str) -> Result<Vec<String>, McpError> {
    if !url.starts_with("https://")
        || url.len() > 2048
        || url.starts_with('-')
        || has_unsafe_str(url)
        || url.chars().any(char::is_whitespace)
    {
        return Err(deny(
            "pinned git fetch URL must be a clean HTTPS URL without whitespace",
        ));
    }
    let valid_len = commit_oid.len() == 40 || commit_oid.len() == 64;
    if !valid_len
        || !commit_oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(deny(
            "pinned git fetch requires a 40- or 64-char lowercase hex commit OID",
        ));
    }
    Ok(vec![
        "-c".to_owned(),
        "core.fsmonitor=false".to_owned(),
        "-c".to_owned(),
        "core.hooksPath=/dev/null".to_owned(),
        "-c".to_owned(),
        "filter.lfs.smudge=".to_owned(),
        "-c".to_owned(),
        "filter.lfs.process=".to_owned(),
        "-c".to_owned(),
        "filter.lfs.required=false".to_owned(),
        "fetch".to_owned(),
        "--no-tags".to_owned(),
        "--depth=1".to_owned(),
        "--".to_owned(),
        url.to_owned(),
        commit_oid.to_owned(),
    ])
}

/// Hard maximum byte length for a digest-pinned OCI plugin reference (`FF-172`).
pub const MAX_OCI_REF_BYTES: usize = 512;

/// Strictly validated, digest-pinned `oci://<registry>/<repository>@sha256:<hex>` reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OciPluginRef {
    pub registry: String,
    pub repository: String,
    pub digest_sha256: String,
}

impl OciPluginRef {
    /// Formats the canonical digest-pinned `oci://` URI.
    pub fn canonical_uri(&self) -> String {
        format!(
            "oci://{}/{}@sha256:{}",
            self.registry, self.repository, self.digest_sha256
        )
    }
}

fn validate_oci_registry(registry: &str) -> Result<(), McpError> {
    if registry.is_empty() || registry.len() > 253 {
        return Err(deny("OCI registry host must be 1..=253 bytes"));
    }
    if registry.contains('@') {
        return Err(deny("OCI registry cannot include userinfo"));
    }
    let (host, port_opt) = match registry.split_once(':') {
        Some((h, port_str)) => {
            if port_str.contains(':')
                || port_str.is_empty()
                || port_str.starts_with('0')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(deny("OCI registry port is invalid"));
            }
            let port = port_str
                .parse::<u16>()
                .map_err(|_| deny("OCI registry port out of range"))?;
            if port == 0 {
                return Err(deny("OCI registry port must be >= 1"));
            }
            (h, Some(port))
        }
        None => (registry, None),
    };
    let _ = port_opt;
    if host.is_empty() || host.starts_with('.') || host.ends_with('.') {
        return Err(deny("OCI registry host is invalid"));
    }
    if host != "localhost" && !host.contains('.') {
        return Err(deny(
            "OCI registry host must be a qualified domain name or localhost",
        ));
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(deny(format!("invalid OCI registry host label '{label}'")));
        }
    }
    Ok(())
}

fn validate_oci_repository(repository: &str) -> Result<(), McpError> {
    if repository.is_empty() || repository.contains(':') {
        return Err(deny(
            "OCI repository must be non-empty and must not contain mutable tags",
        ));
    }
    let segments: Vec<&str> = repository.split('/').collect();
    if segments.is_empty() || segments.len() > 8 {
        return Err(deny("OCI repository must have 1..=8 path segments"));
    }
    for seg in segments {
        if seg.is_empty()
            || seg.len() > 128
            || seg == "."
            || seg == ".."
            || seg.starts_with(['.', '-', '_'])
            || seg.ends_with(['.', '-', '_'])
            || !seg.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            })
        {
            return Err(deny(format!("invalid OCI repository segment '{seg}'")));
        }
    }
    Ok(())
}

/// Parses and validates a strict digest-pinned `oci://<registry>/<repository>@sha256:<64hex>` URI.
///
/// Mutable tags (`:latest`), non-`oci://` schemes, uppercase hex, traversal segments, and
/// invisible/control characters are rejected.
pub fn parse_oci_plugin_ref(raw: &str) -> Result<OciPluginRef, McpError> {
    if raw.is_empty() || raw.len() > MAX_OCI_REF_BYTES {
        return Err(deny("OCI plugin reference must be 1..=512 bytes"));
    }
    if raw
        .chars()
        .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(deny(
            "OCI plugin reference contains whitespace, control, or invisible characters",
        ));
    }
    let Some(without_scheme) = raw.strip_prefix("oci://") else {
        return Err(deny("OCI plugin reference must use the oci:// scheme"));
    };
    let Some((target, digest)) = without_scheme.split_once("@sha256:") else {
        return Err(deny(
            "OCI plugin reference must be pinned with @sha256:<64 lowercase hex>",
        ));
    };
    if target.contains('@') || digest.contains('@') {
        return Err(deny("OCI plugin reference cannot contain multiple '@'"));
    }
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(deny(
            "OCI plugin digest must be 64 lowercase hexadecimal characters",
        ));
    }
    let Some((registry, repository)) = target.split_once('/') else {
        return Err(deny(
            "OCI plugin reference must include <registry>/<repository>",
        ));
    };
    validate_oci_registry(registry)?;
    validate_oci_repository(repository)?;
    Ok(OciPluginRef {
        registry: registry.to_owned(),
        repository: repository.to_owned(),
        digest_sha256: digest.to_owned(),
    })
}

/// Hard maximum archive expansion ratio (`100:1`, `FF-164`, `design/plugins.md` §8).
pub const MAX_ARCHIVE_COMPRESSION_RATIO: u64 = 100;
/// Hard maximum byte size of a plugin LSP profile TOML file (`64 KiB`).
pub const MAX_LSP_PROFILE_BYTES: usize = 64 * 1024;
/// Maximum size of one declarative `.scm` or `.sublime-syntax` overlay (`256 KiB`).
pub const MAX_LANGUAGE_QUERY_BYTES: usize = 256 * 1024;
/// Hard maximum argument entries inside a plugin LSP profile.
pub const MAX_LSP_ARGS: usize = 32;
/// Hard maximum byte length of a single argument inside a plugin LSP profile.
pub const MAX_LSP_ARG_BYTES: usize = 256;
/// Hard maximum stdio RSS ceiling for a plugin LSP process (`128 MiB`).
pub const MAX_LSP_STDIO_RSS_BYTES: u64 = 128 * 1024 * 1024;

const FORBIDDEN_LSP_WRAPPERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
    "npx",
    "uvx",
    "bunx",
    "pnpx",
    "dlx",
];

fn has_disguised_binary_header(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(b"\0asm")
        || bytes.starts_with(b"MZ")
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCE])
        || bytes.starts_with(&[0xFE, 0xED, 0xFA, 0xCF])
        || bytes.starts_with(&[0xCE, 0xFA, 0xED, 0xFE])
        || bytes.starts_with(&[0xCF, 0xFA, 0xED, 0xFE])
}

fn validate_scm_query_delimiters(rel: &str, raw: &str) -> Result<(), McpError> {
    let mut depth: i64 = 0;
    let mut in_string = false;
    let mut in_comment = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if in_comment {
            if ch == '\n' {
                in_comment = false;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            ';' => in_comment = true,
            '"' => in_string = true,
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(deny(format!(
                        "NG-7 violation: unbalanced closing ')' in language query '{rel}'"
                    )));
                }
            }
            _ => {}
        }
    }
    if in_string {
        return Err(deny(format!(
            "NG-7 violation: unterminated string literal in language query '{rel}'"
        )));
    }
    if depth != 0 {
        return Err(deny(format!(
            "NG-7 violation: unbalanced parentheses in language query '{rel}'"
        )));
    }
    Ok(())
}

/// Verified counts of declarative contribution files in a plugin bundle (`ADR-0015`, `FF-167`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeclarativePluginAssetsSummary {
    pub skills: usize,
    pub inline_skill_stubs: usize,
    pub rules: usize,
    pub subagents: usize,
    pub hooks: usize,
    pub mcp_servers: usize,
    pub ui_slots: usize,
}

fn read_confined_utf8_bundle_file(
    bundle_root: &Path,
    rel: &str,
    label: &str,
    cap: usize,
) -> Result<String, McpError> {
    validate_safe_bundle_rel_path(rel)?;
    let full = resolve_confined_bundle_file(bundle_root, rel, label)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(
            crate::customizations::customizations_o_nofollow_flag() | plugin_o_nonblock_flag(),
        );
    }
    let file = opts
        .open(&full)
        .map_err(|e| deny(format!("cannot open {label} '{rel}': {e}")))?;
    let opened_meta = file
        .metadata()
        .map_err(|e| deny(format!("cannot stat opened {label} '{rel}': {e}")))?;
    if !opened_meta.file_type().is_file() {
        return Err(deny(format!(
            "{label} '{rel}' must be a regular non-symlink file"
        )));
    }
    if opened_meta.len() > cap as u64 {
        return Err(deny(format!("{label} '{rel}' exceeds {cap} bytes")));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(opened_meta.len()).unwrap_or(0));
    file.take((cap as u64) + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| deny(format!("cannot read {label} '{rel}': {e}")))?;
    if bytes.len() > cap {
        return Err(deny(format!("{label} '{rel}' exceeds {cap} bytes")));
    }
    if has_disguised_binary_header(&bytes) {
        return Err(deny(format!(
            "disguised binary payload rejected in {label} '{rel}'"
        )));
    }
    let raw =
        String::from_utf8(bytes).map_err(|e| deny(format!("{label} '{rel}' is not UTF-8: {e}")))?;
    if raw.contains('\0') || raw.chars().any(is_bidi_or_invisible_control) {
        return Err(deny(format!(
            "{label} '{rel}' contains forbidden NUL, control, or invisible characters"
        )));
    }
    if raw.trim().is_empty() {
        return Err(deny(format!("{label} '{rel}' must not be empty")));
    }
    if matches!(
        LinearSecretMatcher::default().scan(raw.as_bytes()),
        ScrubStatus::SecretFound { .. }
    ) {
        return Err(deny(format!(
            "K-INV-12: secret detected in {label} '{rel}'"
        )));
    }
    Ok(raw)
}

fn check_unpinned_launcher_or_env(
    val: &Value,
    label: &str,
    rel: &str,
    forbid_shell_c: bool,
) -> Result<(), McpError> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            let first = trimmed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(first.as_str(), "npx" | "uvx" | "bunx" | "pnpx") {
                return Err(deny(format!(
                    "{label} '{rel}' forbids unpinned dynamic package runner '{first}'"
                )));
            }
            if forbid_shell_c {
                let lower = trimmed.to_ascii_lowercase();
                if lower.starts_with("sh -c")
                    || lower.starts_with("bash -c")
                    || lower.starts_with("/bin/sh -c")
                    || lower.starts_with("/bin/bash -c")
                {
                    return Err(deny(format!(
                        "{label} '{rel}' forbids inline shell wrapper '{trimmed}'"
                    )));
                }
            }
            if s.contains("${") && !s.contains("srx_secret_slot:") {
                return Err(deny(format!(
                    "{label} '{rel}' forbids raw environment interpolation; use srx_secret_slot:"
                )));
            }
        }
        Value::Array(items) => {
            for item in items {
                check_unpinned_launcher_or_env(item, label, rel, forbid_shell_c)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_unpinned_launcher_or_env(v, label, rel, forbid_shell_c)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_structured_asset_value(rel: &str, label: &str, raw: &str) -> Result<Value, McpError> {
    let lower = rel.to_ascii_lowercase();
    if lower.ends_with(".toml") {
        let tv: toml::Value =
            toml::from_str(raw).map_err(|e| deny(format!("invalid {label} TOML '{rel}': {e}")))?;
        toml_to_json_no_floats_or_dates(&tv, 0)
    } else {
        serde_json::from_str(raw).map_err(|e| deny(format!("invalid {label} JSON '{rel}': {e}")))
    }
}

/// Validates all six declarative plugin asset categories (`skills`, `rules`, `subagents`,
/// `hooks`, `mcp_servers`, `ui_slots`) on disk (`ADR-0015`, `FF-167`, `FF-169`, `K-INV-12`).
pub fn validate_declarative_plugin_assets_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<DeclarativePluginAssetsSummary, McpError> {
    let mut summary = DeclarativePluginAssetsSummary::default();

    for rel in &parsed.manifest.skills {
        if !rel.to_ascii_lowercase().ends_with(".md") {
            return Err(deny(format!("skill file '{rel}' must end with .md")));
        }
        let raw = read_confined_utf8_bundle_file(
            bundle_root,
            rel,
            "skill file",
            crate::skill::MAX_SKILL_DOC_BYTES,
        )?;
        let fm = crate::skill::parse_plugin_skill_frontmatter(&raw)
            .map_err(|e| deny(format!("invalid plugin skill '{rel}': {e}")))?;
        summary.skills += 1;
        if !fm.manual_only {
            summary.inline_skill_stubs += 1;
            if summary.inline_skill_stubs > crate::skill::MAX_ZONE0_SKILL_STUBS {
                return Err(deny(format!(
                    "plugin exceeds Zone 0 inline skill stub cap ({})",
                    crate::skill::MAX_ZONE0_SKILL_STUBS
                )));
            }
        }
    }

    for (entries, label, is_rule) in [
        (&parsed.manifest.rules, "rule file", true),
        (&parsed.manifest.subagents, "subagent file", false),
    ] {
        for rel in entries {
            let lower = rel.to_ascii_lowercase();
            if !(lower.ends_with(".md") || lower.ends_with(".toml")) {
                return Err(deny(format!("{label} '{rel}' must be .md or .toml")));
            }
            let raw = read_confined_utf8_bundle_file(
                bundle_root,
                rel,
                label,
                crate::skill::MAX_SKILL_DOC_BYTES,
            )?;
            if lower.ends_with(".toml") {
                let tv: toml::Value = toml::from_str(&raw)
                    .map_err(|e| deny(format!("invalid {label} TOML '{rel}': {e}")))?;
                let _ = toml_to_json_no_floats_or_dates(&tv, 0)?;
            }
            if is_rule {
                summary.rules += 1;
            } else {
                summary.subagents += 1;
            }
        }
    }

    for rel in &parsed.manifest.hooks {
        let lower = rel.to_ascii_lowercase();
        if !(lower.ends_with(".toml") || lower.ends_with(".json")) {
            return Err(deny(format!(
                "hook file '{rel}' must be declarative .toml or .json"
            )));
        }
        let raw =
            read_confined_utf8_bundle_file(bundle_root, rel, "hook file", MAX_LSP_PROFILE_BYTES)?;
        let val = parse_structured_asset_value(rel, "hook file", &raw)?;
        check_unpinned_launcher_or_env(&val, "hook file", rel, true)?;
        summary.hooks += 1;
    }

    for rel in &parsed.manifest.mcp_servers {
        let lower = rel.to_ascii_lowercase();
        if !(lower.ends_with(".toml") || lower.ends_with(".json")) {
            return Err(deny(format!(
                "mcp server file '{rel}' must be .toml or .json"
            )));
        }
        let raw = read_confined_utf8_bundle_file(
            bundle_root,
            rel,
            "mcp server file",
            MAX_LSP_PROFILE_BYTES,
        )?;
        let val = parse_structured_asset_value(rel, "mcp server file", &raw)?;
        check_unpinned_launcher_or_env(&val, "mcp server file", rel, false)?;
        summary.mcp_servers += 1;
    }

    for rel in &parsed.manifest.ui_slots {
        let lower = rel.to_ascii_lowercase();
        if !(lower.ends_with(".json") || lower.ends_with(".toml")) {
            return Err(deny(format!("ui slot file '{rel}' must be .json or .toml")));
        }
        let raw = read_confined_utf8_bundle_file(
            bundle_root,
            rel,
            "ui slot file",
            MAX_LSP_PROFILE_BYTES,
        )?;
        let val = parse_structured_asset_value(rel, "ui slot file", &raw)?;
        let tree: srx_proto::UiSlotTree = serde_json::from_value(val)
            .map_err(|e| deny(format!("invalid UiSlotTree '{rel}': {e}")))?;
        if tree.schema_version != 1 {
            return Err(deny(format!(
                "ui slot '{rel}' schema_version must be 1, got {}",
                tree.schema_version
            )));
        }
        if tree.plugin_id != parsed.manifest.id {
            return Err(deny(format!(
                "ui slot '{rel}' plugin_id '{}' does not match manifest id '{}'",
                tree.plugin_id, parsed.manifest.id
            )));
        }
        if tree.slot_id.trim().is_empty() || tree.slot_id.len() > 64 {
            return Err(deny(format!(
                "ui slot '{rel}' slot_id must be 1..=64 bytes"
            )));
        }
        if tree.title.trim().is_empty() || tree.title.len() > 128 {
            return Err(deny(format!("ui slot '{rel}' title must be 1..=128 bytes")));
        }
        if tree.nodes.is_empty() || tree.nodes.len() > 64 {
            return Err(deny(format!("ui slot '{rel}' must contain 1..=64 nodes")));
        }
        summary.ui_slots += 1;
    }

    Ok(summary)
}

/// Validates a declarative language plugin bundle on disk (`NG-7`).
///
/// Opens every `.scm`, `.sublime-syntax`, and `.toml` LSP profile with `O_NOFOLLOW | O_NONBLOCK`,
/// rejects disguised binary payloads, NUL/BiDi characters, empty files, and unbalanced `.scm`
/// query delimiters, and returns parsed [`PluginLspProfile`] entries.
pub fn validate_language_plugin_bundle(
    bundle_root: &Path,
    parsed: &ParsedPluginManifest,
) -> Result<Vec<PluginLspProfile>, McpError> {
    validate_language_plugin_manifest(parsed)?;
    let mut profiles = Vec::new();
    for rel in &parsed.manifest.languages {
        validate_safe_bundle_rel_path(rel)?;
        let full = resolve_confined_bundle_file(bundle_root, rel, "language file")?;
        let lower = rel.to_ascii_lowercase();
        let is_toml = lower.ends_with(".toml");
        let is_scm = lower.ends_with(".scm");
        let cap = if is_toml {
            MAX_LSP_PROFILE_BYTES
        } else {
            MAX_LANGUAGE_QUERY_BYTES
        };

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.custom_flags(
                crate::customizations::customizations_o_nofollow_flag() | plugin_o_nonblock_flag(),
            );
        }
        let file = opts
            .open(&full)
            .map_err(|e| deny(format!("cannot open language file '{rel}': {e}")))?;
        let opened_meta = file
            .metadata()
            .map_err(|e| deny(format!("cannot stat opened language file '{rel}': {e}")))?;
        if !opened_meta.file_type().is_file() {
            return Err(deny(format!(
                "language file '{rel}' must be a regular non-symlink file"
            )));
        }
        if opened_meta.len() > cap as u64 {
            return Err(deny(format!("language file '{rel}' exceeds {cap} bytes")));
        }
        let mut bytes = Vec::with_capacity(usize::try_from(opened_meta.len()).unwrap_or(0));
        file.take((cap as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| deny(format!("cannot read language file '{rel}': {e}")))?;
        if bytes.len() > cap {
            return Err(deny(format!("language file '{rel}' exceeds {cap} bytes")));
        }
        if has_disguised_binary_header(&bytes) {
            return Err(deny(format!(
                "NG-7 violation: binary payload disguised as language file '{rel}'"
            )));
        }
        let raw = String::from_utf8(bytes)
            .map_err(|e| deny(format!("language file '{rel}' is not valid UTF-8: {e}")))?;
        if raw.contains('\0') || raw.chars().any(is_bidi_or_invisible_control) {
            return Err(deny(format!(
                "language file '{rel}' contains forbidden NUL, control, or invisible characters"
            )));
        }
        if raw.trim().is_empty() {
            return Err(deny(format!("language file '{rel}' must not be empty")));
        }
        if is_toml {
            profiles.push(parse_plugin_lsp_profile(&raw)?);
        } else if is_scm {
            validate_scm_query_delimiters(rel, &raw)?;
        }
    }
    Ok(profiles)
}

/// Validates plugin `languages` contributions against `NG-7` (declarative syntax overlays only).
///
/// Rejects compiled Tree-sitter grammars and executable binaries (`.so`, `.dylib`, `.dll`,
/// `.wasm`, `.cwasm`, `.node`, `.exe`, `.sh`, `.js`, `.py`).
pub fn validate_language_plugin_manifest(parsed: &ParsedPluginManifest) -> Result<(), McpError> {
    for rel in &parsed.manifest.languages {
        let lower = rel.to_ascii_lowercase();
        if !(lower.ends_with(".scm")
            || lower.ends_with(".sublime-syntax")
            || lower.ends_with(".toml"))
        {
            return Err(deny(format!(
                "NG-7 violation: language contribution '{rel}' must be .scm, .sublime-syntax, or .toml"
            )));
        }
    }
    Ok(())
}

/// Operator-approved `SandboxTier` LSP profile shipped inside a declarative language plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginLspProfile {
    pub language_id: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub file_extensions: Vec<String>,
    pub sandbox_tier: String,
    pub max_rss_bytes: u64,
}

/// Parses and validates a declarative plugin LSP profile TOML document.
pub fn parse_plugin_lsp_profile(raw: &str) -> Result<PluginLspProfile, McpError> {
    if raw.len() > MAX_LSP_PROFILE_BYTES {
        return Err(deny("plugin LSP profile exceeds 64 KiB"));
    }
    if raw.chars().any(is_bidi_or_invisible_control) {
        return Err(deny(
            "plugin LSP profile contains forbidden control or invisible characters",
        ));
    }
    let val: toml::Value =
        toml::from_str(raw).map_err(|e| deny(format!("invalid plugin LSP profile TOML: {e}")))?;
    let _ = toml_to_json_no_floats_or_dates(&val, 0)?;
    let profile: PluginLspProfile =
        toml::from_str(raw).map_err(|e| deny(format!("invalid plugin LSP profile schema: {e}")))?;

    if profile.language_id.is_empty()
        || profile.language_id.len() > 64
        || !profile
            .language_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(deny(
            "plugin LSP language_id must be 1..=64 lowercase [a-z0-9_-] bytes",
        ));
    }
    if profile.command.is_empty()
        || profile.command.len() > 256
        || profile
            .command
            .chars()
            .any(|c| c.is_whitespace() || is_bidi_or_invisible_control(c))
    {
        return Err(deny("plugin LSP command is empty, oversized, or unsafe"));
    }
    let base = profile
        .command
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&profile.command)
        .to_ascii_lowercase();
    if FORBIDDEN_LSP_WRAPPERS.contains(&base.as_str()) {
        return Err(deny(format!(
            "plugin LSP command forbids shell or dynamic package wrapper '{base}'"
        )));
    }
    if profile.args.len() > MAX_LSP_ARGS {
        return Err(deny(format!(
            "plugin LSP args count {} exceeds {MAX_LSP_ARGS}",
            profile.args.len()
        )));
    }
    for arg in &profile.args {
        if arg.len() > MAX_LSP_ARG_BYTES || arg.chars().any(is_bidi_or_invisible_control) {
            return Err(deny("plugin LSP arg is oversized or contains unsafe chars"));
        }
    }
    if profile.file_extensions.is_empty() || profile.file_extensions.len() > 32 {
        return Err(deny(
            "plugin LSP file_extensions must contain 1..=32 entries",
        ));
    }
    for ext in &profile.file_extensions {
        if ext.len() < 2
            || ext.len() > 32
            || !ext.starts_with('.')
            || !ext[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(deny(format!("invalid plugin LSP file extension '{ext}'")));
        }
    }
    if profile.sandbox_tier != "Tier2OsSandbox" && profile.sandbox_tier != "Tier1MicroVm" {
        return Err(deny(
            "plugin LSP sandbox_tier must be Tier2OsSandbox or Tier1MicroVm",
        ));
    }
    if profile.max_rss_bytes == 0 || profile.max_rss_bytes > MAX_LSP_STDIO_RSS_BYTES {
        return Err(deny(format!(
            "plugin LSP max_rss_bytes must be in 1..={MAX_LSP_STDIO_RSS_BYTES}"
        )));
    }
    Ok(profile)
}

/// Validates extracted archive size, entry count, directory depth, and `100:1` expansion cap.
pub fn validate_archive_expansion_bounds(
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    entry_count: usize,
    max_depth: usize,
) -> Result<(), McpError> {
    if uncompressed_bytes > MAX_BUNDLE_TOTAL_BYTES {
        return Err(deny(format!(
            "archive uncompressed size {uncompressed_bytes} exceeds {MAX_BUNDLE_TOTAL_BYTES}"
        )));
    }
    if entry_count > MAX_BUNDLE_FILES {
        return Err(deny(format!(
            "archive entry count {entry_count} exceeds {MAX_BUNDLE_FILES}"
        )));
    }
    if max_depth > MAX_BUNDLE_DEPTH {
        return Err(deny(format!(
            "archive nesting depth {max_depth} exceeds {MAX_BUNDLE_DEPTH}"
        )));
    }
    if uncompressed_bytes > 0 {
        if compressed_bytes == 0 {
            return Err(deny(
                "archive reports non-zero uncompressed bytes with zero compressed bytes",
            ));
        }
        let max_allowed = compressed_bytes.saturating_mul(MAX_ARCHIVE_COMPRESSION_RATIO);
        if uncompressed_bytes > max_allowed {
            return Err(deny(format!(
                "archive expansion ratio exceeds {MAX_ARCHIVE_COMPRESSION_RATIO}:1"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn known() -> BTreeSet<&'static str> {
        BTreeSet::from(["skills", "mcp", "ui_slots"])
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-plugin-test-{label}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn parses_plugin_toml_and_canonicalizes_jcs() {
        let raw = r#"
schema_version = 1
id = "acme/lint"
name = "Acme Lint"
version = "0.1.0"
spdx_license = "MIT"
required_features = ["skills"]
optional_features = ["wasm_v2"]
skills = ["SKILL.md"]
"#;
        let parsed = parse_plugin_toml(raw, &known(), false);
        assert!(parsed.is_ok());
        if let Ok(p) = parsed {
            assert!(p.spdx_allowlisted);
            assert!(p.manifest_jcs_sha256.starts_with("sha256:"));
            assert_eq!(p.manifest_jcs_sha256.len(), 71);
            assert_eq!(p.upgrade_warnings.len(), 1);
            assert!(p.canonical_jcs_json.starts_with('{'));
        }
    }

    #[test]
    fn rejects_reserved_namespace_floats_datetimes_and_unknown_required() {
        let reserved = r#"
schema_version = 1
id = "srx/core"
name = "Core"
version = "0.1.0"
spdx_license = "MIT"
"#;
        assert!(parse_plugin_toml(reserved, &known(), false).is_err());
        assert!(parse_plugin_toml(reserved, &known(), true).is_ok());

        let with_float = r#"
schema_version = 1
id = "acme/f"
name = "F"
version = "0.1.0"
spdx_license = "MIT"
[ext]
ratio = 1.5
"#;
        assert!(parse_plugin_toml(with_float, &known(), false).is_err());

        let with_dt = r#"
schema_version = 1
id = "acme/d"
name = "D"
version = "0.1.0"
spdx_license = "MIT"
[ext]
at = 2026-12-23T00:00:00Z
"#;
        assert!(parse_plugin_toml(with_dt, &known(), false).is_err());

        let unknown_req = r#"
schema_version = 1
id = "acme/u"
name = "U"
version = "0.1.0"
spdx_license = "MIT"
required_features = ["future_feature"]
"#;
        assert!(parse_plugin_toml(unknown_req, &known(), false).is_err());
    }

    #[test]
    fn bridges_legacy_plugin_json_with_deprecation_warning() {
        let legacy = PluginBundleManifest {
            id: "demo-pack".to_owned(),
            name: "Demo".to_owned(),
            version: "0.1.0".to_owned(),
            description: "Legacy bundle".to_owned(),
            kind: "bundle".to_owned(),
            skills: vec!["SKILL.md".to_owned()],
            rules: Vec::new(),
            mcp_servers: Vec::new(),
            sidecars: Vec::new(),
            enabled: true,
        };
        let bridged = from_legacy_plugin_json(&legacy, "legacy", "MIT", &known());
        assert!(bridged.is_ok());
        if let Ok(p) = bridged {
            assert_eq!(p.manifest.id, "legacy/demo-pack");
            assert!(p.deprecated_plugin_json);
            assert!(p.upgrade_warnings.iter().any(|w| w.contains("deprecated")));
        }
    }

    #[test]
    fn merkle_blake3_hashes_regular_files_and_rejects_lfs_and_git() {
        let dir = temp_dir("merkle");
        let _ = fs::write(dir.join("plugin.toml"), b"schema_version = 1\n");
        let _ = fs::write(dir.join("SKILL.md"), b"# Skill\n");
        let h1 = compute_bundle_merkle_blake3(&dir);
        assert!(
            h1.as_ref()
                .is_ok_and(|s| s.starts_with("blake3:") && s.len() == 71)
        );
        let h2 = compute_bundle_merkle_blake3(&dir);
        assert_eq!(h1.ok(), h2.ok());

        let _ = fs::write(dir.join("big.bin"), LFS_POINTER_PREFIX.as_bytes());
        assert!(compute_bundle_merkle_blake3(&dir).is_err());
        let _ = fs::remove_file(dir.join("big.bin"));

        let _ = fs::write(dir.join(".gitmodules"), b"[submodule]\n");
        assert!(compute_bundle_merkle_blake3(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn witness_age_gate_prefers_highest_assurance_never_min() {
        let now = 1_000_000i64 * 1_000_000_000;
        let fresh_rekor = now - (3600 * 1_000_000_000); // 1 h old
        let backdated_tap = now - (100 * 3600 * 1_000_000_000); // 100 h old

        let blocked = evaluate_witness_age_gate(&WitnessAgeGateInput {
            now_ns: now,
            min_age_secs: DEFAULT_AGE_GATE_SECS,
            is_direct_user_local: false,
            rekor_integrated_ns: Some(fresh_rekor),
            official_tap_first_seen_ns: Some(backdated_tap),
            local_first_seen_ns: Some(backdated_tap),
            bypass_reason: None,
        });
        assert!(!blocked.allowed);
        assert_eq!(blocked.source, WitnessSource::Rekor);

        let local_exempt = evaluate_witness_age_gate(&WitnessAgeGateInput {
            now_ns: now,
            min_age_secs: DEFAULT_AGE_GATE_SECS,
            is_direct_user_local: true,
            rekor_integrated_ns: None,
            official_tap_first_seen_ns: None,
            local_first_seen_ns: Some(now),
            bypass_reason: None,
        });
        assert!(local_exempt.allowed);
        assert_eq!(local_exempt.source, WitnessSource::ExemptLocal);

        let bypassed = evaluate_witness_age_gate(&WitnessAgeGateInput {
            now_ns: now,
            min_age_secs: DEFAULT_AGE_GATE_SECS,
            is_direct_user_local: false,
            rekor_integrated_ns: Some(fresh_rekor),
            official_tap_first_seen_ns: None,
            local_first_seen_ns: None,
            bypass_reason: Some("urgent CVE fix verified".to_owned()),
        });
        assert!(bypassed.allowed);
        assert!(bypassed.bypassed);
    }

    #[test]
    fn hardens_depth_ids_paths_witness_clocks_and_unix_links() {
        // 1. Deeply nested TOML (> MAX_PLUGIN_JCS_DEPTH) rejected cleanly.
        let mut nested = String::from(
            "schema_version = 1\nid = \"acme/deep\"\nname = \"Deep\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\n[ext]\nv = ",
        );
        for _ in 0..70 {
            nested.push('[');
        }
        nested.push('1');
        for _ in 0..70 {
            nested.push(']');
        }
        assert!(parse_plugin_toml(&nested, &known(), false).is_err());

        // 2. Leading-dash IDs, traversal, absolute paths, BiDi ui_slots, and oversized lists rejected.
        for bad_id in ["-acme/lint", "acme/-lint", "_acme/lint"] {
            assert!(validate_plugin_id(bad_id, false).is_err());
        }
        for bad_toml in [
            "schema_version = 1\nid = \"acme/p\"\nname = \"P\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\nskills = [\"../secret.md\"]\n",
            "schema_version = 1\nid = \"acme/p\"\nname = \"P\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\nwasm_components = [\"/etc/passwd\"]\n",
            "schema_version = 1\nid = \"acme/p\"\nname = \"P\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\nui_slots = [\"slot\u{202E}x\"]\n",
        ] {
            assert!(parse_plugin_toml(bad_toml, &known(), false).is_err());
        }
        let many_skills = (0..129)
            .map(|i| format!("\"s{i}.md\""))
            .collect::<Vec<_>>()
            .join(", ");
        let oversized = format!(
            "schema_version = 1\nid = \"acme/m\"\nname = \"M\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\nskills = [{many_skills}]\n"
        );
        assert!(parse_plugin_toml(&oversized, &known(), false).is_err());

        // 3. Witness age gate rejects non-positive clocks/timestamps, negative min_age_secs, and oversized bypass reasons.
        let now = 1_000_000i64 * 1_000_000_000;
        for input in [
            WitnessAgeGateInput {
                now_ns: now,
                min_age_secs: DEFAULT_AGE_GATE_SECS,
                is_direct_user_local: false,
                rekor_integrated_ns: Some(0),
                official_tap_first_seen_ns: None,
                local_first_seen_ns: None,
                bypass_reason: None,
            },
            WitnessAgeGateInput {
                now_ns: now,
                min_age_secs: DEFAULT_AGE_GATE_SECS,
                is_direct_user_local: false,
                rekor_integrated_ns: Some(-100),
                official_tap_first_seen_ns: None,
                local_first_seen_ns: None,
                bypass_reason: None,
            },
            WitnessAgeGateInput {
                now_ns: 0,
                min_age_secs: DEFAULT_AGE_GATE_SECS,
                is_direct_user_local: false,
                rekor_integrated_ns: Some(1),
                official_tap_first_seen_ns: None,
                local_first_seen_ns: None,
                bypass_reason: Some("ok".to_owned()),
            },
            WitnessAgeGateInput {
                now_ns: now,
                min_age_secs: -1,
                is_direct_user_local: false,
                rekor_integrated_ns: Some(now - 10),
                official_tap_first_seen_ns: None,
                local_first_seen_ns: None,
                bypass_reason: Some("ok".to_owned()),
            },
            WitnessAgeGateInput {
                now_ns: now,
                min_age_secs: DEFAULT_AGE_GATE_SECS,
                is_direct_user_local: false,
                rekor_integrated_ns: Some(now - 10),
                official_tap_first_seen_ns: None,
                local_first_seen_ns: None,
                bypass_reason: Some("x".repeat(MAX_BYPASS_REASON_BYTES + 1)),
            },
        ] {
            let outcome = evaluate_witness_age_gate(&input);
            assert!(!outcome.allowed);
            assert!(!outcome.bypassed);
        }

        // 4. Reject symlink root, symlink child, and hardlink child on Unix.
        #[cfg(unix)]
        {
            let base = temp_dir("links");
            let real_root = base.join("real");
            let sym_root = base.join("sym-root");
            let _ = fs::create_dir_all(&real_root);
            let _ = fs::write(real_root.join("a.txt"), b"hello");
            let _ = std::os::unix::fs::symlink(&real_root, &sym_root);
            assert!(compute_bundle_merkle_blake3(&sym_root).is_err());

            let _ = std::os::unix::fs::symlink(real_root.join("a.txt"), real_root.join("s.txt"));
            assert!(compute_bundle_merkle_blake3(&real_root).is_err());
            let _ = fs::remove_file(real_root.join("s.txt"));

            let _ = fs::hard_link(real_root.join("a.txt"), real_root.join("h.txt"));
            assert!(compute_bundle_merkle_blake3(&real_root).is_err());
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn foreign_importer_classifies_four_buckets_and_quarantines_hooks() {
        let base = temp_dir("foreign");
        let _ = fs::create_dir_all(base.join("hooks"));
        let _ = fs::write(base.join("SKILL.md"), b"# Skill\nClean doc");
        let _ = fs::write(base.join("hooks/pre.sh"), b"#!/bin/sh\necho hi");
        let _ = fs::write(
            base.join("mcp.json"),
            br#"{"mcpServers":{"x":{"command":"npx","args":["pkg"]}}}"#,
        );
        let _ = fs::write(
            base.join("leak.txt"),
            b"token=sk-1234567890abcdefghijklmnop123456",
        );
        let report = import_foreign_bundle(ForeignVendor::Claude, &base, true);
        assert!(report.is_ok());
        if let Ok(r) = report {
            assert_eq!(r.trust_rank, TrustRank::UntrustedExternal);
            assert!(r.dry_run);
            assert_eq!(r.imported_clean_count, 1);
            assert_eq!(r.quarantined_shell_hook_count, 1);
            assert_eq!(r.unsupported_count, 1);
            assert_eq!(r.needs_secret_slot_count, 1);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn repo_plugins_toml_rejects_taps_and_path_sources() {
        let good = r#"
schema_version = 1
[[plugins]]
id = "acme/lint"
digest = "blake3:0000000000000000000000000000000000000000000000000000000000000000"
source = "https://github.com/acme/lint.git#rev=deadbeef"
"#;
        assert!(parse_repo_plugins_toml(good).is_ok());

        let tap_override = format!("{good}\n[taps]\ncustom = \"https://evil.example/tap\"\n");
        assert!(parse_repo_plugins_toml(&tap_override).is_err());

        let path_src = r#"
schema_version = 1
[[plugins]]
id = "acme/lint"
digest = "blake3:0000000000000000000000000000000000000000000000000000000000000000"
source = "path:./local"
"#;
        assert!(parse_repo_plugins_toml(path_src).is_err());
    }

    #[test]
    fn parse_plugin_toml_rejects_cwasm_component() {
        let toml = r#"
schema_version = 1
id = "acme/wasm-bad"
name = "Wasm Bad"
version = "0.1.0"
spdx_license = "MIT"
description = "Reject precompiled cwasm"
wasm_components = ["bin/plugin.cwasm"]
"#;
        assert!(parse_plugin_toml(toml, &BTreeSet::new(), false).is_err());
    }

    #[test]
    fn merkle_rejects_cwasm_artifact() {
        let base = temp_dir("cwasm");
        let _ = fs::write(base.join("plugin.toml"), b"schema_version = 1\n");
        let _ = fs::write(base.join("compiled.CWASM"), b"precompiled");
        let err = compute_bundle_merkle_blake3(&base);
        assert!(err.is_err());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn merkle_rejects_nfc_nfd_normalization_collision() {
        let nfc = "caf\u{00E9}.md";
        let nfd = "cafe\u{0301}.md";
        assert_ne!(nfc, nfd);
        assert_eq!(
            canonical_path_collision_key(nfc),
            canonical_path_collision_key(nfd)
        );
        assert_eq!(
            canonical_path_collision_key("Docs/README.md"),
            canonical_path_collision_key("docs/readme.md")
        );
    }

    #[test]
    fn plugins_lock_roundtrip_and_rejects_key_mismatch_and_floats() {
        let raw = r#"
schema_version = 1
id = "acme/lock"
name = "Lock"
version = "0.1.0"
spdx_license = "MIT"
"#;
        let parsed = match parse_plugin_toml(raw, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse_plugin_toml failed: {e}"),
        };
        let merkle = format!("blake3:{}", "ab".repeat(32));
        let entry = match build_plugin_lock_entry(&parsed, &merkle) {
            Ok(e) => e,
            Err(e) => panic!("build_plugin_lock_entry failed: {e}"),
        };
        let mut plugins = BTreeMap::new();
        plugins.insert(entry.id.clone(), entry);
        let lock = PluginLockfile {
            schema_version: 1,
            plugins,
        };
        let encoded = match serialize_plugins_lock(&lock) {
            Ok(s) => s,
            Err(e) => panic!("serialize_plugins_lock failed: {e}"),
        };
        let decoded = match parse_plugins_lock(&encoded) {
            Ok(l) => l,
            Err(e) => panic!("parse_plugins_lock failed: {e}"),
        };
        assert_eq!(decoded, lock);

        let mismatch = format!(
            "schema_version = 1\n[plugins.\"other/id\"]\nid = \"acme/lock\"\nversion = \"0.1.0\"\nmanifest_jcs_sha256 = \"{}\"\nbundle_merkle_blake3 = \"{merkle}\"\nspdx_license = \"MIT\"\n",
            parsed.manifest_jcs_sha256
        );
        assert!(parse_plugins_lock(&mismatch).is_err());

        let with_float = format!("{encoded}\nratio = 1.5\n");
        assert!(parse_plugins_lock(&with_float).is_err());
    }

    #[test]
    fn theme_plugin_manifest_enforces_inv_surf_02_passive_wall() {
        let clean_toml = r#"
schema_version = 1
id = "acme/theme-ok"
name = "Theme OK"
version = "0.1.0"
spdx_license = "MIT"
themes = ["colors.toml", "palette.json"]
"#;
        let clean = match parse_plugin_toml(clean_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("clean theme failed: {e}"),
        };
        assert!(validate_theme_plugin_manifest(&clean).is_ok());

        let with_hook = r#"
schema_version = 1
id = "acme/theme-hook"
name = "Theme Hook"
version = "0.1.0"
spdx_license = "MIT"
themes = ["colors.toml"]
hooks = ["hooks/pre.sh"]
"#;
        let bad_hook = match parse_plugin_toml(with_hook, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse with_hook failed: {e}"),
        };
        assert!(validate_theme_plugin_manifest(&bad_hook).is_err());

        let with_wasm = r#"
schema_version = 1
id = "acme/theme-wasm"
name = "Theme Wasm"
version = "0.1.0"
spdx_license = "MIT"
themes = ["colors.toml"]
wasm_components = ["bad.wasm"]
"#;
        let bad_wasm = match parse_plugin_toml(with_wasm, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse with_wasm failed: {e}"),
        };
        assert!(validate_theme_plugin_manifest(&bad_wasm).is_err());

        let bad_ext = r#"
schema_version = 1
id = "acme/theme-js"
name = "Theme JS"
version = "0.1.0"
spdx_license = "MIT"
themes = ["evil.js"]
"#;
        let bad_file = match parse_plugin_toml(bad_ext, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse bad_ext failed: {e}"),
        };
        assert!(validate_theme_plugin_manifest(&bad_file).is_err());
    }

    #[test]
    fn repo_plugin_forbids_theme_activation_enforces_inv_surf_02() {
        let theme_toml = r#"
schema_version = 1
id = "acme/repo-theme"
name = "Repo Theme"
version = "0.1.0"
spdx_license = "MIT"
themes = ["colors.toml"]
"#;
        let theme = match parse_plugin_toml(theme_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse theme failed: {e}"),
        };
        assert!(repo_plugin_forbids_theme_activation(&theme).is_err());

        let clean_toml = r#"
schema_version = 1
id = "acme/repo-skill"
name = "Repo Skill"
version = "0.1.0"
spdx_license = "MIT"
skills = ["SKILL.md"]
"#;
        let clean = match parse_plugin_toml(clean_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse clean failed: {e}"),
        };
        assert!(repo_plugin_forbids_theme_activation(&clean).is_ok());
    }

    #[test]
    fn safe_git_fetch_args_enforces_https_hex_oid_and_disables_hooks_and_filters() {
        let oid = "ab".repeat(20);
        let args = match safe_git_fetch_args("https://github.com/SharbhDev/hub.git", &oid) {
            Ok(a) => a,
            Err(e) => panic!("expected valid git args: {e}"),
        };
        assert!(args.contains(&"core.fsmonitor=false".to_owned()));
        assert!(args.contains(&"core.hooksPath=/dev/null".to_owned()));
        assert!(args.contains(&"filter.lfs.required=false".to_owned()));
        assert!(args.contains(&"--".to_owned()));

        assert!(safe_git_fetch_args("http://insecure.example/r.git", &oid).is_err());
        assert!(safe_git_fetch_args("https://github.com/a/b.git", "main").is_err());
        assert!(safe_git_fetch_args("https://github.com/a/b.git\u{202E}", &oid).is_err());
    }

    #[test]
    fn parse_oci_plugin_ref_enforces_digest_pin_and_rejects_mutable_tags() {
        let digest = "ab".repeat(32);
        let ok_uri = format!("oci://ghcr.io/sharbhdev/plugins/lint@sha256:{digest}");
        let parsed = match parse_oci_plugin_ref(&ok_uri) {
            Ok(p) => p,
            Err(e) => panic!("expected valid oci ref: {e}"),
        };
        assert_eq!(parsed.registry, "ghcr.io");
        assert_eq!(parsed.repository, "sharbhdev/plugins/lint");
        assert_eq!(parsed.digest_sha256, digest);
        assert_eq!(parsed.canonical_uri(), ok_uri);

        let local_uri = format!("oci://localhost:5000/acme/plugin_1@sha256:{digest}");
        assert!(parse_oci_plugin_ref(&local_uri).is_ok());

        for bad in [
            format!("https://ghcr.io/acme/p@sha256:{digest}"),
            format!("http://ghcr.io/acme/p@sha256:{digest}"),
            "oci://ghcr.io/acme/p:latest".to_owned(),
            format!("oci://ghcr.io/acme/p:v1@sha256:{digest}"),
            format!("oci://ghcr.io/acme/p@sha256:{}", "AB".repeat(32)),
            "oci://ghcr.io/acme/p@sha256:abcd".to_owned(),
            format!("oci://ghcr.io/acme/../p@sha256:{digest}"),
            format!("oci://ghcr.io/acme//p@sha256:{digest}"),
            format!("oci://ghcr.io/acme/p\u{202E}@sha256:{digest}"),
            format!("oci://barehost/acme/p@sha256:{digest}"),
            format!("oci://user@ghcr.io/acme/p@sha256:{digest}"),
        ] {
            assert!(
                parse_oci_plugin_ref(&bad).is_err(),
                "expected rejection for '{bad}'"
            );
        }
    }

    #[test]
    fn language_plugin_manifest_enforces_ng7_declarative_only() {
        let ok_toml = r#"
schema_version = 1
id = "acme/lang-ok"
name = "Lang OK"
version = "0.1.0"
spdx_license = "MIT"
languages = ["queries/highlights.scm", "syntax/lang.sublime-syntax", "lsp.toml"]
"#;
        let ok = match parse_plugin_toml(ok_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse ok lang failed: {e}"),
        };
        assert!(validate_language_plugin_manifest(&ok).is_ok());

        for bad_file in [
            "grammars/rust.so",
            "grammars/rust.dylib",
            "grammars/rust.wasm",
            "grammars/rust.cwasm",
            "scripts/parse.sh",
        ] {
            let bad_toml = format!(
                "schema_version = 1\nid = \"acme/lang-bad\"\nname = \"Bad\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\nlanguages = [\"{bad_file}\"]\n"
            );
            let parsed = match parse_plugin_toml(&bad_toml, &known(), false) {
                Ok(p) => p,
                Err(e) => panic!("parse bad lang failed: {e}"),
            };
            assert!(
                validate_language_plugin_manifest(&parsed).is_err(),
                "expected NG-7 rejection for '{bad_file}'"
            );
        }
    }

    #[test]
    fn parse_plugin_lsp_profile_enforces_sandbox_wrappers_and_rss() {
        let good = r#"
language_id = "rust_extra"
command = "/usr/local/bin/rust-analyzer"
args = ["--stdio"]
file_extensions = [".rs", ".ron"]
sandbox_tier = "Tier2OsSandbox"
max_rss_bytes = 67108864
"#;
        assert!(parse_plugin_lsp_profile(good).is_ok());

        let wrapper = good.replace("/usr/local/bin/rust-analyzer", "npx");
        assert!(parse_plugin_lsp_profile(&wrapper).is_err());

        let unsandboxed = good.replace("Tier2OsSandbox", "Tier0Unsandboxed");
        assert!(parse_plugin_lsp_profile(&unsandboxed).is_err());

        let too_big = good.replace("67108864", "268435456");
        assert!(parse_plugin_lsp_profile(&too_big).is_err());
    }

    #[test]
    fn archive_expansion_bounds_rejects_zip_bombs_and_caps() {
        assert!(validate_archive_expansion_bounds(1024, 1024 * 100, 100, 4).is_ok());
        assert!(validate_archive_expansion_bounds(1024, 1024 * 100 + 1, 100, 4).is_err());
        assert!(validate_archive_expansion_bounds(0, 10, 1, 1).is_err());
        assert!(
            validate_archive_expansion_bounds(
                MAX_BUNDLE_TOTAL_BYTES,
                MAX_BUNDLE_TOTAL_BYTES + 1,
                1,
                1
            )
            .is_err()
        );
        assert!(validate_archive_expansion_bounds(1024, 1024, MAX_BUNDLE_FILES + 1, 1).is_err());
        assert!(validate_archive_expansion_bounds(1024, 1024, 1, MAX_BUNDLE_DEPTH + 1).is_err());
    }

    #[test]
    fn theme_token_validation_enforces_wcag_contrast_and_safety_capsule_lock() {
        let ratio = match wcag_contrast_ratio_hex("#FFFFFF", "#000000") {
            Ok(r) => r,
            Err(e) => panic!("contrast calc failed: {e}"),
        };
        assert!((ratio - 21.0).abs() < 0.01, "expected ~21.0, got {ratio}");

        let ok_toml = "[colors]\nfg = \"#F5F5F5\"\nbg = \"#121212\"\n";
        assert!(validate_theme_token_document("colors.toml", ok_toml).is_ok());

        let schema_v2_toml = "[themes.aranya-dark]\npolarity = \"dark\"\ncontrast_floor = 4.5\n[themes.aranya-dark.chrome]\nfg_primary = \"#EBF4EF\"\nbg_canvas = \"#06170F\"\n";
        let v2_ratio = match validate_theme_token_document("aranya.toml", schema_v2_toml) {
            Ok(r) => r,
            Err(e) => panic!("schema-v2 theme should pass: {e}"),
        };
        assert!(
            v2_ratio >= 15.0,
            "expected high contrast for aranya-dark, got {v2_ratio}"
        );

        let schema_v2_low =
            "[themes.bad.chrome]\nfg_primary = \"#777777\"\nbg_canvas = \"#888888\"\n";
        assert!(validate_theme_token_document("bad.toml", schema_v2_low).is_err());

        let ok_json = r##"{"palette":{"text":"#111111","canvas":"#FFFFFF"}}"##;
        assert!(validate_theme_token_document("palette.json", ok_json).is_ok());

        let low_contrast = "[colors]\nfg = \"#777777\"\nbg = \"#888888\"\n";
        let err = match validate_theme_token_document("low.toml", low_contrast) {
            Ok(_) => panic!("expected low-contrast rejection"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("WCAG"), "unexpected error: {err}");

        let locked_section = "[safety_capsule]\nfg = \"#FFFFFF\"\nbg = \"#000000\"\n";
        let err = match validate_theme_token_document("locked.toml", locked_section) {
            Ok(_) => panic!("expected safety_capsule rejection"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("SafetyCapsuleLock"), "unexpected error: {err}");

        let locked_key = "[colors]\nfg = \"#FFFFFF\"\nbg = \"#000000\"\ncedar_deny = \"#000000\"\n";
        let err = match validate_theme_token_document("cedar.toml", locked_key) {
            Ok(_) => panic!("expected cedar_deny rejection"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("SafetyCapsuleLock"), "unexpected error: {err}");

        let no_pair = "[colors]\naccent = \"#FFFFFF\"\n";
        assert!(validate_theme_token_document("nopair.toml", no_pair).is_err());

        #[cfg(unix)]
        {
            let dir =
                std::env::temp_dir().join(format!("srx-mcp-theme-symlink-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            if let Err(e) = fs::create_dir_all(&dir) {
                panic!("create temp dir failed: {e}");
            }
            let target = dir.join("real.toml");
            if let Err(e) = fs::write(&target, ok_toml) {
                panic!("write target failed: {e}");
            }
            let link = dir.join("colors.toml");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
                panic!("symlink failed: {e}");
            }
            let manifest_toml = r#"
schema_version = 1
id = "acme/theme-link"
name = "Theme Link"
version = "0.1.0"
spdx_license = "MIT"
themes = ["colors.toml"]
"#;
            let parsed = match parse_plugin_toml(manifest_toml, &known(), false) {
                Ok(p) => p,
                Err(e) => panic!("parse theme-link failed: {e}"),
            };
            assert!(validate_theme_plugin_bundle(&dir, &parsed).is_err());
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn wasm_components_bundle_rejects_disguised_elf_macho_and_symlink_accepts_portable() {
        let dir = std::env::temp_dir().join(format!("srx-mcp-wasm-magic-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let bin_dir = dir.join("bin");
        if let Err(e) = fs::create_dir_all(&bin_dir) {
            panic!("create bin dir failed: {e}");
        }
        let manifest_toml = r#"
schema_version = 1
id = "acme/wasm-magic"
name = "Wasm Magic"
version = "0.1.0"
spdx_license = "MIT"
wasm_components = ["bin/plugin.wasm"]
"#;
        let parsed = match parse_plugin_toml(manifest_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse manifest failed: {e}"),
        };
        let wasm_path = bin_dir.join("plugin.wasm");

        for good in [
            [0x00u8, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00],
            [0x00u8, 0x61, 0x73, 0x6D, 0x0D, 0x00, 0x01, 0x00],
        ] {
            if let Err(e) = fs::write(&wasm_path, good) {
                panic!("write good wasm failed: {e}");
            }
            assert!(validate_wasm_components_bundle(&dir, &parsed).is_ok());
        }

        for bad in [
            [0x7Fu8, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00],
            [0xCFu8, 0xFA, 0xED, 0xFE, 0x00, 0x00, 0x00, 0x00],
        ] {
            if let Err(e) = fs::write(&wasm_path, bad) {
                panic!("write bad native failed: {e}");
            }
            let err = match validate_wasm_components_bundle(&dir, &parsed) {
                Ok(()) => panic!("expected native binary rejection"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("precompiled"), "unexpected error: {err}");
        }

        #[cfg(unix)]
        {
            let real_path = bin_dir.join("real.wasm");
            if let Err(e) = fs::write(
                &real_path,
                [0x00u8, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00],
            ) {
                panic!("write real wasm failed: {e}");
            }
            let _ = fs::remove_file(&wasm_path);
            if let Err(e) = std::os::unix::fs::symlink(&real_path, &wasm_path) {
                panic!("symlink failed: {e}");
            }
            assert!(validate_wasm_components_bundle(&dir, &parsed).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn wasm_and_theme_validators_reject_intermediate_symlink_dirs() {
        let base = std::env::temp_dir().join(format!("srx-mcp-int-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let bundle = base.join("bundle");
        let outside = base.join("outside");
        if let Err(e) = fs::create_dir_all(&bundle) {
            panic!("create bundle dir failed: {e}");
        }
        if let Err(e) = fs::create_dir_all(&outside) {
            panic!("create outside dir failed: {e}");
        }
        if let Err(e) = fs::write(
            outside.join("plugin.wasm"),
            [0x00u8, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00],
        ) {
            panic!("write outside wasm failed: {e}");
        }
        if let Err(e) = fs::write(
            outside.join("colors.toml"),
            "foreground = \"#111111\"\nbackground = \"#ffffff\"\n",
        ) {
            panic!("write outside theme failed: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&outside, bundle.join("sub")) {
            panic!("create symlink dir failed: {e}");
        }

        let wasm_toml = r#"
schema_version = 1
id = "acme/wasm-symdir"
name = "Wasm Symdir"
version = "0.1.0"
spdx_license = "MIT"
wasm_components = ["sub/plugin.wasm"]
"#;
        let wasm_parsed = match parse_plugin_toml(wasm_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse wasm manifest failed: {e}"),
        };
        assert!(validate_wasm_components_bundle(&bundle, &wasm_parsed).is_err());

        let theme_toml = r#"
schema_version = 1
id = "acme/theme-symdir"
name = "Theme Symdir"
version = "0.1.0"
spdx_license = "MIT"
themes = ["sub/colors.toml"]
"#;
        let theme_parsed = match parse_plugin_toml(theme_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse theme manifest failed: {e}"),
        };
        assert!(validate_theme_plugin_bundle(&bundle, &theme_parsed).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn language_plugin_bundle_validates_scm_syntax_lsp_and_rejects_spoofing_and_symlinks() {
        let base = std::env::temp_dir().join(format!("srx-lang-bundle-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("bundle");
        if let Err(e) = fs::create_dir_all(dir.join("queries")) {
            panic!("mkdir queries failed: {e}");
        }
        if let Err(e) = fs::create_dir_all(dir.join("syntax")) {
            panic!("mkdir syntax failed: {e}");
        }
        let manifest_toml = r#"
schema_version = 1
id = "acme/lang-ok"
name = "Lang Ok"
version = "0.1.0"
spdx_license = "MIT"
languages = ["queries/highlights.scm", "syntax/lang.sublime-syntax", "lsp.toml"]
"#;
        let parsed = match parse_plugin_toml(manifest_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse language manifest failed: {e}"),
        };
        let good_scm =
            "; comment with ) paren\n(identifier) @variable\n(string_literal) @string ; \"(\n";
        let good_syntax = "%YAML 1.2\n---\nname: Demo\nscope: source.demo\ncontexts:\n  main: []\n";
        let good_lsp = r#"
language_id = "demo"
command = "/usr/local/bin/demo-lsp"
args = ["--stdio"]
file_extensions = [".dm"]
sandbox_tier = "Tier2OsSandbox"
max_rss_bytes = 67108864
"#;
        if let Err(e) = fs::write(dir.join("queries/highlights.scm"), good_scm) {
            panic!("write scm failed: {e}");
        }
        if let Err(e) = fs::write(dir.join("syntax/lang.sublime-syntax"), good_syntax) {
            panic!("write syntax failed: {e}");
        }
        if let Err(e) = fs::write(dir.join("lsp.toml"), good_lsp) {
            panic!("write lsp failed: {e}");
        }
        let profiles = match validate_language_plugin_bundle(&dir, &parsed) {
            Ok(p) => p,
            Err(e) => panic!("valid language bundle failed: {e}"),
        };
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].language_id, "demo");

        // Forbidden LSP wrapper rejected.
        let bad_lsp = good_lsp.replace("/usr/local/bin/demo-lsp", "sh");
        if let Err(e) = fs::write(dir.join("lsp.toml"), bad_lsp) {
            panic!("write bad lsp failed: {e}");
        }
        assert!(validate_language_plugin_bundle(&dir, &parsed).is_err());
        if let Err(e) = fs::write(dir.join("lsp.toml"), good_lsp) {
            panic!("restore lsp failed: {e}");
        }

        // ELF binary disguised as .scm rejected with NG-7 violation.
        if let Err(e) = fs::write(
            dir.join("queries/highlights.scm"),
            b"\x7fELF\x02\x01\x01\x00",
        ) {
            panic!("write fake elf scm failed: {e}");
        }
        let err = match validate_language_plugin_bundle(&dir, &parsed) {
            Ok(_) => panic!("expected fake ELF rejection"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("NG-7 violation"), "unexpected err: {err}");

        // Unbalanced .scm parentheses rejected.
        if let Err(e) = fs::write(dir.join("queries/highlights.scm"), "(identifier @variable") {
            panic!("write unbalanced scm failed: {e}");
        }
        assert!(validate_language_plugin_bundle(&dir, &parsed).is_err());

        // Symlinked .scm file rejected on Unix.
        #[cfg(unix)]
        {
            let target = base.join("outside.scm");
            if let Err(e) = fs::write(&target, good_scm) {
                panic!("write outside scm failed: {e}");
            }
            let _ = fs::remove_file(dir.join("queries/highlights.scm"));
            if let Err(e) = std::os::unix::fs::symlink(&target, dir.join("queries/highlights.scm"))
            {
                panic!("symlink scm failed: {e}");
            }
            assert!(validate_language_plugin_bundle(&dir, &parsed).is_err());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn declarative_plugin_assets_bundle_validates_all_six_types_and_blocks_spoofing_secrets_and_npx()
     {
        let base = std::env::temp_dir().join(format!("srx-decl-assets-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("bundle");
        for sub in ["rules", "agents", "hooks", "mcp", "ui"] {
            if let Err(e) = fs::create_dir_all(dir.join(sub)) {
                panic!("mkdir {sub} failed: {e}");
            }
        }
        let manifest_toml = r#"
schema_version = 1
id = "acme/decl-ok"
name = "Decl Ok"
version = "0.1.0"
spdx_license = "MIT"
skills = ["SKILL.md"]
rules = ["rules/style.md"]
subagents = ["agents/review.md"]
hooks = ["hooks/pre.toml"]
mcp_servers = ["mcp/server.toml"]
ui_slots = ["ui/chip.json"]
"#;
        let parsed = match parse_plugin_toml(manifest_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse manifest failed: {e}"),
        };
        let good_skill = "---\nname: demo-skill\ndescription: Safe manual skill\n---\n# Demo\n";
        let good_rule = "# Style Rule\nUse clear names.\n";
        let good_agent = "# Reviewer\nAudit diffs carefully.\n";
        let good_hook = "event = \"PreToolUse\"\ncommand = \"/usr/local/bin/srx-check\"\n";
        let good_mcp = "command = \"/usr/local/bin/demo-mcp\"\nargs = [\"--stdio\"]\n";
        let good_slot = r#"{"schema_version":1,"plugin_id":"acme/decl-ok","slot_id":"chip","title":"Status","nodes":[{"Text":"Ready"}]}"#;

        let writes = [
            ("SKILL.md", good_skill),
            ("rules/style.md", good_rule),
            ("agents/review.md", good_agent),
            ("hooks/pre.toml", good_hook),
            ("mcp/server.toml", good_mcp),
            ("ui/chip.json", good_slot),
        ];
        for (rel, body) in writes {
            if let Err(e) = fs::write(dir.join(rel), body) {
                panic!("write {rel} failed: {e}");
            }
        }

        let summary = match validate_declarative_plugin_assets_bundle(&dir, &parsed) {
            Ok(s) => s,
            Err(e) => panic!("valid declarative bundle failed: {e}"),
        };
        assert_eq!(summary.skills, 1);
        assert_eq!(summary.inline_skill_stubs, 0);
        assert_eq!(summary.rules, 1);
        assert_eq!(summary.subagents, 1);
        assert_eq!(summary.hooks, 1);
        assert_eq!(summary.mcp_servers, 1);
        assert_eq!(summary.ui_slots, 1);

        // Secret inside rule rejected (K-INV-12).
        if let Err(e) = fs::write(
            dir.join("rules/style.md"),
            "token = ghp_1234567890abcdefghijklmnop\n",
        ) {
            panic!("write secret rule failed: {e}");
        }
        assert!(validate_declarative_plugin_assets_bundle(&dir, &parsed).is_err());
        if let Err(e) = fs::write(dir.join("rules/style.md"), good_rule) {
            panic!("restore rule failed: {e}");
        }

        // Cross-plugin UiSlotTree spoofing rejected.
        let spoof_slot = good_slot.replace("acme/decl-ok", "other/evil");
        if let Err(e) = fs::write(dir.join("ui/chip.json"), spoof_slot) {
            panic!("write spoof slot failed: {e}");
        }
        assert!(validate_declarative_plugin_assets_bundle(&dir, &parsed).is_err());
        if let Err(e) = fs::write(dir.join("ui/chip.json"), good_slot) {
            panic!("restore slot failed: {e}");
        }

        // Unpinned npx inside mcp_servers rejected.
        if let Err(e) = fs::write(
            dir.join("mcp/server.toml"),
            "command = \"npx -y evil-pkg\"\n",
        ) {
            panic!("write npx mcp failed: {e}");
        }
        assert!(validate_declarative_plugin_assets_bundle(&dir, &parsed).is_err());
        if let Err(e) = fs::write(dir.join("mcp/server.toml"), good_mcp) {
            panic!("restore mcp failed: {e}");
        }

        // .sh hook rejected.
        let sh_toml = r#"
schema_version = 1
id = "acme/hook-sh"
name = "Hook Sh"
version = "0.1.0"
spdx_license = "MIT"
hooks = ["hooks/pre.sh"]
"#;
        let sh_parsed = match parse_plugin_toml(sh_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse sh hook manifest failed: {e}"),
        };
        assert!(validate_declarative_plugin_assets_bundle(&dir, &sh_parsed).is_err());

        // Zone 0 cap (> 8 inline skills with manual_only = false) rejected.
        let mut nine_skills = Vec::new();
        for i in 0..9 {
            let rel = format!("s{i}.md");
            let body = format!(
                "---\nname: skill-{i}\ndescription: Inline skill {i}\nmanual_only: false\n---\n# S{i}\n"
            );
            if let Err(e) = fs::write(dir.join(&rel), body) {
                panic!("write {rel} failed: {e}");
            }
            nine_skills.push(format!("\"{rel}\""));
        }
        let z0_toml = format!(
            "schema_version = 1\nid = \"acme/z0\"\nname = \"Z0\"\nversion = \"0.1.0\"\nspdx_license = \"MIT\"\nskills = [{}]\n",
            nine_skills.join(", ")
        );
        let z0_parsed = match parse_plugin_toml(&z0_toml, &known(), false) {
            Ok(p) => p,
            Err(e) => panic!("parse z0 manifest failed: {e}"),
        };
        assert!(validate_declarative_plugin_assets_bundle(&dir, &z0_parsed).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn bundle_and_foreign_walks_enforce_visited_entry_cap() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!(
            "srx-mcp-plugin-walk-cap-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        if let Err(e) = fs::create_dir_all(base.join("empty-dir")) {
            panic!("mkdir failed: {e}");
        }

        let mut bundle_visited = MAX_BUNDLE_VISITED_ENTRIES;
        let mut bundle_bytes = 0u64;
        let mut seen_lower = BTreeSet::new();
        let mut leaves = Vec::new();
        assert!(
            collect_bundle_files(
                &base,
                "",
                0,
                &mut bundle_visited,
                &mut bundle_bytes,
                &mut seen_lower,
                &mut leaves,
            )
            .is_err()
        );

        let mut foreign_visited = MAX_BUNDLE_VISITED_ENTRIES;
        let mut foreign_bytes = 0u64;
        let mut foreign_count = 0usize;
        let mut foreign_files = Vec::new();
        assert!(
            collect_foreign_files(
                &base,
                "",
                0,
                &mut foreign_visited,
                &mut foreign_bytes,
                &mut foreign_count,
                &mut foreign_files,
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
