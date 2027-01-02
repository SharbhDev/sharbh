//! Confined shader compiler interop, kill-switches, and crash boot sentinel (`ADR-0055`, `Gfx-M3`).

mod envelope;
mod runner;
mod sentinel;

use crate::dag::KernelError;
use crate::load_confined_user_shader;
use std::path::Path;

pub use envelope::{
    ShaderCostReceipt, ShaderPayloadKind, ValidatedShaderEnvelope,
    validate_sn_shader_envelope_json, validate_sn_shader_envelope_json_with_source_len,
};
pub use runner::run_confined_stdio_command;
pub use sentinel::{BootSentinelGuard, BootSentinelOutcome};

/// Filename for the crash-detecting graphics boot sentinel inside a private state directory.
pub const BOOT_SENTINEL_FILENAME: &str = "graphics-boot-sentinel.v1";
/// Canonical schema identifier stored in `graphics-boot-sentinel.v1`.
pub const BOOT_SENTINEL_SCHEMA: &str = "graphics-boot-sentinel.v1";
/// Maximum accepted byte size for the boot sentinel file.
pub const MAX_BOOT_SENTINEL_BYTES: usize = 256;
/// Maximum accepted byte size for a compiled shader envelope JSON document (`80 KiB`).
pub const MAX_SN_SHADER_ENVELOPE_BYTES: usize = 80 * 1024;
/// Maximum accepted byte size for the compiled shader payload field (`64 KiB`).
pub const MAX_SN_SHADER_PAYLOAD_BYTES: usize = 65_536;
/// Maximum accepted JSON nesting depth for `sn-shader` envelopes (matching `pn-core`).
pub const MAX_SN_SHADER_JSON_DEPTH: usize = 16;
/// Maximum accepted stderr capture size from a confined shader compiler invocation (`8 KiB`).
pub const MAX_SN_SHADER_STDERR_BYTES: usize = 8 * 1024;
/// Maximum number of command arguments permitted in [`run_confined_stdio_command`].
pub const MAX_CONFINED_ARGS: usize = 32;
/// Maximum byte length permitted for one argument in [`run_confined_stdio_command`].
pub const MAX_CONFINED_ARG_BYTES: usize = 4_096;
/// Maximum number of entries permitted in an `sn-shader` envelope `uniforms` array.
pub const MAX_SN_SHADER_UNIFORMS: usize = 64;
/// Default timeout for a confined shader compiler subprocess in milliseconds.
pub const DEFAULT_SN_SHADER_TIMEOUT_MS: u32 = 250;
/// Hard ceiling timeout for a confined shader compiler subprocess in milliseconds.
pub const MAX_SN_SHADER_TIMEOUT_MS: u32 = 5_000;
/// Required shader profile tier identifier for `Layer 0` background shaders.
pub const SN_SHADER_PROFILE_TIER: &str = "layer0_bg_v1";
/// Maximum weighted IR operation count admitted by the shader cost receipt.
pub const MAX_SN_SHADER_WEIGHTED_IR_OPS: u64 = 256;
/// Maximum uniform buffer size in bytes admitted by the shader cost receipt.
pub const MAX_SN_SHADER_UNIFORM_BYTES: u64 = 256;
/// Maximum local memory size in bytes admitted by the shader cost receipt.
pub const MAX_SN_SHADER_LOCAL_BYTES: u64 = 1_024;
/// Maximum loop trip count admitted by the shader cost receipt.
pub const MAX_SN_SHADER_MAX_LOOP_TRIP: u64 = 16;
/// Maximum UTF-8 byte length for a uniform `name` or `ty` field inside an `sn-shader` envelope.
pub const MAX_SN_SHADER_UNIFORM_STR_BYTES: usize = 64;

pub(super) const fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

pub(super) fn is_disallowed_path_char(c: char) -> bool {
    c.is_control() || crate::is_invisible_format(c) || is_variation_selector(c)
}

pub(super) fn sanitize_label(raw: &str, max_chars: usize) -> String {
    runner::strip_ansi_control_invisible(raw)
        .chars()
        .take(max_chars)
        .collect()
}

/// Graphics runtime kill-switches sourced from environment variables and CLI flags.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GraphicsKillSwitches {
    pub disable_shaders: bool,
    pub disable_hdr: bool,
    pub safe_graphics: bool,
}

impl GraphicsKillSwitches {
    /// Builds kill-switches from optional environment values and the `--safe-graphics` CLI flag.
    ///
    /// Treats `"1"` and ASCII case-insensitive `"true"` as enabled.
    pub fn from_env_and_cli(
        disable_shaders_env: Option<&str>,
        disable_hdr_env: Option<&str>,
        safe_graphics_cli: bool,
    ) -> Self {
        Self {
            disable_shaders: is_env_flag_enabled(disable_shaders_env),
            disable_hdr: is_env_flag_enabled(disable_hdr_env),
            safe_graphics: safe_graphics_cli,
        }
    }

    /// Reads `SRX_DISABLE_SHADERS` and `SRX_DISABLE_HDR` from the current process environment.
    pub fn from_process_env(safe_graphics_cli: bool) -> Self {
        let disable_shaders = std::env::var("SRX_DISABLE_SHADERS").ok();
        let disable_hdr = std::env::var("SRX_DISABLE_HDR").ok();
        Self::from_env_and_cli(
            disable_shaders.as_deref(),
            disable_hdr.as_deref(),
            safe_graphics_cli,
        )
    }
}

fn is_env_flag_enabled(value: Option<&str>) -> bool {
    let Some(raw) = value else {
        return false;
    };
    let trimmed = raw.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
}

/// Maximum accepted byte size for a `Vault 0` preset-only shader sync TOML payload (`16 KiB`).
pub const MAX_VAULT0_SYNC_TOML_BYTES: usize = 16_384;

/// Maximum accepted bracket/brace nesting depth inside `Vault 0` sync TOML.
const MAX_VAULT0_SYNC_TOML_DEPTH: usize = 16;

const ALLOWED_VAULT0_PRESET_KEYS: &[&str] = &[
    "preset_id",
    "label",
    "profile_tier",
    "chrome_opacity_pct",
    "hdr_policy",
];

fn check_toml_nesting_depth(raw_toml: &str) -> Result<(), KernelError> {
    let mut depth = 0usize;
    let mut in_comment = false;
    let mut in_basic_str = false;
    let mut in_lit_str = false;
    let mut escaped = false;
    for ch in raw_toml.chars() {
        if in_comment {
            if ch == '\n' || ch == '\r' {
                in_comment = false;
            }
            continue;
        }
        if in_basic_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_basic_str = false;
            }
            continue;
        }
        if in_lit_str {
            if ch == '\'' {
                in_lit_str = false;
            }
            continue;
        }
        match ch {
            '#' => in_comment = true,
            '"' => in_basic_str = true,
            '\'' => in_lit_str = true,
            '[' | '{' => {
                depth = depth.saturating_add(1);
                if depth > MAX_VAULT0_SYNC_TOML_DEPTH {
                    return Err(KernelError::PolicyDenied(format!(
                        "vault0 shader sync TOML exceeds nesting depth {MAX_VAULT0_SYNC_TOML_DEPTH}"
                    )));
                }
            }
            ']' | '}' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }
    Ok(())
}

fn is_safe_preset_string(key: &str, value: &str) -> bool {
    if value.is_empty() || value.len() > 64 {
        return false;
    }
    if value
        .chars()
        .any(|c| c == '\n' || c == '\r' || c == '\t' || is_disallowed_path_char(c))
    {
        return false;
    }
    match key {
        "profile_tier" => value == SN_SHADER_PROFILE_TIER,
        "hdr_policy" => matches!(value, "off" | "auto"),
        "preset_id" => value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "label" => !value
            .chars()
            .any(|c| matches!(c, '{' | '}' | ';' | '/' | '\\')),
        _ => false,
    }
}

/// Filters a `Vault 0` shader sync TOML document down to safe preset metadata only.
///
/// Rejects oversized or deeply nested documents, malformed TOML, and decoded control/BiDi
/// characters. Reconstructs canonical values to strip inline comments and non-preset data.
pub fn filter_vault0_shader_sync_toml(raw_toml: &str) -> Result<String, KernelError> {
    if raw_toml.len() > MAX_VAULT0_SYNC_TOML_BYTES {
        return Err(KernelError::PolicyDenied(format!(
            "vault0 shader sync TOML exceeds {MAX_VAULT0_SYNC_TOML_BYTES} byte limit"
        )));
    }
    if raw_toml
        .chars()
        .any(|c| c != '\n' && c != '\r' && c != '\t' && is_disallowed_path_char(c))
    {
        return Err(KernelError::PolicyDenied(
            "vault0 shader sync TOML contains disallowed control or invisible characters"
                .to_owned(),
        ));
    }
    check_toml_nesting_depth(raw_toml)?;
    let doc: toml_edit::DocumentMut = raw_toml.parse().map_err(|_| {
        KernelError::PolicyDenied("vault0 shader sync TOML failed to parse".to_owned())
    })?;
    let mut out = toml_edit::DocumentMut::new();
    let Some(presets_item) = doc.get("shader_presets") else {
        return Ok(out.to_string());
    };
    let Some(presets_table) = presets_item.as_table() else {
        return Err(KernelError::PolicyDenied(
            "vault0 shader_presets must be a TOML table".to_owned(),
        ));
    };
    let mut filtered = toml_edit::Table::new();
    for (key, item) in presets_table.iter() {
        if key.chars().any(is_disallowed_path_char) || !ALLOWED_VAULT0_PRESET_KEYS.contains(&key) {
            continue;
        }
        let Some(value) = item.as_value() else {
            continue;
        };
        if key == "chrome_opacity_pct" {
            if let Some(v) = value.as_integer().filter(|v| (0..=100).contains(v)) {
                filtered.insert(key, toml_edit::value(v));
            }
            continue;
        }
        let Some(raw_str) = value.as_str() else {
            continue;
        };
        if raw_str
            .chars()
            .any(|c| c == '\n' || c == '\r' || c == '\t' || is_disallowed_path_char(c))
        {
            return Err(KernelError::PolicyDenied(
                "vault0 shader sync TOML contains disallowed decoded control or invisible characters"
                    .to_owned(),
            ));
        }
        if is_safe_preset_string(key, raw_str) {
            filtered.insert(key, toml_edit::value(raw_str));
        }
    }
    if !filtered.is_empty() {
        out.insert("shader_presets", toml_edit::Item::Table(filtered));
    }
    Ok(out.to_string())
}

/// Loads a confined user shader, compiles it via `sn_shader_bin`, and validates the envelope.
pub fn compile_confined_user_shader_stdio(
    xdg_config_home: &Path,
    candidate: &Path,
    expected_blake3: &str,
    repo_roots: &[&Path],
    sn_shader_bin: &Path,
    target: &str,
    timeout_ms: u32,
) -> Result<ValidatedShaderEnvelope, KernelError> {
    envelope::validate_target_allowlist(target)?;
    let effective_ms = if timeout_ms == 0 {
        DEFAULT_SN_SHADER_TIMEOUT_MS
    } else {
        timeout_ms.min(MAX_SN_SHADER_TIMEOUT_MS)
    };
    let timeout_str = effective_ms.to_string();
    let source =
        load_confined_user_shader(xdg_config_home, candidate, expected_blake3, repo_roots)?;
    let stdout = run_confined_stdio_command(
        sn_shader_bin,
        &[
            "--stdio",
            "--target",
            target,
            "--profile",
            SN_SHADER_PROFILE_TIER,
            "--format",
            "json",
            "--timeout-ms",
            &timeout_str,
        ],
        &source,
        effective_ms,
    )?;
    let json = String::from_utf8(stdout).map_err(|_| {
        KernelError::PolicyDenied("shader compiler stdout must be valid UTF-8".to_owned())
    })?;
    let envelope = validate_sn_shader_envelope_json_with_source_len(
        &json,
        expected_blake3,
        Some(source.len()),
    )?;
    if let Some(env_target) = &envelope.target
        && env_target != target
    {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope target '{env_target}' does not match requested target '{target}'"
        )));
    }
    let expected_kind = if target == "spv" {
        ShaderPayloadKind::Base64Spv
    } else {
        ShaderPayloadKind::Utf8
    };
    if envelope.payload_kind != expected_kind {
        return Err(KernelError::PolicyDenied(format!(
            "shader envelope payload encoding does not match requested target '{target}'"
        )));
    }
    Ok(envelope)
}
