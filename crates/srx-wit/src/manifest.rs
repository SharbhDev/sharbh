//! Signed `WASI 0.3` plugin manifests, limits, and `SigstorePin` metadata (`FF-116`).

use crate::capability::{WitCapability, WitCapabilitySet, WitInterfaceId};
use crate::error::WitError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Default fuel ceiling per plugin invocation.
pub const DEFAULT_FUEL_BUDGET: u64 = 100_000;
/// Default linear memory cap (`16 MiB`).
pub const DEFAULT_MAX_LINEAR_MEMORY_BYTES: u64 = 16 * 1024 * 1024;
/// Default wall timeout (`5 s`).
pub const DEFAULT_WALL_TIMEOUT_MS: u64 = 5_000;
/// Default table element limit.
pub const DEFAULT_MAX_TABLE_ELEMENTS: u32 = 1_024;

/// Hard upper bound on plugin linear memory (`256 MiB`).
pub const HARD_MAX_LINEAR_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// Hard upper bound on plugin fuel budget (`100M`).
pub const HARD_MAX_FUEL_BUDGET: u64 = 100_000_000;
/// Hard upper bound on plugin wall timeout (`5 min`).
pub const HARD_MAX_WALL_TIMEOUT_MS: u64 = 300_000;
/// Hard upper bound on plugin table elements (`65_536`).
pub const HARD_MAX_TABLE_ELEMENTS: u32 = 65_536;
/// Maximum byte length for string fields in [`SigstorePin`].
pub const MAX_SIGSTORE_FIELD_BYTES: usize = 512;

/// Execution resource limits enforced on a plugin invocation (`specs/sandbox.md` §2.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionLimits {
    pub fuel_budget: u64,
    pub max_linear_memory_bytes: u64,
    pub wall_timeout_ms: u64,
    pub max_table_elements: u32,
}

impl Default for ExtensionLimits {
    fn default() -> Self {
        Self {
            fuel_budget: DEFAULT_FUEL_BUDGET,
            max_linear_memory_bytes: DEFAULT_MAX_LINEAR_MEMORY_BYTES,
            wall_timeout_ms: DEFAULT_WALL_TIMEOUT_MS,
            max_table_elements: DEFAULT_MAX_TABLE_ELEMENTS,
        }
    }
}

impl ExtensionLimits {
    /// Returns `wall_timeout_ms` as a [`Duration`].
    pub const fn wall_timeout(&self) -> Duration {
        Duration::from_millis(self.wall_timeout_ms)
    }

    /// Validates non-zero bounded limits.
    pub fn validate(&self) -> Result<(), WitError> {
        if self.fuel_budget == 0 || self.fuel_budget > HARD_MAX_FUEL_BUDGET {
            return Err(WitError::InvalidManifest(format!(
                "fuel_budget must be within 1..={HARD_MAX_FUEL_BUDGET}"
            )));
        }
        if self.max_linear_memory_bytes == 0
            || self.max_linear_memory_bytes > HARD_MAX_LINEAR_MEMORY_BYTES
        {
            return Err(WitError::InvalidManifest(format!(
                "max_linear_memory_bytes must be within 1..={HARD_MAX_LINEAR_MEMORY_BYTES}"
            )));
        }
        if self.wall_timeout_ms == 0 || self.wall_timeout_ms > HARD_MAX_WALL_TIMEOUT_MS {
            return Err(WitError::InvalidManifest(format!(
                "wall_timeout_ms must be within 1..={HARD_MAX_WALL_TIMEOUT_MS}"
            )));
        }
        if self.max_table_elements > HARD_MAX_TABLE_ELEMENTS {
            return Err(WitError::InvalidManifest(format!(
                "max_table_elements must be <= {HARD_MAX_TABLE_ELEMENTS}"
            )));
        }
        Ok(())
    }

    /// Clamps `requested` so a caller can only tighten, never widen, manifest ceilings.
    pub fn clamp(&self, requested: &Self) -> Self {
        Self {
            fuel_budget: self.fuel_budget.min(requested.fuel_budget.max(1)),
            max_linear_memory_bytes: self
                .max_linear_memory_bytes
                .min(requested.max_linear_memory_bytes.max(1)),
            wall_timeout_ms: self.wall_timeout_ms.min(requested.wall_timeout_ms.max(1)),
            max_table_elements: self.max_table_elements.min(requested.max_table_elements),
        }
    }
}

/// Offline Sigstore provenance pin bound to a plugin artifact digest (`specs/sandbox.md` §2.5).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigstorePin {
    pub oidc_issuer: String,
    pub subject: String,
    pub repo_uri: String,
    pub expected_sha256: [u8; 32],
}

fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn has_valid_percent_encoding(url: &str) -> bool {
    let bytes = url.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&hi), Some(&lo)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return false;
            };
            let (Some(hi_v), Some(lo_v)) = (hex_nibble(hi), hex_nibble(lo)) else {
                return false;
            };
            let decoded = (hi_v << 4) | lo_v;
            if decoded <= 0x1F
                || decoded >= 0x7F
                || matches!(
                    decoded,
                    b' ' | b'#' | b'%' | b'.' | b'/' | b':' | b'?' | b'@' | b'\\'
                )
            {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn is_windows_reserved_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn is_valid_https_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    let Some(tld) = lower.rsplit('.').next() else {
        return false;
    };
    if tld.bytes().all(|b| b.is_ascii_digit())
        || matches!(tld, "localhost" | "local" | "internal" | "localdomain")
        || lower.ends_with(".home.arpa")
    {
        return false;
    }
    host.split('.').all(|label| {
        (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
    })
}

fn validate_https_url(val: &str, label: &str) -> Result<(), WitError> {
    let Some(after_scheme) = val.strip_prefix("https://") else {
        return Err(WitError::InvalidManifest(format!(
            "sigstore_pin.{label} must use https://"
        )));
    };
    if !val.is_ascii()
        || after_scheme.contains("//")
        || val.contains('@')
        || val.contains('?')
        || val.contains('#')
        || val.contains('\\')
        || val.contains("..")
        || !has_valid_percent_encoding(val)
    {
        return Err(WitError::InvalidManifest(format!(
            "sigstore_pin.{label} must be a strict ASCII https:// URL"
        )));
    }
    let (authority, path_opt) = match after_scheme.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (after_scheme, None),
    };
    if authority.is_empty() {
        return Err(WitError::InvalidManifest(format!(
            "sigstore_pin.{label} must contain a valid host"
        )));
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || h.contains(':')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(WitError::InvalidManifest(format!(
                    "sigstore_pin.{label} must contain a valid port"
                )));
            }
            let port = port_str.parse::<u16>().map_err(|_| {
                WitError::InvalidManifest(format!("sigstore_pin.{label} port out of range"))
            })?;
            if port == 0 {
                return Err(WitError::InvalidManifest(format!(
                    "sigstore_pin.{label} port must be non-zero"
                )));
            }
            h
        }
        None => authority,
    };
    if !is_valid_https_host(host) {
        return Err(WitError::InvalidManifest(format!(
            "sigstore_pin.{label} must contain a valid host"
        )));
    }
    if let Some(path) = path_opt
        && !path.is_empty()
        && path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return Err(WitError::InvalidManifest(format!(
            "sigstore_pin.{label} must not contain dot path segments"
        )));
    }
    Ok(())
}

impl SigstorePin {
    /// Validates required non-empty pin fields, zero whitespace/bidi, HTTPS URLs, and non-zero digest.
    pub fn validate(&self) -> Result<(), WitError> {
        for (label, val) in [
            ("oidc_issuer", self.oidc_issuer.as_str()),
            ("subject", self.subject.as_str()),
            ("repo_uri", self.repo_uri.as_str()),
        ] {
            if val.is_empty()
                || val.len() > MAX_SIGSTORE_FIELD_BYTES
                || val
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
            {
                return Err(WitError::InvalidManifest(format!(
                    "sigstore_pin.{label} must be 1..={MAX_SIGSTORE_FIELD_BYTES} printable non-whitespace bytes"
                )));
            }
        }
        validate_https_url(&self.oidc_issuer, "oidc_issuer")?;
        validate_https_url(&self.repo_uri, "repo_uri")?;
        if ct_eq_32(&self.expected_sha256, &[0u8; 32]) {
            return Err(WitError::DigestMismatch(
                "sigstore_pin.expected_sha256 must not be all-zero".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Signed capability manifest shipped alongside a `.wasm` plugin artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginManifest {
    pub plugin_id: String,
    pub version: String,
    pub wit_world: String,
    pub wasm_sha256: [u8; 32],
    pub declared_capabilities: Vec<WitCapability>,
    pub limits: ExtensionLimits,
    pub sigstore_pin: SigstorePin,
    pub signer_public_key: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Serialize)]
struct CanonicalManifestView<'a> {
    plugin_id: &'a str,
    version: &'a str,
    wit_world: &'a str,
    wasm_sha256: &'a [u8; 32],
    declared_capabilities: &'a [WitCapability],
    limits: &'a ExtensionLimits,
    sigstore_pin: &'a SigstorePin,
    signer_public_key: &'a [u8; 32],
}

/// Computes the domain-separated SHA-256 signing digest over all manifest fields except `signature`.
pub fn manifest_signing_digest(manifest: &PluginManifest) -> Result<[u8; 32], WitError> {
    let view = CanonicalManifestView {
        plugin_id: &manifest.plugin_id,
        version: &manifest.version,
        wit_world: &manifest.wit_world,
        wasm_sha256: &manifest.wasm_sha256,
        declared_capabilities: &manifest.declared_capabilities,
        limits: &manifest.limits,
        sigstore_pin: &manifest.sigstore_pin,
        signer_public_key: &manifest.signer_public_key,
    };
    let encoded = serde_json::to_vec(&view)
        .map_err(|e| WitError::InvalidManifest(format!("serialize manifest failed: {e}")))?;
    let mut hasher = Sha256::new();
    hasher.update(b"srx-wit-manifest-v1\0");
    hasher.update(&encoded);
    Ok(hasher.finalize().into())
}

/// Signs `manifest` in place using `signing_key` and stamps `signer_public_key`.
pub fn sign_plugin_manifest(
    manifest: &mut PluginManifest,
    signing_key: &SigningKey,
) -> Result<(), WitError> {
    manifest.signer_public_key = signing_key.verifying_key().to_bytes();
    let digest = manifest_signing_digest(manifest)?;
    let sig: Signature = signing_key.sign(&digest);
    manifest.signature = sig.to_bytes().to_vec();
    Ok(())
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    core::hint::black_box(diff) == 0
}

/// Verifies plugin manifest bounds, digest binding, trusted signer membership, and Ed25519 signature.
pub fn verify_plugin_manifest(
    manifest: &PluginManifest,
    wasm_bytes: &[u8],
    trusted_signers: &[[u8; 32]],
) -> Result<WitCapabilitySet, WitError> {
    if manifest.plugin_id.is_empty()
        || manifest.plugin_id.len() > 64
        || manifest.plugin_id == "."
        || manifest.plugin_id.starts_with('-')
        || manifest.plugin_id.starts_with('.')
        || manifest.plugin_id.ends_with('.')
        || manifest.plugin_id.contains(':')
        || manifest.plugin_id.contains('/')
        || manifest.plugin_id.contains('\\')
        || manifest.plugin_id.contains("..")
        || is_windows_reserved_name(&manifest.plugin_id)
        || manifest
            .plugin_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return Err(WitError::InvalidManifest(
            "plugin_id must be 1..=64 printable non-whitespace bytes without traversal".to_owned(),
        ));
    }
    if manifest.version.is_empty()
        || manifest.version.len() > 64
        || manifest.version.starts_with('-')
        || manifest.version.starts_with('.')
        || manifest.version.ends_with('.')
        || manifest.version.contains("..")
        || manifest
            .version
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return Err(WitError::InvalidManifest(
            "version must be 1..=64 printable non-whitespace bytes".to_owned(),
        ));
    }
    if wasm_bytes.is_empty() {
        return Err(WitError::InvalidManifest(
            "wasm_bytes must not be empty".to_owned(),
        ));
    }
    let _ = WitInterfaceId::parse(&manifest.wit_world)
        .map_err(|e| WitError::InvalidManifest(e.to_string()))?;
    if ct_eq_32(&manifest.wasm_sha256, &[0u8; 32]) {
        return Err(WitError::DigestMismatch(
            "manifest.wasm_sha256 must not be all-zero".to_owned(),
        ));
    }
    manifest.limits.validate()?;
    manifest.sigstore_pin.validate()?;
    let caps = WitCapabilitySet::from_declared(manifest.declared_capabilities.clone())?;

    if manifest.signature.is_empty() {
        return Err(WitError::UnsignedManifest);
    }
    if ct_eq_32(&manifest.signer_public_key, &[0u8; 32]) {
        return Err(WitError::InvalidSignature(
            "signer public key must not be all-zero".to_owned(),
        ));
    }
    if !trusted_signers
        .iter()
        .any(|k| ct_eq_32(k, &manifest.signer_public_key))
    {
        return Err(WitError::InvalidSignature(
            "signer public key is not in trusted_signers".to_owned(),
        ));
    }

    let wasm_digest: [u8; 32] = Sha256::digest(wasm_bytes).into();
    if !ct_eq_32(&wasm_digest, &manifest.wasm_sha256) {
        return Err(WitError::DigestMismatch(
            "wasm_bytes SHA-256 does not match manifest.wasm_sha256".to_owned(),
        ));
    }
    if !ct_eq_32(
        &manifest.sigstore_pin.expected_sha256,
        &manifest.wasm_sha256,
    ) {
        return Err(WitError::DigestMismatch(
            "sigstore_pin.expected_sha256 does not match manifest.wasm_sha256".to_owned(),
        ));
    }

    let vk = VerifyingKey::from_bytes(&manifest.signer_public_key)
        .map_err(|e| WitError::InvalidSignature(format!("invalid Ed25519 key: {e}")))?;
    if vk.is_weak() {
        return Err(WitError::InvalidSignature(
            "weak small-order Ed25519 key rejected".to_owned(),
        ));
    }
    let sig_bytes: [u8; 64] = manifest
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| WitError::InvalidSignature("signature must be 64 bytes".to_owned()))?;
    if sig_bytes == [0u8; 64] {
        return Err(WitError::InvalidSignature(
            "signature must not be all-zero".to_owned(),
        ));
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = manifest_signing_digest(manifest)?;
    vk.verify_strict(&digest, &sig)
        .map_err(|e| WitError::InvalidSignature(format!("Ed25519 verify failed: {e}")))?;
    Ok(caps)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest(wasm: &[u8]) -> PluginManifest {
        let sha: [u8; 32] = Sha256::digest(wasm).into();
        PluginManifest {
            plugin_id: "demo-plugin".to_owned(),
            version: "1.0.0".to_owned(),
            wit_world: "sharbh:core/plugin@1.0.0".to_owned(),
            wasm_sha256: sha,
            declared_capabilities: vec![WitCapability::BlobRead],
            limits: ExtensionLimits::default(),
            sigstore_pin: SigstorePin {
                oidc_issuer: "https://token.actions.githubusercontent.com".to_owned(),
                subject: "repo:SharbhDev/plugins".to_owned(),
                repo_uri: "https://github.com/SharbhDev/plugins".to_owned(),
                expected_sha256: sha,
            },
            signer_public_key: [0u8; 32],
            signature: Vec::new(),
        }
    }

    #[test]
    fn verifies_signed_manifest_and_rejects_unsigned_tampered_or_untrusted() -> Result<(), WitError>
    {
        let wasm = b"\0asm\x01\x00\x00\x00";
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk = sk.verifying_key().to_bytes();

        let unsigned = sample_manifest(wasm);
        assert_eq!(
            verify_plugin_manifest(&unsigned, wasm, &[pk]),
            Err(WitError::UnsignedManifest)
        );

        let mut signed = sample_manifest(wasm);
        sign_plugin_manifest(&mut signed, &sk)?;
        let caps = verify_plugin_manifest(&signed, wasm, &[pk])?;
        assert!(caps.contains(&WitCapability::BlobRead));

        // Untrusted signer fails closed.
        assert!(matches!(
            verify_plugin_manifest(&signed, wasm, &[[0x99u8; 32]]),
            Err(WitError::InvalidSignature(_))
        ));
        // Tampered wasm bytes fail digest check.
        assert!(matches!(
            verify_plugin_manifest(&signed, b"\0asm\x01\x00\x00\x01", &[pk]),
            Err(WitError::DigestMismatch(_))
        ));
        // Tampered manifest field breaks signature.
        let mut tampered = signed;
        tampered.version = "9.9.9".to_owned();
        assert!(matches!(
            verify_plugin_manifest(&tampered, wasm, &[pk]),
            Err(WitError::InvalidSignature(_))
        ));

        // Small-order public key and control/whitespace version or wit_world fail closed.
        let mut small_key = sample_manifest(wasm);
        small_key.signer_public_key = [0u8; 32];
        small_key.signature = vec![0u8; 64];
        assert!(matches!(
            verify_plugin_manifest(&small_key, wasm, &[[0u8; 32]]),
            Err(WitError::InvalidSignature(_))
        ));
        let mut bad_ver = sample_manifest(wasm);
        bad_ver.version = "1.0.0\n".to_owned();
        assert!(matches!(
            verify_plugin_manifest(&bad_ver, wasm, &[pk]),
            Err(WitError::InvalidManifest(_))
        ));
        let mut bad_world = sample_manifest(wasm);
        bad_world.wit_world = "sharbh:core/plugin 1.0".to_owned();
        assert!(matches!(
            verify_plugin_manifest(&bad_world, wasm, &[pk]),
            Err(WitError::InvalidManifest(_))
        ));
        Ok(())
    }

    #[test]
    fn rejects_ssrf_pin_hosts_reserved_or_leading_dash_plugin_ids_and_empty_wasm()
    -> Result<(), WitError> {
        let wasm = b"\0asm\x01\x00\x00\x00";
        let sk = SigningKey::from_bytes(&[0x43u8; 32]);
        let pk = sk.verifying_key().to_bytes();

        for bad_host_url in [
            "https://127.0.0.1/oidc",
            "https://169.254.169.254/latest",
            "https://2130706433/oidc",
            "https://127.1/oidc",
            "https://localhost/oidc",
            "https://auth.localhost/oidc",
            "https://meta.internal/oidc",
            "https://box.local/oidc",
        ] {
            let mut m = sample_manifest(wasm);
            m.sigstore_pin.oidc_issuer = bad_host_url.to_owned();
            sign_plugin_manifest(&mut m, &sk)?;
            assert!(
                matches!(
                    verify_plugin_manifest(&m, wasm, &[pk]),
                    Err(WitError::InvalidManifest(_))
                ),
                "expected InvalidManifest for {bad_host_url}"
            );
        }

        for bad_id in ["-flag", ".hidden", "CON", "nul.wasm"] {
            let mut m = sample_manifest(wasm);
            m.plugin_id = bad_id.to_owned();
            sign_plugin_manifest(&mut m, &sk)?;
            assert!(
                matches!(
                    verify_plugin_manifest(&m, wasm, &[pk]),
                    Err(WitError::InvalidManifest(_))
                ),
                "expected InvalidManifest for plugin_id {bad_id}"
            );
        }

        let mut empty_m = sample_manifest(b"");
        sign_plugin_manifest(&mut empty_m, &sk)?;
        assert!(matches!(
            verify_plugin_manifest(&empty_m, b"", &[pk]),
            Err(WitError::InvalidManifest(_))
        ));
        Ok(())
    }
}
