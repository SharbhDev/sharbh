//! Signed emulator helper verification and runner interfaces (`FF-109`).

use crate::types::{ComputerError, EmulatorKind, MAX_HELPER_BINARY_BYTES, SignedHelperManifest};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use srx_proto::Sha256Digest;
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::sync::Mutex;
use subtle::ConstantTimeEq;

/// Default pinned HTTPS release origins for verified emulator helpers.
pub const DEFAULT_ALLOWLISTED_ORIGINS: &[&str] = &[
    "https://releases.sharbh.dev",
    "https://github.com/Genymobile/scrcpy/releases",
    "https://github.com/SharbhDev/sharbh/releases",
];
/// Maximum permitted byte length for an emulator helper origin URL.
pub const MAX_HELPER_ORIGIN_BYTES: usize = 512;

fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

/// Builds canonical Ed25519 signing bytes for a [`SignedHelperManifest`].
pub fn canonical_helper_manifest_bytes(manifest: &SignedHelperManifest) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        13 + 4
            + manifest.name.len()
            + 4
            + manifest.version.len()
            + 32
            + 4
            + manifest.allowlisted_origin.len(),
    );
    out.extend_from_slice(b"srx.helper.v1");
    push_len_prefixed(&mut out, manifest.name.as_bytes());
    push_len_prefixed(&mut out, manifest.version.as_bytes());
    out.extend_from_slice(&manifest.sha256.0);
    push_len_prefixed(&mut out, manifest.allowlisted_origin.as_bytes());
    out
}

/// Signs a [`SignedHelperManifest`] deterministically with `signing_key`.
pub fn sign_helper_manifest(
    signing_key: &SigningKey,
    name: String,
    version: String,
    sha256: Sha256Digest,
    allowlisted_origin: String,
) -> SignedHelperManifest {
    let mut manifest = SignedHelperManifest {
        name,
        version,
        sha256,
        ed25519_sig: [0u8; 64],
        allowlisted_origin,
    };
    let msg = canonical_helper_manifest_bytes(&manifest);
    let sig = signing_key.sign(&msg);
    manifest.ed25519_sig = sig.to_bytes();
    manifest
}

fn is_valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 64
        && version.as_bytes()[0].is_ascii_alphanumeric()
        && !version.contains("..")
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'+')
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

fn is_valid_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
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
    host.split('.').all(|label| {
        (1..=63).contains(&label.len()) && !label.starts_with('-') && !label.ends_with('-')
    })
}

fn is_well_formed_https_origin(url: &str) -> bool {
    let Some(after_scheme) = url.strip_prefix("https://") else {
        return false;
    };
    if !url.is_ascii()
        || url.len() > MAX_HELPER_ORIGIN_BYTES
        || after_scheme.contains("//")
        || url.contains('@')
        || url.contains("..")
        || url.contains('\\')
        || url.contains('?')
        || url.contains('#')
        || url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        || !has_valid_percent_encoding(url)
    {
        return false;
    }
    let (authority, path_opt) = match after_scheme.split_once('/') {
        Some((auth, path)) => (auth, Some(path)),
        None => (after_scheme, None),
    };
    if authority.is_empty() {
        return false;
    }
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.starts_with('0')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return false;
            }
            let Ok(port) = port_str.parse::<u16>() else {
                return false;
            };
            if port == 0 || h.contains(':') {
                return false;
            }
            h
        }
        None => authority,
    };
    if !is_valid_host(host) {
        return false;
    }
    if let Some(path) = path_opt
        && !path.is_empty()
        && path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return false;
    }
    true
}

fn origin_matches_allowlist(origin: &str, allowlist: &[&str]) -> bool {
    if !is_well_formed_https_origin(origin) {
        return false;
    }
    allowlist.iter().any(|allowed| {
        let base = allowed.trim_end_matches('/');
        if !is_well_formed_https_origin(base) {
            return false;
        }
        origin == base
            || origin
                .strip_prefix(base)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Verifies helper name, version, HTTPS origin allowlist, and Ed25519 signature (`FF-109`).
pub fn verify_helper_manifest(
    kind: EmulatorKind,
    manifest: &SignedHelperManifest,
    pinned_verifying_key: &[u8; 32],
    allowlisted_origins: &[&str],
) -> Result<(), ComputerError> {
    let expected_name = kind.expected_helper_name();
    if manifest.name != expected_name {
        return Err(ComputerError::InvalidHelperManifest(format!(
            "expected helper name '{expected_name}', got '{}'",
            manifest.name
        )));
    }
    if !is_valid_version(&manifest.version) {
        return Err(ComputerError::InvalidHelperManifest(format!(
            "invalid helper version '{}'",
            manifest.version
        )));
    }
    if manifest.sha256.0 == [0u8; 32] {
        return Err(ComputerError::InvalidHelperManifest(
            "helper manifest sha256 must not be all-zero".to_owned(),
        ));
    }
    if !origin_matches_allowlist(&manifest.allowlisted_origin, allowlisted_origins) {
        return Err(ComputerError::UntrustedHelperOrigin(
            manifest.allowlisted_origin.clone(),
        ));
    }
    if pinned_verifying_key == &[0u8; 32] || manifest.ed25519_sig == [0u8; 64] {
        return Err(ComputerError::HelperSignatureInvalid);
    }
    let key = VerifyingKey::from_bytes(pinned_verifying_key)
        .map_err(|_| ComputerError::HelperSignatureInvalid)?;
    if key.is_weak() {
        return Err(ComputerError::HelperSignatureInvalid);
    }
    let sig = Signature::from_bytes(&manifest.ed25519_sig);
    let msg = canonical_helper_manifest_bytes(manifest);
    key.verify_strict(&msg, &sig)
        .map_err(|_| ComputerError::HelperSignatureInvalid)
}

fn is_windows_reserved_device(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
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

/// Verifies a helper binary beneath `root` against `expected_sha256` using constant-time equality.
pub fn verify_helper_binary_under(
    root: &ConfinedDir,
    rel_path: &str,
    expected_sha256: &Sha256Digest,
    max_bytes: u64,
) -> Result<usize, ComputerError> {
    if expected_sha256.0 == [0u8; 32] {
        return Err(ComputerError::HelperBinaryTampered(
            "expected sha256 must not be all-zero".to_owned(),
        ));
    }
    if rel_path.is_empty()
        || rel_path.len() > 256
        || rel_path.trim() != rel_path
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::is_invisible_format(c))
        || rel_path.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg == ".."
                || seg.ends_with('.')
                || seg.ends_with(' ')
                || is_windows_reserved_device(seg)
        })
    {
        return Err(ComputerError::HelperBinaryTampered(
            "invalid helper binary relative path".to_owned(),
        ));
    }
    if max_bytes == 0 {
        return Err(ComputerError::HelperBinaryTampered(
            "helper binary max_bytes must be > 0".to_owned(),
        ));
    }
    let cap = max_bytes.min(MAX_HELPER_BINARY_BYTES);
    let probe_cap = cap.saturating_add(1);
    let bytes = NativeFs
        .read_capped_under(root, rel_path, probe_cap)
        .map_err(|e| ComputerError::HelperBinaryTampered(e.to_string()))?;
    if bytes.is_empty() {
        return Err(ComputerError::HelperBinaryTampered(
            "helper binary must not be empty".to_owned(),
        ));
    }
    if (bytes.len() as u64) > cap {
        return Err(ComputerError::HelperBinaryTampered(format!(
            "helper binary '{rel_path}' exceeds {cap} byte cap"
        )));
    }
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let actual = hasher.finalize();
    if !bool::from(actual.as_slice().ct_eq(&expected_sha256.0)) {
        return Err(ComputerError::HelperBinaryTampered(format!(
            "SHA-256 mismatch for '{rel_path}'"
        )));
    }
    Ok(bytes.len())
}

/// Runner contract invoked strictly after manifest verification passes.
pub trait EmulatorRunner: Send + Sync {
    fn launch_verified(
        &self,
        kind: EmulatorKind,
        manifest: &SignedHelperManifest,
    ) -> Result<(), ComputerError>;
}

/// Recording dry-run emulator runner for headless testing and CI self-tests.
#[derive(Default)]
pub struct DryRunEmulatorRunner {
    launches: Mutex<Vec<(EmulatorKind, String)>>,
}

impl DryRunEmulatorRunner {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn recorded_launches(&self) -> Result<Vec<(EmulatorKind, String)>, ComputerError> {
        let guard = self.launches.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("launch log lock poisoned".to_owned())
        })?;
        Ok(guard.clone())
    }
}

impl EmulatorRunner for DryRunEmulatorRunner {
    fn launch_verified(
        &self,
        kind: EmulatorKind,
        manifest: &SignedHelperManifest,
    ) -> Result<(), ComputerError> {
        let mut guard = self.launches.lock().map_err(|_| {
            ComputerError::PlatformUnavailable("launch log lock poisoned".to_owned())
        })?;
        guard.push((kind, manifest.version.clone()));
        Ok(())
    }
}

/// Local emulator runner that verifies the helper binary inside a [`ConfinedDir`] before launch.
pub struct VerifiedLocalEmulatorRunner {
    root: ConfinedDir,
    rel_path: String,
    max_bytes: u64,
}

impl VerifiedLocalEmulatorRunner {
    /// Creates a runner pinned to one confined directory and relative helper binary path.
    pub fn new(root: ConfinedDir, rel_path: String, max_bytes: u64) -> Self {
        Self {
            root,
            rel_path,
            max_bytes,
        }
    }
}

impl EmulatorRunner for VerifiedLocalEmulatorRunner {
    fn launch_verified(
        &self,
        kind: EmulatorKind,
        manifest: &SignedHelperManifest,
    ) -> Result<(), ComputerError> {
        let _len = verify_helper_binary_under(
            &self.root,
            &self.rel_path,
            &manifest.sha256,
            self.max_bytes,
        )?;
        Err(ComputerError::PlatformUnavailable(format!(
            "verified {} {} binary; live process spawn deferred to desktop host",
            kind.expected_helper_name(),
            manifest.version
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulator_origin_rejects_leading_zero_port_and_reserved_device_names() {
        assert!(!is_well_formed_https_origin(
            "https://releases.sharbh.dev:0443/scrcpy"
        ));
        assert!(is_well_formed_https_origin(
            "https://releases.sharbh.dev:443/scrcpy"
        ));
        assert!(is_windows_reserved_device("CON.exe"));
        assert!(is_windows_reserved_device("nul"));
        assert!(!is_windows_reserved_device("scrcpy"));
    }
}
