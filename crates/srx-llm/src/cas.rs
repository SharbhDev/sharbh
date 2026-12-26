//! Content-addressed GGUF weight storage with `NOFOLLOW` symlink defense and sidecar checks.

use crate::LlmError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::{
    HUB_PROVENANCE_SCHEMA_VERSION, HubTrustTier, ModelImportResponse, WeightProvenance,
};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

const GGUF_MAGIC: &[u8; 4] = b"GGUF";
/// Schema version for `bundle_sidecar.json` persisted inside safetensors CAS bundle directories.
pub const SAFETENSORS_BUNDLE_SCHEMA_VERSION: u32 = 1;
const SAFETENSORS_BUNDLE_DOMAIN: &[u8] = b"sharbh-safetensors-bundle-v1\n";
const MAX_SAFETENSORS_HEADER_BYTES: u64 = 16 * 1024 * 1024;
const MAX_SAFETENSORS_INDEX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SAFETENSORS_SHARDS: usize = 512;
const MAX_SAFETENSORS_WEIGHT_MAP_ENTRIES: usize = 131_072;
const MAX_BUNDLE_SIDECAR_BYTES: u64 = 1024 * 1024;
const MAX_BUNDLE_FILENAME_BYTES: usize = 128;
const SAFETENSORS_COMPANION_FILES: &[(&str, u64)] = &[
    ("config.json", 4 * 1024 * 1024),
    ("tokenizer.json", 32 * 1024 * 1024),
    ("tokenizer_config.json", 1024 * 1024),
    ("generation_config.json", 1024 * 1024),
];
const MAX_BUNDLE_FILES: usize = MAX_SAFETENSORS_SHARDS + SAFETENSORS_COMPANION_FILES.len() + 1;
const HASH_BUF_BYTES: usize = 64 * 1024;
const MAX_SIDECAR_BYTES: u64 = 64 * 1024;
#[cfg(unix)]
const DISK_RESERVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const DEFAULT_CTX_TOKENS: u32 = 8_192;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file())
}

fn ensure_private_dir(path: &Path) -> Result<(), LlmError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "regular directory".to_owned(),
                    actual: "symlink or non-directory".to_owned(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(path).map_err(|err| LlmError::TransportFailed {
                detail: format!("mkdir {}: {err}", path.display()),
            })?;
            let meta =
                std::fs::symlink_metadata(path).map_err(|err| LlmError::TransportFailed {
                    detail: format!("stat {}: {err}", path.display()),
                })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "regular directory".to_owned(),
                    actual: "symlink or non-directory".to_owned(),
                });
            }
        }
        Err(e) => {
            return Err(LlmError::TransportFailed {
                detail: format!("stat {}: {e}", path.display()),
            });
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path).map_err(|e| LlmError::TransportFailed {
            detail: format!("stat {}: {e}", path.display()),
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(LlmError::WeightDigestMismatch {
                expected: "regular directory".to_owned(),
                actual: "symlink or non-directory".to_owned(),
            });
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).map_err(|e| {
            LlmError::TransportFailed {
                detail: format!("chmod {}: {e}", path.display()),
            }
        })?;
    }
    Ok(())
}

fn create_temp_file(path: &Path) -> Result<std::fs::File, LlmError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        opts.mode(0o600).custom_flags(flags);
    }
    let file = opts.open(path).map_err(|e| LlmError::TransportFailed {
        detail: format!("create temp file {}: {e}", path.display()),
    })?;
    let meta = file.metadata().map_err(|e| LlmError::TransportFailed {
        detail: format!("fstat temp file {}: {e}", path.display()),
    })?;
    if !meta.file_type().is_file() {
        return Err(LlmError::TransportFailed {
            detail: format!("temp file {} is not a regular file", path.display()),
        });
    }
    Ok(file)
}

/// Integrity sidecar persisted as `<weights>/<sha256_hex>/sidecar.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WeightSidecar {
    pub sha256: String,
    pub dev: u64,
    pub ino: u64,
    pub byte_size: u64,
    pub mtime_ns: i64,
}

/// Per-file integrity record inside a [`SafetensorsBundleSidecar`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFileEntry {
    pub name: String,
    pub sha256: String,
    pub dev: u64,
    pub ino: u64,
    pub byte_size: u64,
    pub mtime_ns: i64,
}

/// Integrity sidecar persisted as `<weights>/<bundle_sha256>/bundle_sidecar.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SafetensorsBundleSidecar {
    pub schema_version: u32,
    pub bundle_sha256: String,
    pub total_bytes: u64,
    pub shard_count: u32,
    pub index_file: Option<String>,
    pub files: Vec<BundleFileEntry>,
}

/// Content-addressed local GGUF model weight store.
#[derive(Clone, Debug)]
pub struct WeightCasStore {
    root: PathBuf,
    quota_gib: u32,
}

impl WeightCasStore {
    /// Creates a store rooted at `root` with the given GiB quota.
    pub fn new(root: PathBuf, quota_gib: u32) -> Self {
        Self { root, quota_gib }
    }

    /// Returns the store root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Imports a `.gguf` file into the CAS directory.
    pub fn import(&self, src: &Path) -> Result<ModelImportResponse, LlmError> {
        import_model(src, &self.root, self.quota_gib)
    }

    /// Promotes a staged `.gguf` file via atomic same-mount `rename()` (`ADR-0016`).
    pub fn import_from_staging(&self, staged: &Path) -> Result<ModelImportResponse, LlmError> {
        import_model_move_from_staging(staged, &self.root, self.quota_gib)
    }

    /// Imports a `.gguf` file and writes sibling `provenance.json` (`0400`).
    pub fn import_with_provenance(
        &self,
        src: &Path,
        provenance: &WeightProvenance,
    ) -> Result<ModelImportResponse, LlmError> {
        import_model_with_provenance(src, &self.root, self.quota_gib, provenance)
    }

    /// Returns the `model.gguf` path for a 64-hex SHA-256 entry if present.
    pub fn model_path(&self, sha256_hex: &str) -> PathBuf {
        self.root.join(sha256_hex).join("model.gguf")
    }

    /// Returns the sibling `provenance.json` path for a 64-hex SHA-256 entry.
    pub fn provenance_path(&self, sha256_hex: &str) -> PathBuf {
        self.root.join(sha256_hex).join("provenance.json")
    }

    /// Reads and validates sibling `provenance.json` for a CAS entry if present.
    pub fn read_provenance(&self, sha256_hex: &str) -> Result<Option<WeightProvenance>, LlmError> {
        read_weight_provenance(&self.model_path(sha256_hex))
    }

    /// Returns the count of complete `<sha256>/model.gguf` + `sidecar.json` entries.
    pub fn model_count(&self) -> u32 {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return 0;
        };
        let mut count = 0u32;
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_valid_sha256_hex(&name) {
                continue;
            }
            let p = entry.path();
            if is_regular_non_symlink(&p.join("model.gguf"))
                && is_regular_non_symlink(&p.join("sidecar.json"))
            {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Finds the sole or newest valid CAS entry `(sha256_hex, model_path)`.
    pub fn default_model(&self) -> Option<(String, PathBuf)> {
        let entries = std::fs::read_dir(&self.root).ok()?;
        let mut found: Vec<(std::time::SystemTime, String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let dir = entry.path();
            let model_path = dir.join("model.gguf");
            let sidecar_path = dir.join("sidecar.json");
            if is_regular_non_symlink(&model_path) && is_regular_non_symlink(&sidecar_path) {
                let name = entry.file_name().to_string_lossy().into_owned();
                if is_valid_sha256_hex(&name) {
                    let mtime = std::fs::symlink_metadata(&model_path)
                        .and_then(|m| m.modified())
                        .unwrap_or(UNIX_EPOCH);
                    found.push((mtime, name, model_path));
                }
            }
        }
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
        found.into_iter().next().map(|(_, sha, path)| (sha, path))
    }

    /// Imports a single-file or sharded safetensors bundle directory into the CAS store.
    pub fn import_safetensors_bundle(
        &self,
        src_dir: &Path,
    ) -> Result<ModelImportResponse, LlmError> {
        import_safetensors_bundle(src_dir, &self.root, self.quota_gib)
    }

    /// Promotes a staged safetensors bundle directory via atomic same-mount `rename()`.
    pub fn import_safetensors_bundle_from_staging(
        &self,
        staged_dir: &Path,
    ) -> Result<ModelImportResponse, LlmError> {
        import_safetensors_bundle_move_from_staging(staged_dir, &self.root, self.quota_gib)
    }

    /// Imports a regular `.gguf` file or safetensors bundle directory by inspecting `path`.
    pub fn import_path(
        &self,
        path: &Path,
        move_from_staging: bool,
    ) -> Result<ModelImportResponse, LlmError> {
        validate_cas_path(path, "model import path")?;
        let meta = std::fs::symlink_metadata(path).map_err(|e| LlmError::TransportFailed {
            detail: format!("stat {}: {e}", path.display()),
        })?;
        if meta.file_type().is_symlink() {
            return Err(LlmError::WeightDigestMismatch {
                expected: "regular file or directory".to_owned(),
                actual: "symlink".to_owned(),
            });
        }
        if meta.file_type().is_dir() {
            if move_from_staging {
                self.import_safetensors_bundle_from_staging(path)
            } else {
                self.import_safetensors_bundle(path)
            }
        } else if meta.file_type().is_file() {
            if move_from_staging {
                self.import_from_staging(path)
            } else {
                self.import(path)
            }
        } else {
            Err(LlmError::WeightDigestMismatch {
                expected: "regular file or directory".to_owned(),
                actual: "non-regular".to_owned(),
            })
        }
    }

    /// Returns the bundle directory path for a 64-hex bundle SHA-256 digest.
    pub fn bundle_dir(&self, bundle_sha256: &str) -> PathBuf {
        self.root.join(bundle_sha256)
    }

    /// Verifies a stored safetensors bundle against its `bundle_sidecar.json`.
    pub fn verify_safetensors_bundle(
        &self,
        bundle_sha256: &str,
    ) -> Result<SafetensorsBundleSidecar, LlmError> {
        if !is_valid_sha256_hex(bundle_sha256) {
            return Err(LlmError::WeightDigestMismatch {
                expected: "64 lowercase hex bundle_sha256".to_owned(),
                actual: bundle_sha256.to_owned(),
            });
        }
        verify_safetensors_bundle(&self.bundle_dir(bundle_sha256))
    }

    /// Returns the count of complete `<bundle_sha256>/bundle_sidecar.json` entries.
    pub fn safetensors_bundle_count(&self) -> u32 {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return 0;
        };
        let mut count = 0u32;
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_valid_sha256_hex(&name) {
                continue;
            }
            if is_regular_non_symlink(&entry.path().join("bundle_sidecar.json")) {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Returns lexicographically sorted `(bundle_sha256, dir_path)` for all indexed bundles.
    pub fn list_safetensors_bundles(&self) -> Vec<(String, PathBuf)> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !is_valid_sha256_hex(&name) {
                continue;
            }
            let dir = entry.path();
            if is_regular_non_symlink(&dir.join("bundle_sidecar.json")) {
                out.push((name, dir));
            }
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }
}

/// Resolves the platform default GGUF weight cache directory.
pub fn default_weights_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("srx/weights");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join("Library/Application Support/srx/weights");
    }
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local).join("srx").join("weights");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/share/srx/weights");
    }
    std::env::temp_dir().join("srx-weights")
}

fn calibrated_estimated_mib(model_path: &Path, total_bytes: u64, ctx_tokens: u32) -> u32 {
    let store = crate::fit::default_calibration_path()
        .and_then(|p| crate::fit::CalibrationStore::load(&p).ok());
    crate::fit::predict_fit_calibrated(
        model_path,
        ctx_tokens,
        u32::MAX,
        crate::fit::DEFAULT_BANDWIDTH_GB_S,
        None,
        store.as_ref(),
    )
    .map(|e| e.total_mib)
    .unwrap_or_else(|_| estimate_model_mib(total_bytes, ctx_tokens))
}

/// Estimates runtime MiB footprint for `file_size_bytes` and `ctx_tokens`.
pub fn estimate_model_mib(file_size_bytes: u64, ctx_tokens: u32) -> u32 {
    let weights_mib = file_size_bytes
        .saturating_mul(5)
        .div_ceil(4)
        .div_ceil(1024 * 1024);
    let kv_mib = u64::from(ctx_tokens.div_ceil(1024)).saturating_mul(64);
    u32::try_from(weights_mib.saturating_add(kv_mib)).unwrap_or(u32::MAX)
}

fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

fn validate_cas_path(path: &Path, label: &str) -> Result<(), LlmError> {
    if path.as_os_str().is_empty() {
        return Err(LlmError::TransportFailed {
            detail: format!("{label} must not be empty"),
        });
    }
    if path
        .to_string_lossy()
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::TransportFailed {
            detail: format!("{label} contains control or BiDi override characters"),
        });
    }
    Ok(())
}

fn is_valid_commit_oid_hex(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_non_empty_meta_field(value: &str, label: &str) -> Result<(), LlmError> {
    if value.is_empty()
        || value
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("valid non-empty {label}"),
            actual: "empty or contains control/BiDi characters".to_owned(),
        });
    }
    Ok(())
}

/// Validates a sibling [`WeightProvenance`] record against its weight digest and trust tier.
pub fn validate_weight_provenance(
    prov: &WeightProvenance,
    expected_sha256: &str,
) -> Result<(), LlmError> {
    if prov.schema_version != HUB_PROVENANCE_SCHEMA_VERSION {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("provenance schema_version {HUB_PROVENANCE_SCHEMA_VERSION}"),
            actual: prov.schema_version.to_string(),
        });
    }
    if !is_valid_sha256_hex(expected_sha256) || !is_valid_sha256_hex(&prov.weight_sha256) {
        return Err(LlmError::WeightDigestMismatch {
            expected: "64 lowercase hex sha256".to_owned(),
            actual: prov.weight_sha256.clone(),
        });
    }
    if prov.weight_sha256 != expected_sha256 {
        return Err(LlmError::WeightDigestMismatch {
            expected: expected_sha256.to_owned(),
            actual: prov.weight_sha256.clone(),
        });
    }
    validate_non_empty_meta_field(&prov.mirror_origin, "mirror_origin")?;
    validate_non_empty_meta_field(&prov.license_spdx, "license_spdx")?;
    validate_non_empty_meta_field(&prov.chat_template_override, "chat_template_override")?;
    if let Some(oid) = &prov.commit_oid
        && !is_valid_commit_oid_hex(oid)
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "40 lowercase hex commit_oid".to_owned(),
            actual: oid.clone(),
        });
    }
    match prov.trust_rank {
        HubTrustTier::Blocked => {
            return Err(LlmError::WeightDigestMismatch {
                expected: "SignedManifest or UserPinned provenance".to_owned(),
                actual: "Blocked".to_owned(),
            });
        }
        HubTrustTier::SignedManifest => {
            let Some(m_sha) = &prov.manifest_sha256 else {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "manifest_sha256 for SignedManifest".to_owned(),
                    actual: "none".to_owned(),
                });
            };
            if !is_valid_sha256_hex(m_sha) {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "64 lowercase hex manifest_sha256".to_owned(),
                    actual: m_sha.clone(),
                });
            }
            let Some(key_id) = &prov.dsse_key_id else {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "dsse_key_id for SignedManifest".to_owned(),
                    actual: "none".to_owned(),
                });
            };
            validate_non_empty_meta_field(key_id, "dsse_key_id")?;
        }
        HubTrustTier::UserPinned => {
            if prov.manifest_sha256.is_some() {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "manifest_sha256 omitted for UserPinned".to_owned(),
                    actual: "present".to_owned(),
                });
            }
            if !prov
                .commit_oid
                .as_deref()
                .is_some_and(is_valid_commit_oid_hex)
            {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "40 lowercase hex commit_oid for UserPinned".to_owned(),
                    actual: prov.commit_oid.clone().unwrap_or_default(),
                });
            }
        }
    }
    Ok(())
}

/// Atomically writes sibling `<weights_dir>/<sha256>/provenance.json` (`0400`, `sidecar.json` unchanged).
pub fn write_weight_provenance(
    weights_dir: &Path,
    provenance: &WeightProvenance,
) -> Result<PathBuf, LlmError> {
    validate_cas_path(weights_dir, "weights_dir")?;
    validate_weight_provenance(provenance, &provenance.weight_sha256)?;
    let entry_dir = weights_dir.join(&provenance.weight_sha256);
    let model_dest = entry_dir.join("model.gguf");
    let verified = verify_model(&model_dest)?;
    if verified.sha256 != provenance.weight_sha256 {
        return Err(LlmError::WeightDigestMismatch {
            expected: verified.sha256,
            actual: provenance.weight_sha256.clone(),
        });
    }
    let prov_dest = entry_dir.join("provenance.json");
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_prov = entry_dir.join(format!(".provenance.json.tmp.{pid}.{seq}"));
    let bytes = serde_json::to_vec(provenance).map_err(|e| LlmError::TransportFailed {
        detail: format!("serialize provenance: {e}"),
    })?;
    if bytes.len() as u64 > MAX_SIDECAR_BYTES {
        return Err(LlmError::WeightDigestMismatch {
            expected: "provenance <= 64 KiB".to_owned(),
            actual: format!("{} bytes", bytes.len()),
        });
    }
    let write_res: Result<(), LlmError> = (|| {
        let mut f = create_temp_file(&tmp_prov)?;
        f.write_all(&bytes).map_err(|e| LlmError::TransportFailed {
            detail: format!("write temp provenance: {e}"),
        })?;
        f.sync_all().map_err(|e| LlmError::TransportFailed {
            detail: format!("fsync temp provenance: {e}"),
        })?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_prov, std::fs::Permissions::from_mode(0o400)).map_err(
                |e| LlmError::TransportFailed {
                    detail: format!("chmod temp provenance: {e}"),
                },
            )?;
        }
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_prov);
        return Err(err);
    }
    if let Err(e) = std::fs::rename(&tmp_prov, &prov_dest) {
        let _ = std::fs::remove_file(&tmp_prov);
        return Err(LlmError::TransportFailed {
            detail: format!("rename provenance: {e}"),
        });
    }
    Ok(prov_dest)
}

/// Reads sibling `provenance.json` beside `model_path`; returns `Ok(None)` for legacy imports.
pub fn read_weight_provenance(model_path: &Path) -> Result<Option<WeightProvenance>, LlmError> {
    validate_cas_path(model_path, "model_path")?;
    let parent = model_path
        .parent()
        .ok_or_else(|| LlmError::WeightDigestMismatch {
            expected: "CAS parent dir".to_owned(),
            actual: "none".to_owned(),
        })?;
    let prov_path = parent.join("provenance.json");
    match std::fs::symlink_metadata(&prov_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "regular provenance.json".to_owned(),
                    actual: "symlink or non-regular".to_owned(),
                });
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(LlmError::WeightDigestMismatch {
                expected: "readable provenance.json".to_owned(),
                actual: e.to_string(),
            });
        }
    }
    let file = open_regular_nofollow(&prov_path)?;
    let mut bytes = Vec::new();
    file.take(MAX_SIDECAR_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "provenance bytes".to_owned(),
            actual: e.to_string(),
        })?;
    if bytes.len() as u64 > MAX_SIDECAR_BYTES {
        return Err(LlmError::WeightDigestMismatch {
            expected: "provenance <= 64 KiB".to_owned(),
            actual: format!("{} bytes", bytes.len()),
        });
    }
    let prov: WeightProvenance =
        serde_json::from_slice(&bytes).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "valid provenance JSON".to_owned(),
            actual: e.to_string(),
        })?;
    let expected_sha = parent
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&prov.weight_sha256);
    validate_weight_provenance(&prov, expected_sha)?;
    Ok(Some(prov))
}

/// Imports a `.gguf` file and atomically records sibling `provenance.json` (`0400`).
pub fn import_model_with_provenance(
    src: &Path,
    weights_dir: &Path,
    quota_gib: u32,
    provenance: &WeightProvenance,
) -> Result<ModelImportResponse, LlmError> {
    validate_weight_provenance(provenance, &provenance.weight_sha256)?;
    let imported = import_model(src, weights_dir, quota_gib)?;
    if imported.sha256 != provenance.weight_sha256 {
        return Err(LlmError::WeightDigestMismatch {
            expected: provenance.weight_sha256.clone(),
            actual: imported.sha256,
        });
    }
    let _ = write_weight_provenance(weights_dir, provenance)?;
    Ok(imported)
}

/// Promotes a pre-staged `.gguf` file into `WeightCasStore` via atomic same-mount `rename()`
/// (zero redundant byte copy; falls back to `import_model` + unlink only on `EXDEV`, `ADR-0016`).
pub fn import_model_move_from_staging(
    staged: &Path,
    weights_dir: &Path,
    quota_gib: u32,
) -> Result<ModelImportResponse, LlmError> {
    validate_cas_path(staged, "staged model path")?;
    validate_cas_path(weights_dir, "weights_dir")?;
    let src_meta = std::fs::symlink_metadata(staged).map_err(|e| LlmError::TransportFailed {
        detail: format!("stat {}: {e}", staged.display()),
    })?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular file".to_owned(),
            actual: "symlink or non-regular".to_owned(),
        });
    }

    let mut reader = open_regular_nofollow(staged)?;
    let pre_meta = reader.metadata().map_err(|e| LlmError::TransportFailed {
        detail: format!("fstat staged model: {e}"),
    })?;
    let (pre_dev, pre_ino, _) = extract_stat_tuple(&pre_meta);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre_meta.nlink() != 1 {
            return Err(LlmError::WeightDigestMismatch {
                expected: "single-link staged regular file".to_owned(),
                actual: format!("nlink={}", pre_meta.nlink()),
            });
        }
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUF_BYTES];
    let mut total_bytes = 0u64;
    let mut magic = [0u8; 4];
    let mut magic_filled = 0usize;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("read {}: {e}", staged.display()),
            })?;
        if n == 0 {
            break;
        }
        if magic_filled < 4 {
            let take = (4 - magic_filled).min(n);
            magic[magic_filled..magic_filled + take].copy_from_slice(&buf[..take]);
            magic_filled += take;
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }
    reader.sync_all().map_err(|e| LlmError::TransportFailed {
        detail: format!("fsync staged model: {e}"),
    })?;

    if total_bytes == 0 || magic_filled < 4 || &magic != GGUF_MAGIC {
        drop(reader);
        return Err(LlmError::TransportFailed {
            detail: "staged file is empty or missing 4-byte GGUF magic".to_owned(),
        });
    }
    let sha_bytes = hasher.finalize();
    let sha256_hex: String = sha_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let entry_dir = weights_dir.join(&sha256_hex);
    let model_dest = entry_dir.join("model.gguf");
    let sidecar_dest = entry_dir.join("sidecar.json");

    if let Ok(sc) = verify_model(&model_dest)
        && sc.sha256 == sha256_hex
        && sc.byte_size == total_bytes
    {
        drop(reader);
        let _ = std::fs::remove_file(staged);
        let estimated_mib = calibrated_estimated_mib(&model_dest, total_bytes, DEFAULT_CTX_TOKENS);
        return Ok(ModelImportResponse {
            sha256: sha256_hex,
            bytes: total_bytes,
            estimated_mib,
        });
    }

    let quota_bytes = u64::from(quota_gib).saturating_mul(1_073_741_824);
    let current_bytes = sum_cas_model_bytes(weights_dir);
    if current_bytes.saturating_add(total_bytes) > quota_bytes {
        drop(reader);
        let req_mb = u32::try_from(
            current_bytes
                .saturating_add(total_bytes)
                .div_ceil(1_048_576),
        )
        .unwrap_or(u32::MAX);
        let cap_mb = u32::try_from(quota_bytes / 1_048_576).unwrap_or(u32::MAX);
        return Err(LlmError::InsufficientMemory {
            required_mb: req_mb,
            budget_mb: cap_mb,
        });
    }

    ensure_private_dir(weights_dir)?;
    ensure_private_dir(&entry_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        reader
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("chmod staged model: {e}"),
            })?;
    }
    drop(reader);

    if let Ok(dest_meta) = std::fs::symlink_metadata(&model_dest)
        && (dest_meta.file_type().is_symlink() || !dest_meta.file_type().is_file())
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular or absent model.gguf destination".to_owned(),
            actual: "symlink or non-regular".to_owned(),
        });
    }

    if let Err(rename_err) = std::fs::rename(staged, &model_dest) {
        #[cfg(unix)]
        let is_exdev = rename_err.raw_os_error() == Some(rustix::io::Errno::XDEV.raw_os_error());
        #[cfg(not(unix))]
        let is_exdev = false;
        if is_exdev {
            let resp = import_model(staged, weights_dir, quota_gib)?;
            let _ = std::fs::remove_file(staged);
            return Ok(resp);
        }
        return Err(LlmError::TransportFailed {
            detail: format!("atomic rename staged model: {rename_err}"),
        });
    }

    let meta = std::fs::symlink_metadata(&model_dest).map_err(|e| LlmError::TransportFailed {
        detail: format!("stat moved model: {e}"),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() != total_bytes {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("regular moved model ({total_bytes} bytes)"),
            actual: format!("len={}", meta.len()),
        });
    }
    let (dev, ino, mtime_ns) = extract_stat_tuple(&meta);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || (dev, ino) != (pre_dev, pre_ino) {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("dev={pre_dev} ino={pre_ino} nlink=1"),
                actual: format!("dev={dev} ino={ino} nlink={}", meta.nlink()),
            });
        }
    }
    let _ = (pre_dev, pre_ino);
    let sidecar = WeightSidecar {
        sha256: sha256_hex.clone(),
        dev,
        ino,
        byte_size: meta.len(),
        mtime_ns,
    };
    let sidecar_bytes = serde_json::to_vec(&sidecar).map_err(|e| LlmError::TransportFailed {
        detail: format!("serialize sidecar: {e}"),
    })?;
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_sidecar = entry_dir.join(format!(".sidecar.json.tmp.{pid}.{seq}"));
    let mut sc_file = create_temp_file(&tmp_sidecar)?;
    sc_file
        .write_all(&sidecar_bytes)
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("write temp sidecar: {e}"),
        })?;
    sc_file.sync_all().map_err(|e| LlmError::TransportFailed {
        detail: format!("fsync temp sidecar: {e}"),
    })?;
    drop(sc_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_sidecar, std::fs::Permissions::from_mode(0o400)).map_err(
            |e| LlmError::TransportFailed {
                detail: format!("chmod temp sidecar: {e}"),
            },
        )?;
    }
    std::fs::rename(&tmp_sidecar, &sidecar_dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_sidecar);
        LlmError::TransportFailed {
            detail: format!("rename sidecar: {e}"),
        }
    })?;
    let estimated_mib = calibrated_estimated_mib(&model_dest, total_bytes, DEFAULT_CTX_TOKENS);
    Ok(ModelImportResponse {
        sha256: sha256_hex,
        bytes: total_bytes,
        estimated_mib,
    })
}

/// Imports a `.gguf` file into `<weights_dir>/<sha256_hex>/model.gguf` with a `sidecar.json`.
pub fn import_model(
    src: &Path,
    weights_dir: &Path,
    quota_gib: u32,
) -> Result<ModelImportResponse, LlmError> {
    validate_cas_path(src, "source model path")?;
    validate_cas_path(weights_dir, "weights_dir")?;
    let src_meta = std::fs::symlink_metadata(src).map_err(|e| LlmError::TransportFailed {
        detail: format!("stat {}: {e}", src.display()),
    })?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular file".to_owned(),
            actual: "symlink or non-regular".to_owned(),
        });
    }

    let mut reader = open_regular_nofollow(src)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_BUF_BYTES];
    let mut total_bytes = 0u64;
    let mut magic = [0u8; 4];
    let mut magic_filled = 0usize;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("read {}: {e}", src.display()),
            })?;
        if n == 0 {
            break;
        }
        if magic_filled < 4 {
            let take = (4 - magic_filled).min(n);
            magic[magic_filled..magic_filled + take].copy_from_slice(&buf[..take]);
            magic_filled += take;
        }
        hasher.update(&buf[..n]);
        total_bytes = total_bytes.saturating_add(n as u64);
    }
    if total_bytes == 0 || magic_filled < 4 || &magic != GGUF_MAGIC {
        return Err(LlmError::TransportFailed {
            detail: "source file is empty or missing 4-byte GGUF magic".to_owned(),
        });
    }
    let sha_bytes = hasher.finalize();
    let sha256_hex: String = sha_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let entry_dir = weights_dir.join(&sha256_hex);
    let model_dest = entry_dir.join("model.gguf");
    let sidecar_dest = entry_dir.join("sidecar.json");

    // Reject symlinked or non-directory weights_dir before any reads or writes.
    if let Ok(meta) = std::fs::symlink_metadata(weights_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular directory".to_owned(),
            actual: "symlink or non-directory".to_owned(),
        });
    }

    // Idempotent re-import bypasses quota checks only when existing model+sidecar verify cleanly.
    if let Ok(sc) = verify_model(&model_dest)
        && sc.sha256 == sha256_hex
        && sc.byte_size == total_bytes
    {
        let estimated_mib = calibrated_estimated_mib(&model_dest, total_bytes, DEFAULT_CTX_TOKENS);
        return Ok(ModelImportResponse {
            sha256: sha256_hex,
            bytes: total_bytes,
            estimated_mib,
        });
    }

    let quota_bytes = u64::from(quota_gib).saturating_mul(1_073_741_824);
    let current_bytes = sum_cas_model_bytes(weights_dir);
    if current_bytes.saturating_add(total_bytes) > quota_bytes {
        let req_mb = u32::try_from(
            current_bytes
                .saturating_add(total_bytes)
                .div_ceil(1_048_576),
        )
        .unwrap_or(u32::MAX);
        let cap_mb = u32::try_from(quota_bytes / 1_048_576).unwrap_or(u32::MAX);
        return Err(LlmError::InsufficientMemory {
            required_mb: req_mb,
            budget_mb: cap_mb,
        });
    }

    ensure_private_dir(weights_dir)?;
    check_free_disk_space(weights_dir, total_bytes)?;
    ensure_private_dir(&entry_dir)?;

    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_model = entry_dir.join(format!(".model.gguf.tmp.{pid}.{seq}"));
    let tmp_sidecar = entry_dir.join(format!(".sidecar.json.tmp.{pid}.{seq}"));

    let mut src_copy = open_regular_nofollow(src)?;
    let mut dst_file = create_temp_file(&tmp_model)?;
    let mut copy_hasher = Sha256::new();
    let mut copied_bytes = 0u64;
    let copy_res: Result<(u64, u64, i64, u64), LlmError> = (|| {
        loop {
            let n = src_copy
                .read(&mut buf)
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("copy read: {e}"),
                })?;
            if n == 0 {
                break;
            }
            copy_hasher.update(&buf[..n]);
            copied_bytes = copied_bytes.saturating_add(n as u64);
            dst_file
                .write_all(&buf[..n])
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("copy write: {e}"),
                })?;
        }
        let copy_sha_bytes = copy_hasher.finalize();
        let copy_sha256: String = copy_sha_bytes.iter().map(|b| format!("{b:02x}")).collect();
        if copied_bytes != total_bytes || copy_sha256 != sha256_hex {
            return Err(LlmError::WeightDigestMismatch {
                expected: sha256_hex.clone(),
                actual: copy_sha256,
            });
        }
        dst_file.sync_all().map_err(|e| LlmError::TransportFailed {
            detail: format!("fsync temp model: {e}"),
        })?;
        let meta = dst_file.metadata().map_err(|e| LlmError::TransportFailed {
            detail: format!("fstat temp model: {e}"),
        })?;
        let (dev, ino, mtime_ns) = extract_stat_tuple(&meta);
        Ok((dev, ino, mtime_ns, meta.len()))
    })();
    drop(dst_file);

    let (dev, ino, mtime_ns, byte_size) = match copy_res {
        Ok(tuple) => tuple,
        Err(err) => {
            let _ = std::fs::remove_file(&tmp_model);
            return Err(err);
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = std::fs::set_permissions(&tmp_model, std::fs::Permissions::from_mode(0o400))
        {
            let _ = std::fs::remove_file(&tmp_model);
            return Err(LlmError::TransportFailed {
                detail: format!("chmod temp model: {e}"),
            });
        }
    }

    let sidecar = WeightSidecar {
        sha256: sha256_hex.clone(),
        dev,
        ino,
        byte_size,
        mtime_ns,
    };
    let sidecar_bytes = match serde_json::to_vec(&sidecar) {
        Ok(b) => b,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp_model);
            return Err(LlmError::TransportFailed {
                detail: format!("serialize sidecar: {e}"),
            });
        }
    };
    let sc_write_res: Result<(), LlmError> = (|| {
        let mut sc_file = create_temp_file(&tmp_sidecar)?;
        sc_file
            .write_all(&sidecar_bytes)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("write temp sidecar: {e}"),
            })?;
        sc_file.sync_all().map_err(|e| LlmError::TransportFailed {
            detail: format!("fsync temp sidecar: {e}"),
        })?;
        drop(sc_file);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp_sidecar, std::fs::Permissions::from_mode(0o400))
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("chmod temp sidecar: {e}"),
                })?;
        }
        Ok(())
    })();
    if let Err(err) = sc_write_res {
        let _ = std::fs::remove_file(&tmp_sidecar);
        let _ = std::fs::remove_file(&tmp_model);
        return Err(err);
    }

    if let Err(e) = std::fs::rename(&tmp_model, &model_dest) {
        let _ = std::fs::remove_file(&tmp_sidecar);
        let _ = std::fs::remove_file(&tmp_model);
        return Err(LlmError::TransportFailed {
            detail: format!("rename model: {e}"),
        });
    }
    if let Err(e) = std::fs::rename(&tmp_sidecar, &sidecar_dest) {
        let _ = std::fs::remove_file(&tmp_sidecar);
        return Err(LlmError::TransportFailed {
            detail: format!("rename sidecar: {e}"),
        });
    }

    let estimated_mib = calibrated_estimated_mib(&model_dest, total_bytes, DEFAULT_CTX_TOKENS);
    Ok(ModelImportResponse {
        sha256: sha256_hex,
        bytes: total_bytes,
        estimated_mib,
    })
}

/// Fast `<5 ms` symlink + sidecar `(dev, ino, byte_size, mtime_ns)` verification.
pub fn verify_model(model_path: &Path) -> Result<WeightSidecar, LlmError> {
    validate_cas_path(model_path, "model_path").map_err(|e| LlmError::WeightDigestMismatch {
        expected: "valid non-empty model path without control or BiDi characters".to_owned(),
        actual: e.to_string(),
    })?;
    let model_meta =
        std::fs::symlink_metadata(model_path).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "readable model.gguf".to_owned(),
            actual: e.to_string(),
        })?;
    if model_meta.file_type().is_symlink() || !model_meta.file_type().is_file() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular file".to_owned(),
            actual: "symlink or non-regular".to_owned(),
        });
    }
    let parent = model_path
        .parent()
        .ok_or_else(|| LlmError::WeightDigestMismatch {
            expected: "CAS parent dir".to_owned(),
            actual: "none".to_owned(),
        })?;
    let parent_meta =
        std::fs::symlink_metadata(parent).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "regular CAS parent dir".to_owned(),
            actual: e.to_string(),
        })?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular CAS parent dir".to_owned(),
            actual: "symlink or non-directory".to_owned(),
        });
    }
    let sidecar_path = parent.join("sidecar.json");
    let sc_meta =
        std::fs::symlink_metadata(&sidecar_path).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "readable sidecar.json".to_owned(),
            actual: e.to_string(),
        })?;
    if sc_meta.file_type().is_symlink() || !sc_meta.file_type().is_file() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular sidecar file".to_owned(),
            actual: "symlink or non-regular".to_owned(),
        });
    }

    let model_file = open_regular_nofollow(model_path)?;
    let fmeta = model_file
        .metadata()
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "model fstat".to_owned(),
            actual: e.to_string(),
        })?;
    drop(model_file);

    let sc_file = open_regular_nofollow(&sidecar_path)?;
    let mut sc_bytes = Vec::new();
    sc_file
        .take(MAX_SIDECAR_BYTES + 1)
        .read_to_end(&mut sc_bytes)
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "sidecar bytes".to_owned(),
            actual: e.to_string(),
        })?;
    if sc_bytes.len() as u64 > MAX_SIDECAR_BYTES {
        return Err(LlmError::WeightDigestMismatch {
            expected: "sidecar <= 64 KiB".to_owned(),
            actual: format!("{} bytes", sc_bytes.len()),
        });
    }
    let sidecar: WeightSidecar =
        serde_json::from_slice(&sc_bytes).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "valid sidecar JSON".to_owned(),
            actual: e.to_string(),
        })?;
    if !is_valid_sha256_hex(&sidecar.sha256) {
        return Err(LlmError::WeightDigestMismatch {
            expected: "64 lowercase hex sha256".to_owned(),
            actual: sidecar.sha256,
        });
    }
    if let Some(parent_name) = parent.file_name().and_then(|n| n.to_str())
        && parent_name.len() == 64
        && parent_name.bytes().all(|b| b.is_ascii_hexdigit())
        && !parent_name.eq_ignore_ascii_case(&sidecar.sha256)
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: parent_name.to_owned(),
            actual: sidecar.sha256,
        });
    }

    let (dev, ino, mtime_ns) = extract_stat_tuple(&fmeta);
    let size = fmeta.len();
    #[cfg(unix)]
    let ok = dev == sidecar.dev
        && ino == sidecar.ino
        && size == sidecar.byte_size
        && mtime_ns == sidecar.mtime_ns;
    #[cfg(not(unix))]
    let ok = size == sidecar.byte_size && mtime_ns == sidecar.mtime_ns;

    if !ok {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!(
                "dev={} ino={} size={} mtime_ns={}",
                sidecar.dev, sidecar.ino, sidecar.byte_size, sidecar.mtime_ns
            ),
            actual: format!("dev={dev} ino={ino} size={size} mtime_ns={mtime_ns}"),
        });
    }
    Ok(sidecar)
}

fn open_regular_nofollow(path: &Path) -> Result<std::fs::File, LlmError> {
    #[cfg(unix)]
    {
        use rustix::fs::{Mode, OFlags, openat};
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let parent_meta =
            std::fs::symlink_metadata(parent).map_err(|e| LlmError::WeightDigestMismatch {
                expected: "regular non-symlink parent dir".to_owned(),
                actual: e.to_string(),
            })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(LlmError::WeightDigestMismatch {
                expected: "regular non-symlink parent dir".to_owned(),
                actual: "symlink or non-directory".to_owned(),
            });
        }
        let name = path
            .file_name()
            .ok_or_else(|| LlmError::WeightDigestMismatch {
                expected: "file name".to_owned(),
                actual: "missing".to_owned(),
            })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            parent,
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "directory open".to_owned(),
            actual: e.to_string(),
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "regular non-symlink file".to_owned(),
            actual: e.to_string(),
        })?;
        let file = std::fs::File::from(fd);
        let meta = file
            .metadata()
            .map_err(|e| LlmError::WeightDigestMismatch {
                expected: "regular file metadata".to_owned(),
                actual: e.to_string(),
            })?;
        if !meta.file_type().is_file() {
            return Err(LlmError::WeightDigestMismatch {
                expected: "regular file".to_owned(),
                actual: "non-regular file".to_owned(),
            });
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let link_meta =
            std::fs::symlink_metadata(path).map_err(|e| LlmError::WeightDigestMismatch {
                expected: "regular non-symlink file".to_owned(),
                actual: e.to_string(),
            })?;
        if link_meta.file_type().is_symlink() || !link_meta.file_type().is_file() {
            return Err(LlmError::WeightDigestMismatch {
                expected: "regular non-symlink file".to_owned(),
                actual: "symlink or non-regular file".to_owned(),
            });
        }
        let file = std::fs::File::open(path).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "readable file".to_owned(),
            actual: e.to_string(),
        })?;
        let meta = file
            .metadata()
            .map_err(|e| LlmError::WeightDigestMismatch {
                expected: "regular file metadata".to_owned(),
                actual: e.to_string(),
            })?;
        if !meta.file_type().is_file() {
            return Err(LlmError::WeightDigestMismatch {
                expected: "regular file".to_owned(),
                actual: "non-regular file".to_owned(),
            });
        }
        Ok(file)
    }
}

fn extract_stat_tuple(meta: &std::fs::Metadata) -> (u64, u64, i64) {
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| i64::try_from(d.as_nanos()).ok())
        .unwrap_or(0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.dev(), meta.ino(), mtime_ns)
    }
    #[cfg(not(unix))]
    {
        (0, 0, mtime_ns)
    }
}

fn validate_bundle_filename(name: &str, require_safetensors_ext: bool) -> Result<(), LlmError> {
    if name.is_empty()
        || name.len() > MAX_BUNDLE_FILENAME_BYTES
        || name.starts_with('.')
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || !name
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "safe flat bundle filename".to_owned(),
            actual: name.to_owned(),
        });
    }
    if require_safetensors_ext
        && (!name.ends_with(".safetensors") || name.len() <= ".safetensors".len())
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "*.safetensors shard filename".to_owned(),
            actual: name.to_owned(),
        });
    }
    Ok(())
}

fn compute_safetensors_bundle_sha256(entries: &[(String, String, u64)]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(SAFETENSORS_BUNDLE_DOMAIN);
    for (name, sha256, byte_size) in entries {
        hasher.update(name.as_bytes());
        hasher.update([0u8]);
        hasher.update(sha256.as_bytes());
        hasher.update([0u8]);
        hasher.update(byte_size.to_string().as_bytes());
        hasher.update(*b"\n");
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

type StatTuple = (u64, u64, i64);

fn validate_and_hash_safetensors_shard(path: &Path) -> Result<(String, u64, StatTuple), LlmError> {
    let mut reader = open_regular_nofollow(path)?;
    let fmeta = reader.metadata().map_err(|e| LlmError::TransportFailed {
        detail: format!("stat shard {}: {e}", path.display()),
    })?;
    let file_len = fmeta.len();
    if file_len < 10 {
        return Err(LlmError::WeightDigestMismatch {
            expected: "safetensors shard >= 10 bytes".to_owned(),
            actual: format!("{file_len} bytes"),
        });
    }
    let mut len_buf = [0u8; 8];
    reader
        .read_exact(&mut len_buf)
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("read safetensors header length {}: {e}", path.display()),
        })?;
    let header_len = u64::from_le_bytes(len_buf);
    if !(2..=MAX_SAFETENSORS_HEADER_BYTES).contains(&header_len) {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("safetensors header length 2..={MAX_SAFETENSORS_HEADER_BYTES}"),
            actual: header_len.to_string(),
        });
    }
    let header_end = 8u64
        .checked_add(header_len)
        .filter(|&end| end <= file_len)
        .ok_or_else(|| LlmError::WeightDigestMismatch {
            expected: "safetensors header within file bounds".to_owned(),
            actual: format!("header_len={header_len} file_len={file_len}"),
        })?;
    let header_size = usize::try_from(header_len).map_err(|_| LlmError::WeightDigestMismatch {
        expected: "header length fits in usize".to_owned(),
        actual: header_len.to_string(),
    })?;
    let mut header_buf = vec![0u8; header_size];
    reader
        .read_exact(&mut header_buf)
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("read safetensors header {}: {e}", path.display()),
        })?;
    let header_val: serde_json::Value =
        serde_json::from_slice(&header_buf).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "valid UTF-8 JSON safetensors header".to_owned(),
            actual: e.to_string(),
        })?;
    let header_obj = header_val
        .as_object()
        .ok_or_else(|| LlmError::WeightDigestMismatch {
            expected: "safetensors header JSON object".to_owned(),
            actual: "non-object".to_owned(),
        })?;
    let data_len = file_len - header_end;
    let mut tensor_count = 0usize;
    for (tensor_name, val) in header_obj {
        let obj = val
            .as_object()
            .ok_or_else(|| LlmError::WeightDigestMismatch {
                expected: format!("object entry for {tensor_name}"),
                actual: "non-object".to_owned(),
            })?;
        if tensor_name == "__metadata__" {
            continue;
        }
        tensor_count = tensor_count.saturating_add(1);
        if !obj
            .get("dtype")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
        {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("non-empty dtype for {tensor_name}"),
                actual: "missing or invalid".to_owned(),
            });
        }
        let shape = obj.get("shape").and_then(|v| v.as_array()).ok_or_else(|| {
            LlmError::WeightDigestMismatch {
                expected: format!("shape array for {tensor_name}"),
                actual: "missing or invalid".to_owned(),
            }
        })?;
        if shape.iter().any(|dim| dim.as_u64().is_none()) {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("unsigned integer shape dims for {tensor_name}"),
                actual: "invalid dimension".to_owned(),
            });
        }
        let offsets = obj
            .get("data_offsets")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == 2)
            .ok_or_else(|| LlmError::WeightDigestMismatch {
                expected: format!("2-element data_offsets for {tensor_name}"),
                actual: "missing or invalid".to_owned(),
            })?;
        let (Some(start), Some(end)) = (offsets[0].as_u64(), offsets[1].as_u64()) else {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("unsigned data_offsets for {tensor_name}"),
                actual: "invalid offset".to_owned(),
            });
        };
        if start > end || end > data_len {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("0 <= start <= end <= {data_len} for {tensor_name}"),
                actual: format!("[{start}, {end}]"),
            });
        }
    }
    if tensor_count == 0 {
        return Err(LlmError::WeightDigestMismatch {
            expected: "at least one tensor entry in safetensors shard".to_owned(),
            actual: "0 tensors".to_owned(),
        });
    }

    let mut hasher = Sha256::new();
    hasher.update(len_buf);
    hasher.update(&header_buf);
    let mut total_read = header_end;
    let mut buf = [0u8; HASH_BUF_BYTES];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| LlmError::TransportFailed {
                detail: format!("hash shard {}: {e}", path.display()),
            })?;
        if n == 0 {
            break;
        }
        total_read =
            total_read
                .checked_add(n as u64)
                .ok_or_else(|| LlmError::WeightDigestMismatch {
                    expected: file_len.to_string(),
                    actual: "overflow".to_owned(),
                })?;
        hasher.update(&buf[..n]);
    }
    if total_read != file_len {
        return Err(LlmError::WeightDigestMismatch {
            expected: file_len.to_string(),
            actual: total_read.to_string(),
        });
    }
    let (dev, ino, mtime_ns) = extract_stat_tuple(&fmeta);
    let sha256_hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((sha256_hex, file_len, (dev, ino, mtime_ns)))
}

fn validate_and_hash_json_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<(String, u64, StatTuple, serde_json::Value), LlmError> {
    let reader = open_regular_nofollow(path)?;
    let meta = reader.metadata().map_err(|e| LlmError::TransportFailed {
        detail: format!("stat {label}: {e}"),
    })?;
    let stat_tuple = extract_stat_tuple(&meta);
    if meta.len() > max_bytes {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("{label} <= {max_bytes} bytes"),
            actual: format!("{} bytes", meta.len()),
        });
    }
    let mut bytes = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| LlmError::TransportFailed {
            detail: format!("read {label}: {e}"),
        })?;
    if bytes.len() as u64 > max_bytes {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("{label} <= {max_bytes} bytes"),
            actual: format!("{} bytes", bytes.len()),
        });
    }
    let value: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|e| LlmError::WeightDigestMismatch {
            expected: format!("valid JSON in {label}"),
            actual: e.to_string(),
        })?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let sha256_hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok((sha256_hex, bytes.len() as u64, stat_tuple, value))
}

struct PlannedBundleFile {
    name: String,
    sha256: String,
    byte_size: u64,
    dev: u64,
    ino: u64,
    mtime_ns: i64,
}

struct PlannedSafetensorsBundle {
    files: Vec<PlannedBundleFile>,
    index_file: Option<String>,
    shard_count: u32,
    total_bytes: u64,
    bundle_sha256: String,
}

fn plan_safetensors_bundle(src_dir: &Path) -> Result<PlannedSafetensorsBundle, LlmError> {
    let src_meta = std::fs::symlink_metadata(src_dir).map_err(|e| LlmError::TransportFailed {
        detail: format!("stat {}: {e}", src_dir.display()),
    })?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular source directory".to_owned(),
            actual: "symlink or non-directory".to_owned(),
        });
    }

    let mut planned: Vec<PlannedBundleFile> = Vec::new();
    let mut shard_names: BTreeSet<String> = BTreeSet::new();
    let index_name = "model.safetensors.index.json";
    let index_path = src_dir.join(index_name);
    let index_file = match std::fs::symlink_metadata(&index_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "regular model.safetensors.index.json".to_owned(),
                    actual: "symlink or non-regular".to_owned(),
                });
            }
            let (idx_sha, idx_bytes, (dev, ino, mtime_ns), idx_val) =
                validate_and_hash_json_file(&index_path, MAX_SAFETENSORS_INDEX_BYTES, index_name)?;
            let weight_map = idx_val
                .get("weight_map")
                .and_then(|v| v.as_object())
                .ok_or_else(|| LlmError::WeightDigestMismatch {
                    expected: "weight_map object in model.safetensors.index.json".to_owned(),
                    actual: "missing or invalid".to_owned(),
                })?;
            if weight_map.is_empty() || weight_map.len() > MAX_SAFETENSORS_WEIGHT_MAP_ENTRIES {
                return Err(LlmError::WeightDigestMismatch {
                    expected: format!(
                        "1..={MAX_SAFETENSORS_WEIGHT_MAP_ENTRIES} weight_map entries"
                    ),
                    actual: weight_map.len().to_string(),
                });
            }
            for (tensor_name, shard_val) in weight_map {
                let shard = shard_val
                    .as_str()
                    .ok_or_else(|| LlmError::WeightDigestMismatch {
                        expected: format!("shard string for {tensor_name}"),
                        actual: "non-string".to_owned(),
                    })?;
                validate_bundle_filename(shard, true)?;
                shard_names.insert(shard.to_owned());
            }
            if shard_names.is_empty() || shard_names.len() > MAX_SAFETENSORS_SHARDS {
                return Err(LlmError::WeightDigestMismatch {
                    expected: format!("1..={MAX_SAFETENSORS_SHARDS} shards"),
                    actual: shard_names.len().to_string(),
                });
            }
            planned.push(PlannedBundleFile {
                name: index_name.to_owned(),
                sha256: idx_sha,
                byte_size: idx_bytes,
                dev,
                ino,
                mtime_ns,
            });
            Some(index_name.to_owned())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let single_name = "model.safetensors";
            let single_path = src_dir.join(single_name);
            let meta = std::fs::symlink_metadata(&single_path).map_err(|err| {
                LlmError::TransportFailed {
                    detail: format!("stat {}: {err}", single_path.display()),
                }
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(LlmError::WeightDigestMismatch {
                    expected: "regular model.safetensors".to_owned(),
                    actual: "symlink or non-regular".to_owned(),
                });
            }
            shard_names.insert(single_name.to_owned());
            None
        }
        Err(e) => {
            return Err(LlmError::TransportFailed {
                detail: format!("stat {}: {e}", index_path.display()),
            });
        }
    };

    for shard in &shard_names {
        let (sha, byte_len, (dev, ino, mtime_ns)) =
            validate_and_hash_safetensors_shard(&src_dir.join(shard))?;
        planned.push(PlannedBundleFile {
            name: shard.clone(),
            sha256: sha,
            byte_size: byte_len,
            dev,
            ino,
            mtime_ns,
        });
    }

    for &(companion_name, max_bytes) in SAFETENSORS_COMPANION_FILES {
        let companion_path = src_dir.join(companion_name);
        match std::fs::symlink_metadata(&companion_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(LlmError::WeightDigestMismatch {
                        expected: format!("regular {companion_name}"),
                        actual: "symlink or non-regular".to_owned(),
                    });
                }
                let (sha, byte_len, (dev, ino, mtime_ns), _) =
                    validate_and_hash_json_file(&companion_path, max_bytes, companion_name)?;
                planned.push(PlannedBundleFile {
                    name: companion_name.to_owned(),
                    sha256: sha,
                    byte_size: byte_len,
                    dev,
                    ino,
                    mtime_ns,
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(LlmError::TransportFailed {
                    detail: format!("stat {}: {e}", companion_path.display()),
                });
            }
        }
    }

    planned.sort_by(|a, b| a.name.cmp(&b.name));
    let mut total_bytes = 0u64;
    for pf in &planned {
        total_bytes = total_bytes.checked_add(pf.byte_size).ok_or_else(|| {
            LlmError::WeightDigestMismatch {
                expected: "bundle total_bytes fits in u64".to_owned(),
                actual: "overflow".to_owned(),
            }
        })?;
    }
    let shard_count =
        u32::try_from(shard_names.len()).map_err(|_| LlmError::WeightDigestMismatch {
            expected: "shard_count fits in u32".to_owned(),
            actual: shard_names.len().to_string(),
        })?;
    let digest_inputs: Vec<(String, String, u64)> = planned
        .iter()
        .map(|pf| (pf.name.clone(), pf.sha256.clone(), pf.byte_size))
        .collect();
    let bundle_sha256 = compute_safetensors_bundle_sha256(&digest_inputs);

    Ok(PlannedSafetensorsBundle {
        files: planned,
        index_file,
        shard_count,
        total_bytes,
        bundle_sha256,
    })
}

fn write_bundle_sidecar_atomic(
    entry_dir: &Path,
    sidecar: &SafetensorsBundleSidecar,
) -> Result<(), LlmError> {
    let sidecar_bytes = serde_json::to_vec(sidecar).map_err(|e| LlmError::TransportFailed {
        detail: format!("serialize bundle_sidecar.json: {e}"),
    })?;
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_sidecar = entry_dir.join(format!(".bundle_sidecar.json.tmp.{pid}.{seq}"));
    let sidecar_dest = entry_dir.join("bundle_sidecar.json");
    let mut sc_file = create_temp_file(&tmp_sidecar)?;
    let write_res = sc_file
        .write_all(&sidecar_bytes)
        .and_then(|()| sc_file.sync_all());
    drop(sc_file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_sidecar);
        return Err(LlmError::TransportFailed {
            detail: format!("write temp bundle_sidecar.json: {e}"),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) =
            std::fs::set_permissions(&tmp_sidecar, std::fs::Permissions::from_mode(0o400))
        {
            let _ = std::fs::remove_file(&tmp_sidecar);
            return Err(LlmError::TransportFailed {
                detail: format!("chmod temp bundle_sidecar.json: {e}"),
            });
        }
    }
    if let Ok(meta) = std::fs::symlink_metadata(&sidecar_dest)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = std::fs::remove_file(&tmp_sidecar);
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular or absent bundle_sidecar.json".to_owned(),
            actual: "symlink or non-regular".to_owned(),
        });
    }
    std::fs::rename(&tmp_sidecar, &sidecar_dest).map_err(|e| {
        let _ = std::fs::remove_file(&tmp_sidecar);
        LlmError::TransportFailed {
            detail: format!("rename bundle_sidecar.json: {e}"),
        }
    })?;
    Ok(())
}

/// Promotes a pre-staged safetensors bundle directory into `WeightCasStore` via atomic
/// same-mount `rename()` (falls back to copy-import + unlink only on `EXDEV`).
pub fn import_safetensors_bundle_move_from_staging(
    staged_dir: &Path,
    weights_dir: &Path,
    quota_gib: u32,
) -> Result<ModelImportResponse, LlmError> {
    validate_cas_path(staged_dir, "staged safetensors directory")?;
    validate_cas_path(weights_dir, "weights_dir")?;
    if let Ok(meta) = std::fs::symlink_metadata(weights_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular directory".to_owned(),
            actual: "symlink or non-directory".to_owned(),
        });
    }

    let plan = plan_safetensors_bundle(staged_dir)?;
    let entry_dir = weights_dir.join(&plan.bundle_sha256);

    if let Ok(sc) = verify_safetensors_bundle(&entry_dir)
        && sc.bundle_sha256 == plan.bundle_sha256
        && sc.total_bytes == plan.total_bytes
    {
        for pf in &plan.files {
            let _ = std::fs::remove_file(staged_dir.join(&pf.name));
        }
        let _ = std::fs::remove_dir(staged_dir);
        return Ok(ModelImportResponse {
            sha256: plan.bundle_sha256,
            bytes: plan.total_bytes,
            estimated_mib: estimate_model_mib(plan.total_bytes, DEFAULT_CTX_TOKENS),
        });
    }

    let quota_bytes = u64::from(quota_gib).saturating_mul(1_073_741_824);
    let current_bytes = sum_cas_model_bytes(weights_dir);
    if current_bytes.saturating_add(plan.total_bytes) > quota_bytes {
        let req_mb = u32::try_from(
            current_bytes
                .saturating_add(plan.total_bytes)
                .div_ceil(1_048_576),
        )
        .unwrap_or(u32::MAX);
        let cap_mb = u32::try_from(quota_bytes / 1_048_576).unwrap_or(u32::MAX);
        return Err(LlmError::InsufficientMemory {
            required_mb: req_mb,
            budget_mb: cap_mb,
        });
    }

    ensure_private_dir(weights_dir)?;
    ensure_private_dir(&entry_dir)?;

    let mut files = Vec::with_capacity(plan.files.len());
    for (idx, pf) in plan.files.iter().enumerate() {
        let name = &pf.name;
        let expected_sha = &pf.sha256;
        let expected_bytes = pf.byte_size;
        let staged_file = staged_dir.join(name);
        let dest = entry_dir.join(name);
        let f = open_regular_nofollow(&staged_file)?;
        let fmeta = f.metadata().map_err(|e| LlmError::TransportFailed {
            detail: format!("fstat staged {name}: {e}"),
        })?;
        let (fdev, fino, fmtime_ns) = extract_stat_tuple(&fmeta);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fmeta.nlink() != 1 {
                return Err(LlmError::WeightDigestMismatch {
                    expected: format!("{name}: nlink=1"),
                    actual: format!("{name}: nlink={}", fmeta.nlink()),
                });
            }
            if fdev != pf.dev
                || fino != pf.ino
                || fmeta.len() != expected_bytes
                || fmtime_ns != pf.mtime_ns
            {
                return Err(LlmError::WeightDigestMismatch {
                    expected: format!(
                        "{name}: dev={} ino={} size={expected_bytes} mtime_ns={}",
                        pf.dev, pf.ino, pf.mtime_ns
                    ),
                    actual: format!(
                        "{name}: dev={fdev} ino={fino} size={} mtime_ns={fmtime_ns}",
                        fmeta.len()
                    ),
                });
            }
        }
        #[cfg(not(unix))]
        if fmeta.len() != expected_bytes || fmtime_ns != pf.mtime_ns {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("{name}: size={expected_bytes} mtime_ns={}", pf.mtime_ns),
                actual: format!("{name}: size={} mtime_ns={fmtime_ns}", fmeta.len()),
            });
        }
        let _ = (fdev, fino);
        f.sync_all().map_err(|e| LlmError::TransportFailed {
            detail: format!("fsync staged {name}: {e}"),
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o400))
                .map_err(|e| LlmError::TransportFailed {
                    detail: format!("chmod staged {name}: {e}"),
                })?;
        }
        drop(f);
        if let Ok(meta) = std::fs::symlink_metadata(&dest)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("regular or absent destination {name}"),
                actual: "symlink or non-regular".to_owned(),
            });
        }
        if let Err(rename_err) = std::fs::rename(&staged_file, &dest) {
            #[cfg(unix)]
            let is_exdev =
                rename_err.raw_os_error() == Some(rustix::io::Errno::XDEV.raw_os_error());
            #[cfg(not(unix))]
            let is_exdev = false;
            if idx == 0 && is_exdev {
                let resp = import_safetensors_bundle(staged_dir, weights_dir, quota_gib)?;
                for clean in &plan.files {
                    let _ = std::fs::remove_file(staged_dir.join(&clean.name));
                }
                let _ = std::fs::remove_dir(staged_dir);
                return Ok(resp);
            }
            return Err(LlmError::TransportFailed {
                detail: format!("atomic rename staged {name}: {rename_err}"),
            });
        }
        let meta = std::fs::symlink_metadata(&dest).map_err(|e| LlmError::TransportFailed {
            detail: format!("stat moved {name}: {e}"),
        })?;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.len() != expected_bytes
        {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("{name}: regular {expected_bytes} bytes"),
                actual: format!("{name}: {} bytes", meta.len()),
            });
        }
        let (dev, ino, mtime_ns) = extract_stat_tuple(&meta);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 || (dev, ino) != (pf.dev, pf.ino) {
                return Err(LlmError::WeightDigestMismatch {
                    expected: format!("{name}: dev={} ino={} nlink=1", pf.dev, pf.ino),
                    actual: format!("{name}: dev={dev} ino={ino} nlink={}", meta.nlink()),
                });
            }
        }
        files.push(BundleFileEntry {
            name: name.clone(),
            sha256: expected_sha.clone(),
            dev,
            ino,
            byte_size: meta.len(),
            mtime_ns,
        });
    }

    let sidecar = SafetensorsBundleSidecar {
        schema_version: SAFETENSORS_BUNDLE_SCHEMA_VERSION,
        bundle_sha256: plan.bundle_sha256.clone(),
        total_bytes: plan.total_bytes,
        shard_count: plan.shard_count,
        index_file: plan.index_file,
        files,
    };
    write_bundle_sidecar_atomic(&entry_dir, &sidecar)?;
    let _ = std::fs::remove_dir(staged_dir);

    Ok(ModelImportResponse {
        sha256: plan.bundle_sha256,
        bytes: plan.total_bytes,
        estimated_mib: estimate_model_mib(plan.total_bytes, DEFAULT_CTX_TOKENS),
    })
}

/// Imports a single-file or sharded safetensors model directory into
/// `<weights_dir>/<bundle_sha256>/` with `0400` immutable files and `bundle_sidecar.json`.
pub fn import_safetensors_bundle(
    src_dir: &Path,
    weights_dir: &Path,
    quota_gib: u32,
) -> Result<ModelImportResponse, LlmError> {
    validate_cas_path(src_dir, "source safetensors directory")?;
    validate_cas_path(weights_dir, "weights_dir")?;

    if let Ok(meta) = std::fs::symlink_metadata(weights_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular directory".to_owned(),
            actual: "symlink or non-directory".to_owned(),
        });
    }

    let plan = plan_safetensors_bundle(src_dir)?;
    let entry_dir = weights_dir.join(&plan.bundle_sha256);

    if let Ok(sc) = verify_safetensors_bundle(&entry_dir)
        && sc.bundle_sha256 == plan.bundle_sha256
        && sc.total_bytes == plan.total_bytes
    {
        return Ok(ModelImportResponse {
            sha256: plan.bundle_sha256,
            bytes: plan.total_bytes,
            estimated_mib: estimate_model_mib(plan.total_bytes, DEFAULT_CTX_TOKENS),
        });
    }

    let quota_bytes = u64::from(quota_gib).saturating_mul(1_073_741_824);
    let current_bytes = sum_cas_model_bytes(weights_dir);
    if current_bytes.saturating_add(plan.total_bytes) > quota_bytes {
        let req_mb = u32::try_from(
            current_bytes
                .saturating_add(plan.total_bytes)
                .div_ceil(1_048_576),
        )
        .unwrap_or(u32::MAX);
        let cap_mb = u32::try_from(quota_bytes / 1_048_576).unwrap_or(u32::MAX);
        return Err(LlmError::InsufficientMemory {
            required_mb: req_mb,
            budget_mb: cap_mb,
        });
    }

    ensure_private_dir(weights_dir)?;
    check_free_disk_space(weights_dir, plan.total_bytes)?;
    ensure_private_dir(&entry_dir)?;

    let pid = std::process::id();
    let mut files = Vec::with_capacity(plan.files.len());
    let mut buf = [0u8; HASH_BUF_BYTES];

    for pf in &plan.files {
        let name = &pf.name;
        let expected_sha = &pf.sha256;
        let expected_bytes = &pf.byte_size;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dest = entry_dir.join(name);
        let tmp = entry_dir.join(format!(".{name}.tmp.{pid}.{seq}"));
        let mut src_reader = open_regular_nofollow(&src_dir.join(name))?;
        let mut dst_file = create_temp_file(&tmp)?;
        let mut hasher = Sha256::new();
        let mut copied = 0u64;
        let copy_res: Result<(), LlmError> = (|| {
            loop {
                let n = src_reader
                    .read(&mut buf)
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("copy read {name}: {e}"),
                    })?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                copied =
                    copied
                        .checked_add(n as u64)
                        .ok_or_else(|| LlmError::WeightDigestMismatch {
                            expected: format!("{expected_bytes} bytes"),
                            actual: "overflow".to_owned(),
                        })?;
                if copied > *expected_bytes {
                    return Err(LlmError::WeightDigestMismatch {
                        expected: format!("{expected_bytes} bytes"),
                        actual: format!("exceeded during copy ({copied} bytes)"),
                    });
                }
                dst_file
                    .write_all(&buf[..n])
                    .map_err(|e| LlmError::TransportFailed {
                        detail: format!("copy write {name}: {e}"),
                    })?;
            }
            let actual_sha: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if copied != *expected_bytes || actual_sha != *expected_sha {
                return Err(LlmError::WeightDigestMismatch {
                    expected: format!("{expected_sha} ({expected_bytes} bytes)"),
                    actual: format!("{actual_sha} ({copied} bytes)"),
                });
            }
            dst_file.sync_all().map_err(|e| LlmError::TransportFailed {
                detail: format!("fsync temp {name}: {e}"),
            })?;
            Ok(())
        })();
        drop(dst_file);
        if let Err(err) = copy_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(err);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o400)) {
                let _ = std::fs::remove_file(&tmp);
                return Err(LlmError::TransportFailed {
                    detail: format!("chmod temp {name}: {e}"),
                });
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(&dest)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            let _ = std::fs::remove_file(&tmp);
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("regular or absent destination {name}"),
                actual: "symlink or non-regular".to_owned(),
            });
        }
        std::fs::rename(&tmp, &dest).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            LlmError::TransportFailed {
                detail: format!("rename {name}: {e}"),
            }
        })?;
        let meta = std::fs::symlink_metadata(&dest).map_err(|e| LlmError::TransportFailed {
            detail: format!("stat installed {name}: {e}"),
        })?;
        let (dev, ino, mtime_ns) = extract_stat_tuple(&meta);
        files.push(BundleFileEntry {
            name: name.clone(),
            sha256: expected_sha.clone(),
            dev,
            ino,
            byte_size: meta.len(),
            mtime_ns,
        });
    }

    let sidecar = SafetensorsBundleSidecar {
        schema_version: SAFETENSORS_BUNDLE_SCHEMA_VERSION,
        bundle_sha256: plan.bundle_sha256.clone(),
        total_bytes: plan.total_bytes,
        shard_count: plan.shard_count,
        index_file: plan.index_file,
        files,
    };
    write_bundle_sidecar_atomic(&entry_dir, &sidecar)?;

    Ok(ModelImportResponse {
        sha256: plan.bundle_sha256,
        bytes: plan.total_bytes,
        estimated_mib: estimate_model_mib(plan.total_bytes, DEFAULT_CTX_TOKENS),
    })
}

/// Verifies a safetensors bundle directory against its `bundle_sidecar.json` without symlink traversal.
pub fn verify_safetensors_bundle(bundle_dir: &Path) -> Result<SafetensorsBundleSidecar, LlmError> {
    validate_cas_path(bundle_dir, "bundle_dir")?;
    let dir_meta =
        std::fs::symlink_metadata(bundle_dir).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "regular non-symlink bundle directory".to_owned(),
            actual: e.to_string(),
        })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(LlmError::WeightDigestMismatch {
            expected: "regular non-symlink bundle directory".to_owned(),
            actual: "symlink or non-directory".to_owned(),
        });
    }

    let sidecar_path = bundle_dir.join("bundle_sidecar.json");
    let sc_file = open_regular_nofollow(&sidecar_path)?;
    let sc_meta = sc_file
        .metadata()
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "bundle_sidecar.json metadata".to_owned(),
            actual: e.to_string(),
        })?;
    if sc_meta.len() > MAX_BUNDLE_SIDECAR_BYTES {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("bundle_sidecar.json <= {MAX_BUNDLE_SIDECAR_BYTES} bytes"),
            actual: format!("{} bytes", sc_meta.len()),
        });
    }
    let mut sc_bytes = Vec::new();
    sc_file
        .take(MAX_BUNDLE_SIDECAR_BYTES + 1)
        .read_to_end(&mut sc_bytes)
        .map_err(|e| LlmError::WeightDigestMismatch {
            expected: "readable bundle_sidecar.json".to_owned(),
            actual: e.to_string(),
        })?;
    if sc_bytes.len() as u64 > MAX_BUNDLE_SIDECAR_BYTES {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("bundle_sidecar.json <= {MAX_BUNDLE_SIDECAR_BYTES} bytes"),
            actual: format!("{} bytes", sc_bytes.len()),
        });
    }
    let sidecar: SafetensorsBundleSidecar =
        serde_json::from_slice(&sc_bytes).map_err(|e| LlmError::WeightDigestMismatch {
            expected: "valid bundle_sidecar.json".to_owned(),
            actual: e.to_string(),
        })?;
    if sidecar.schema_version != SAFETENSORS_BUNDLE_SCHEMA_VERSION {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("schema_version {SAFETENSORS_BUNDLE_SCHEMA_VERSION}"),
            actual: sidecar.schema_version.to_string(),
        });
    }
    if !is_valid_sha256_hex(&sidecar.bundle_sha256) {
        return Err(LlmError::WeightDigestMismatch {
            expected: "64 lowercase hex bundle_sha256".to_owned(),
            actual: sidecar.bundle_sha256,
        });
    }
    if sidecar.shard_count == 0 || sidecar.shard_count as usize > MAX_SAFETENSORS_SHARDS {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("1..={MAX_SAFETENSORS_SHARDS} shards"),
            actual: sidecar.shard_count.to_string(),
        });
    }
    if let Some(dir_name) = bundle_dir.file_name().and_then(|n| n.to_str())
        && dir_name.len() == 64
        && dir_name.bytes().all(|b| b.is_ascii_hexdigit())
        && !dir_name.eq_ignore_ascii_case(&sidecar.bundle_sha256)
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: dir_name.to_owned(),
            actual: sidecar.bundle_sha256,
        });
    }
    if sidecar.files.is_empty() || sidecar.files.len() > MAX_BUNDLE_FILES {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("1..={MAX_BUNDLE_FILES} bundle files"),
            actual: sidecar.files.len().to_string(),
        });
    }

    let mut prev_name: Option<&str> = None;
    let mut shard_files = 0u32;
    let mut total_bytes = 0u64;
    let mut has_index = false;
    let mut digest_inputs = Vec::with_capacity(sidecar.files.len());
    for entry in &sidecar.files {
        validate_bundle_filename(&entry.name, false)?;
        if let Some(prev) = prev_name
            && prev >= entry.name.as_str()
        {
            return Err(LlmError::WeightDigestMismatch {
                expected: "strictly sorted unique bundle file entries".to_owned(),
                actual: entry.name.clone(),
            });
        }
        prev_name = Some(entry.name.as_str());
        if !is_valid_sha256_hex(&entry.sha256) {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!("64 lowercase hex sha256 for {}", entry.name),
                actual: entry.sha256.clone(),
            });
        }
        if entry.name.ends_with(".safetensors") {
            shard_files = shard_files.saturating_add(1);
        }
        if entry.name == "model.safetensors.index.json" {
            has_index = true;
        }
        total_bytes = total_bytes.checked_add(entry.byte_size).ok_or_else(|| {
            LlmError::WeightDigestMismatch {
                expected: "bundle total_bytes fits in u64".to_owned(),
                actual: "overflow".to_owned(),
            }
        })?;
        digest_inputs.push((entry.name.clone(), entry.sha256.clone(), entry.byte_size));
    }
    if shard_files != sidecar.shard_count {
        return Err(LlmError::WeightDigestMismatch {
            expected: format!("{} shard entries", sidecar.shard_count),
            actual: shard_files.to_string(),
        });
    }
    if total_bytes != sidecar.total_bytes {
        return Err(LlmError::WeightDigestMismatch {
            expected: sidecar.total_bytes.to_string(),
            actual: total_bytes.to_string(),
        });
    }
    if let Some(idx) = &sidecar.index_file
        && (idx != "model.safetensors.index.json" || !has_index)
    {
        return Err(LlmError::WeightDigestMismatch {
            expected: "present model.safetensors.index.json matching index_file".to_owned(),
            actual: idx.clone(),
        });
    }
    if sidecar.index_file.is_none() && has_index {
        return Err(LlmError::WeightDigestMismatch {
            expected: "index_file set when model.safetensors.index.json is present".to_owned(),
            actual: "none".to_owned(),
        });
    }
    let expected_bundle_sha = compute_safetensors_bundle_sha256(&digest_inputs);
    if expected_bundle_sha != sidecar.bundle_sha256 {
        return Err(LlmError::WeightDigestMismatch {
            expected: expected_bundle_sha,
            actual: sidecar.bundle_sha256,
        });
    }

    for entry in &sidecar.files {
        let f = open_regular_nofollow(&bundle_dir.join(&entry.name))?;
        let fmeta = f.metadata().map_err(|e| LlmError::WeightDigestMismatch {
            expected: format!("metadata for {}", entry.name),
            actual: e.to_string(),
        })?;
        let (dev, ino, mtime_ns) = extract_stat_tuple(&fmeta);
        let size = fmeta.len();
        #[cfg(unix)]
        let ok = dev == entry.dev
            && ino == entry.ino
            && size == entry.byte_size
            && mtime_ns == entry.mtime_ns;
        #[cfg(not(unix))]
        let ok = size == entry.byte_size && mtime_ns == entry.mtime_ns;
        if !ok {
            return Err(LlmError::WeightDigestMismatch {
                expected: format!(
                    "{}: dev={} ino={} size={} mtime_ns={}",
                    entry.name, entry.dev, entry.ino, entry.byte_size, entry.mtime_ns
                ),
                actual: format!(
                    "{}: dev={dev} ino={ino} size={size} mtime_ns={mtime_ns}",
                    entry.name
                ),
            });
        }
    }

    Ok(sidecar)
}

fn sum_cas_model_bytes(weights_dir: &Path) -> u64 {
    let Ok(entries) = std::fs::read_dir(weights_dir) else {
        return 0;
    };
    let mut sum = 0u64;
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let dir = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(dir.join("model.gguf"))
            && meta.file_type().is_file()
        {
            sum = sum.saturating_add(meta.len());
        } else if is_regular_non_symlink(&dir.join("bundle_sidecar.json"))
            && let Ok(sub_entries) = std::fs::read_dir(&dir)
        {
            for sub in sub_entries.flatten().take(1024) {
                if sub.file_name().to_str().is_some_and(|n| n.starts_with('.')) {
                    continue;
                }
                if let Ok(meta) = std::fs::symlink_metadata(sub.path())
                    && meta.file_type().is_file()
                {
                    sum = sum.saturating_add(meta.len());
                }
            }
        }
    }
    sum
}

fn check_free_disk_space(dir: &Path, file_size_bytes: u64) -> Result<(), LlmError> {
    #[cfg(unix)]
    {
        let stat = rustix::fs::statvfs(dir).map_err(|e| LlmError::TransportFailed {
            detail: format!("statvfs {}: {e}", dir.display()),
        })?;
        let avail = stat.f_bavail.saturating_mul(stat.f_frsize);
        let needed = file_size_bytes.saturating_add(DISK_RESERVE_BYTES);
        if avail < needed {
            return Err(LlmError::InsufficientMemory {
                required_mb: u32::try_from(needed.div_ceil(1_048_576)).unwrap_or(u32::MAX),
                budget_mb: u32::try_from(avail / 1_048_576).unwrap_or(u32::MAX),
            });
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, file_size_bytes);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_temp_file_enforces_create_new_and_rejects_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-llm-cas-tmp-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let p = dir.join("stage.tmp");
        assert!(create_temp_file(&p).is_ok());
        assert!(create_temp_file(&p).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.tmp");
            std::os::unix::fs::symlink(&p, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(create_temp_file(&link).is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
