//! Encrypted `srxd` Restore Point storage backed by the OS keyring (`#1685`).
//!
//! Pre-images and their `blake3` digests are sealed with `AES-256-GCM` using a
//! per-`state_dir` 256-bit key stored in the OS keyring under service
//! `sharbh.restore-points`. There is no plaintext fallback when the keyring is
//! unavailable: save and undo fail closed.

use crate::DaemonError;
use srx_kernel::KernelError;
use srx_sandbox_sys::keychain::{KeychainError, KeychainRef, KeychainStore};
use srx_store::{CheckpointKey, CheckpointKeyStore, open_checkpoint_bytes, seal_checkpoint_bytes};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

/// OS keyring service name for `srxd` Restore Point encryption keys.
pub const RESTORE_KEYRING_SERVICE: &str = "sharbh.restore-points";
/// Current encrypted Restore Point manifest schema.
pub const RESTORE_POINT_SCHEMA_V2: &str = "sharbh.restore-point/v2";
/// Legacy plaintext Restore Point manifest schema.
pub const RESTORE_POINT_SCHEMA_V1: &str = "sharbh.restore-point/v1";

const KEY_ID_FILENAME: &str = "key-id";
const MAX_KEY_ID_BYTES: usize = 64;
const KEY_HEX_LEN: usize = 64;
const MAX_RESTORE_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const PRE_AAD_DOMAIN: &[u8] = b"srx:restore-point:pre:v2\0";
const DIGEST_AAD_DOMAIN: &[u8] = b"srx:restore-point:digest:v2\0";
const SCOPE_DOMAIN: &[u8] = b"srx:restore-point:scope:v1\0";

/// Operator message returned when a legacy plaintext `v1` Restore Point is encountered.
pub const LEGACY_PLAINTEXT_HINT: &str = "Legacy plaintext Restore Point detected. Run `srxd --migrate-plaintext-restore-points --state-dir <dir>` to encrypt it with the OS keyring, or `srxd --purge-plaintext-restore-points --state-dir <dir>` to delete plaintext copies.";

/// Summary returned by [`purge_plaintext_restore_points`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlaintextPurgeReport {
    pub manifests_removed: usize,
    pub pre_dirs_removed: usize,
    pub plaintext_blobs_removed: usize,
}

/// Summary returned by [`migrate_plaintext_restore_points`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlaintextMigrateReport {
    pub manifests_migrated: usize,
    pub blobs_encrypted: usize,
    pub pre_dirs_removed: usize,
    pub plaintext_blobs_removed: usize,
}

/// [`CheckpointKeyStore`] adapter over a [`KeychainStore`]. Stores each key as hex text.
#[derive(Debug)]
pub struct KeychainRestoreKeys<S>(S);

impl<S: KeychainStore> KeychainRestoreKeys<S> {
    pub fn new(chain: S) -> Self {
        Self(chain)
    }
}

/// Platform OS keyring for Restore Point keys (Keychain, Credential Manager, or Secret Service).
pub fn os_restore_keys() -> Arc<dyn CheckpointKeyStore> {
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let chain = srx_sandbox_sys::keychain::OsKeychainStore::new();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let chain = srx_sandbox_sys::SecretToolStore::system(std::time::Duration::from_secs(30));
    Arc::new(KeychainRestoreKeys::new(chain))
}

fn key_reference(account: &str) -> Result<KeychainRef, KernelError> {
    KeychainRef::parse(&format!("keychain://{RESTORE_KEYRING_SERVICE}/{account}"))
        .map_err(keyring_unavailable)
}

fn keyring_unavailable(err: KeychainError) -> KernelError {
    KernelError::Storage(format!(
        "Restore Point keyring unavailable ({err}); unlock or install the OS keyring"
    ))
}

fn malformed_key() -> KernelError {
    KernelError::Storage("the Restore Point key in the keyring is malformed".to_owned())
}

fn decode_key_hex(text: &str) -> Result<CheckpointKey, KernelError> {
    if text.len() != KEY_HEX_LEN || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(malformed_key());
    }
    let mut key = Zeroizing::new([0u8; KEY_HEX_LEN / 2]);
    for (i, slot) in key.iter_mut().enumerate() {
        *slot = text
            .get(2 * i..2 * i + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .ok_or_else(malformed_key)?;
    }
    Ok(CheckpointKey::new(*key))
}

impl<S: KeychainStore> CheckpointKeyStore for KeychainRestoreKeys<S> {
    fn load(&self, key_id: &str) -> Result<Option<CheckpointKey>, KernelError> {
        match self.0.read_secret(&key_reference(key_id)?) {
            Ok(text) => decode_key_hex(&text).map(Some),
            Err(KeychainError::NotFound) => Ok(None),
            Err(e) => Err(keyring_unavailable(e)),
        }
    }

    fn save(&self, key_id: &str, key: &CheckpointKey) -> Result<(), KernelError> {
        let text = Zeroizing::new(key.iter().map(|b| format!("{b:02x}")).collect::<String>());
        self.0
            .write_secret(&key_reference(key_id)?, &text)
            .map_err(keyring_unavailable)
    }

    fn delete(&self, key_id: &str) -> Result<(), KernelError> {
        match self.0.delete_secret(&key_reference(key_id)?) {
            Ok(()) | Err(KeychainError::NotFound) => Ok(()),
            Err(e) => Err(keyring_unavailable(e)),
        }
    }
}

fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_KEY_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_valid_blake3_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_unsafe_rel(rel: &str) -> bool {
    rel.is_empty()
        || rel == "/dev/null"
        || rel.contains('\\')
        || rel
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        || Path::new(rel).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn state_scope_hex(state_dir: &Path) -> String {
    let resolved = fs::canonicalize(state_dir).unwrap_or_else(|_| state_dir.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(SCOPE_DOMAIN);
    hasher.update(resolved.to_string_lossy().as_bytes());
    let digest = hasher.finalize().to_hex();
    digest.as_str()[..32].to_owned()
}

fn scoped_account(state_dir: &Path, key_id: &str) -> String {
    format!("{}.{key_id}", state_scope_hex(state_dir))
}

fn binding_aad(domain: &[u8], stem: &str, rel: &str) -> Vec<u8> {
    let stem_len = (stem.len() as u64).to_be_bytes();
    let rel_len = (rel.len() as u64).to_be_bytes();
    [domain, &stem_len, stem.as_bytes(), &rel_len, rel.as_bytes()].concat()
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn hex_to_bytes(hex: &str) -> Result<Vec<u8>, DaemonError> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return Err(DaemonError::BadRequest(
            "Undo refused. Restore Point sealed digest is malformed.".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let raw = hex.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        let pair = std::str::from_utf8(&raw[i..i + 2]).map_err(|_| {
            DaemonError::BadRequest(
                "Undo refused. Restore Point sealed digest is malformed.".to_owned(),
            )
        })?;
        let byte = u8::from_str_radix(pair, 16).map_err(|_| {
            DaemonError::BadRequest(
                "Undo refused. Restore Point sealed digest is malformed.".to_owned(),
            )
        })?;
        out.push(byte);
        i += 2;
    }
    Ok(out)
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

fn ensure_ancestors_not_symlink(root: &Path, rel: &str, label: &str) -> Result<(), DaemonError> {
    let components: Vec<_> = Path::new(rel).components().collect();
    if components.len() <= 1 {
        return Ok(());
    }
    let mut cur = root.to_path_buf();
    for comp in &components[..components.len() - 1] {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(DaemonError::BadRequest(format!(
                            "Undo refused. {label} ancestor must be a non-symlink directory."
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(DaemonError::Io(format!("stat {label} ancestor: {e}")));
                }
            }
        }
    }
    Ok(())
}

fn is_real_dir_nofollow(path: &Path, label: &str) -> Result<bool, DaemonError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(DaemonError::Io(format!(
            "refusing symlink {label} directory"
        ))),
        Ok(meta) => Ok(meta.file_type().is_dir()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(DaemonError::Io(format!("stat {label} directory: {e}"))),
    }
}

fn read_private_regular_capped(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, DaemonError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| DaemonError::Io(format!("open {label}: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| DaemonError::Io(format!("stat {label}: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(DaemonError::Io(format!("{label} must be a regular file")));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.mode() & 0o077) != 0 || meta.nlink() != 1 {
            return Err(DaemonError::Io(format!(
                "{label} must be owner-only 0600 with a single link"
            )));
        }
    }
    if meta.len() > max_bytes {
        return Err(DaemonError::Io(format!(
            "{label} exceeds size limit ({max_bytes} bytes)"
        )));
    }
    let mut out = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| DaemonError::Io(format!("read {label}: {e}")))?;
    if (out.len() as u64) > max_bytes {
        return Err(DaemonError::Io(format!(
            "{label} exceeds size limit ({max_bytes} bytes)"
        )));
    }
    Ok(out)
}

fn write_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    mode_override: Option<u32>,
    label: &str,
) -> Result<(), DaemonError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(DaemonError::Io(format!(
                "refusing symlink or non-directory {label} parent"
            )));
        }
        Ok(_) | Err(_) => {}
    }
    if mode_override == Some(0o600) {
        let _ = srx_sys::ensure_private_dir(parent, label)
            .map_err(|e| DaemonError::Io(format!("create {label} dir: {e}")))?;
    } else {
        let _ = srx_sys::ensure_clean_dir(parent, label)
            .map_err(|e| DaemonError::Io(format!("create {label} dir: {e}")))?;
    }

    let existing_perms = match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(DaemonError::Io(format!("refusing symlink {label} target")));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(DaemonError::Io(format!(
                "refusing non-regular {label} target"
            )));
        }
        Ok(meta) => Some(meta.permissions()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(DaemonError::Io(format!("stat {label} target: {e}"))),
    };

    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("restore"),
        uuid::Uuid::now_v7().simple()
    );
    let tmp_path = parent.join(tmp_name);
    #[cfg(unix)]
    let target_mode = {
        use std::os::unix::fs::PermissionsExt;
        match (mode_override, existing_perms.as_ref()) {
            (Some(mode), _) => mode,
            (None, Some(existing)) => existing.mode() & 0o777,
            (None, None) => 0o600,
        }
    };
    #[cfg(not(unix))]
    let target_mode = {
        let _ = (mode_override, existing_perms);
        0o600
    };
    let write_res = (|| -> Result<(), String> {
        let mut file = srx_sys::open_new_file_nofollow(&tmp_path, target_mode, label)
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(target_mode))
                .map_err(|e| e.to_string())?;
        }
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = srx_sys::remove_regular_file_nofollow(&tmp_path, label);
        return Err(DaemonError::Io(format!("write {label}: {err}")));
    }

    if let Err(err) = srx_sys::rename_nofollow(&tmp_path, path, label) {
        let _ = srx_sys::remove_regular_file_nofollow(&tmp_path, label);
        return Err(DaemonError::Io(format!("commit {label}: {err}")));
    }
    Ok(())
}

fn write_private_atomic(path: &Path, bytes: &[u8], label: &str) -> Result<(), DaemonError> {
    write_atomic_with_mode(path, bytes, Some(0o600), label)
}

fn read_manifest_json(path: &Path) -> Result<serde_json::Value, DaemonError> {
    let raw =
        srx_sys::read_regular_file_capped(path, MAX_RESTORE_ARTIFACT_BYTES, "restore manifest")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
    serde_json::from_slice(&raw)
        .map_err(|e| DaemonError::BadRequest(format!("Restore Point manifest is invalid: {e}")))
}

fn has_v2_manifests(rp_dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(rp_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.ends_with(".json") {
            continue;
        }
        if let Ok(val) = read_manifest_json(&entry.path())
            && val.get("schema").and_then(serde_json::Value::as_str)
                == Some(RESTORE_POINT_SCHEMA_V2)
        {
            return true;
        }
    }
    false
}

fn load_or_create_key(
    state_dir: &Path,
    keys: &dyn CheckpointKeyStore,
) -> Result<(String, CheckpointKey), DaemonError> {
    let rp_dir = state_dir.join("restore-points");
    srx_sys::ensure_private_dir(&rp_dir, "restore points dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let key_id_path = rp_dir.join(KEY_ID_FILENAME);
    match fs::symlink_metadata(&key_id_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => Err(
            DaemonError::Io("Restore Point key-id path is not a regular file.".to_owned()),
        ),
        Ok(_) => {
            let raw = read_private_regular_capped(
                &key_id_path,
                MAX_KEY_ID_BYTES as u64 + 16,
                "restore key-id",
            )?;
            let key_id = String::from_utf8(raw)
                .map_err(|_| DaemonError::Io("Restore Point key-id is not UTF-8.".to_owned()))?;
            let key_id = key_id.trim().to_owned();
            let key = load_existing_key(state_dir, &key_id, keys)?;
            Ok((key_id, key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if has_v2_manifests(&rp_dir) {
                return Err(DaemonError::Io(
                    "Restore Point key-id file is missing while encrypted Restore Points exist."
                        .to_owned(),
                ));
            }
            let key_id = uuid::Uuid::now_v7().simple().to_string();
            let key = CheckpointKey::generate().map_err(|err| DaemonError::Io(err.to_string()))?;
            let account = scoped_account(state_dir, &key_id);
            // Persist key in the OS keyring BEFORE writing key-id or any Restore Point files.
            keys.save(&account, &key)
                .map_err(|err| DaemonError::Io(err.to_string()))?;
            write_private_atomic(&key_id_path, key_id.as_bytes(), "restore key-id")?;
            Ok((key_id, key))
        }
        Err(e) => Err(DaemonError::Io(format!("stat restore key-id: {e}"))),
    }
}

fn load_existing_key(
    state_dir: &Path,
    key_id: &str,
    keys: &dyn CheckpointKeyStore,
) -> Result<CheckpointKey, DaemonError> {
    if !is_valid_key_id(key_id) {
        return Err(DaemonError::BadRequest(
            "Restore Point key_id is invalid.".to_owned(),
        ));
    }
    let account = scoped_account(state_dir, key_id);
    match keys.load(&account) {
        Ok(Some(key)) => Ok(key),
        Ok(None) => Err(DaemonError::Io(
            "Restore Point keyring key is missing; unlock the OS keyring or purge stale Restore Points."
                .to_owned(),
        )),
        Err(err) => Err(DaemonError::Io(format!(
            "Restore Point keyring unavailable: {err}"
        ))),
    }
}

fn validate_created_paths(manifest: &serde_json::Value) -> Result<Vec<String>, DaemonError> {
    let mut created = Vec::new();
    if let Some(items) = manifest.get("created_paths").and_then(|v| v.as_array()) {
        for item in items {
            let Some(rel) = item.as_str() else {
                continue;
            };
            if is_unsafe_rel(rel) {
                return Err(DaemonError::BadRequest(
                    "Undo refused. Restore Point created_paths entry is invalid.".to_owned(),
                ));
            }
            created.push(rel.to_owned());
        }
    }
    Ok(created)
}

fn check_v2_schema(manifest: &serde_json::Value) -> Result<(), DaemonError> {
    match manifest.get("schema").and_then(serde_json::Value::as_str) {
        Some(RESTORE_POINT_SCHEMA_V2) => Ok(()),
        Some(RESTORE_POINT_SCHEMA_V1) | None => {
            Err(DaemonError::BadRequest(LEGACY_PLAINTEXT_HINT.to_owned()))
        }
        Some(_) => Err(DaemonError::BadRequest(
            "Undo refused. Unsupported Restore Point schema.".to_owned(),
        )),
    }
}

fn seal_pre_image_entry(
    cas_dir: &Path,
    key: &CheckpointKey,
    stem: &str,
    rel: &str,
    bytes: &[u8],
) -> Result<(String, String), DaemonError> {
    let plain_digest: [u8; 32] = *blake3::hash(bytes).as_bytes();
    let sealed_blob = seal_checkpoint_bytes(key, &binding_aad(PRE_AAD_DOMAIN, stem, rel), bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let cipher_hex = blake3::hash(&sealed_blob).to_hex().to_string();
    write_private_atomic(
        &cas_dir.join(format!("{cipher_hex}.enc")),
        &sealed_blob,
        "encrypted restore cas blob",
    )?;
    let sealed_digest = seal_checkpoint_bytes(
        key,
        &binding_aad(DIGEST_AAD_DOMAIN, stem, rel),
        &plain_digest,
    )
    .map_err(|e| DaemonError::Io(e.to_string()))?;
    Ok((cipher_hex, bytes_to_hex(&sealed_digest)))
}

/// Saves an encrypted `sharbh.restore-point/v2` Restore Point.
///
/// Fails closed before writing any pre-image or manifest when the OS keyring is unavailable.
#[allow(clippy::too_many_arguments)]
pub(crate) fn save_encrypted_restore_point(
    state_dir: &Path,
    workspace: &Path,
    session_id: &str,
    head: &str,
    now_ns: i64,
    rel_paths: &[String],
    diff: &[u8],
    keys: &dyn CheckpointKeyStore,
) -> Result<(), DaemonError> {
    let (key_id, key) = load_or_create_key(state_dir, keys)?;
    let rp_dir = state_dir.join("restore-points");
    let cas_dir = state_dir.join("restore-cas");
    srx_sys::ensure_private_dir(&rp_dir, "restore points dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    srx_sys::ensure_private_dir(&cas_dir, "restore cas dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;

    let stem = format!("{session_id}-{now_ns}");
    let mut pre_blobs = BTreeMap::new();
    let mut pre_digests_sealed = BTreeMap::new();
    let mut pre_modes: BTreeMap<String, u32> = BTreeMap::new();
    let mut created_paths: Vec<String> = Vec::new();
    for rel in rel_paths {
        if is_unsafe_rel(rel) {
            continue;
        }
        let src = workspace.join(rel);
        match fs::symlink_metadata(&src) {
            Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                if let Ok(bytes) = srx_sys::read_regular_file_capped(
                    &src,
                    MAX_RESTORE_ARTIFACT_BYTES,
                    "restore pre-image",
                ) {
                    let (cipher_hex, sealed_digest_hex) =
                        seal_pre_image_entry(&cas_dir, &key, &stem, rel, &bytes)?;
                    pre_blobs.insert(rel.clone(), cipher_hex);
                    pre_digests_sealed.insert(rel.clone(), sealed_digest_hex);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        pre_modes.insert(rel.clone(), meta.permissions().mode() & 0o777);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                created_paths.push(rel.clone());
            }
            _ => {}
        }
    }
    #[cfg(not(unix))]
    let _ = &mut pre_modes;
    let body = serde_json::json!({
        "schema": RESTORE_POINT_SCHEMA_V2,
        "session_id": session_id,
        "head": head,
        "created_ns": now_ns,
        "key_id": key_id,
        "pre_blobs": pre_blobs,
        "pre_digests_sealed": pre_digests_sealed,
        "pre_modes": pre_modes,
        "created_paths": created_paths,
    })
    .to_string();
    write_private_atomic(
        &rp_dir.join(format!("{stem}.json")),
        body.as_bytes(),
        "restore manifest",
    )?;
    write_private_atomic(&rp_dir.join(format!("{stem}.diff")), diff, "restore diff")?;
    Ok(())
}

/// Saves the patch of a turn that did not change the workspace, and returns its path.
///
/// The patch has no manifest, so an undo or a redo never selects it.
pub(crate) fn save_unapplied_patch(
    state_dir: &Path,
    session_id: &str,
    now_ns: i64,
    diff: &[u8],
) -> Result<PathBuf, DaemonError> {
    let rp_dir = state_dir.join("restore-points");
    srx_sys::ensure_private_dir(&rp_dir, "restore points dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let path = rp_dir.join(format!("{session_id}-{now_ns}.diff"));
    write_private_atomic(&path, diff, "unapplied patch")?;
    Ok(path)
}

/// Decrypts the `blake3` pre-image digests and validated `created_paths` from a `v2` manifest.
pub(crate) fn load_encrypted_pre_digests(
    state_dir: &Path,
    stem: &str,
    manifest: &serde_json::Value,
    keys: &dyn CheckpointKeyStore,
) -> Result<(BTreeMap<String, String>, Vec<String>), DaemonError> {
    check_v2_schema(manifest)?;
    let key_id = manifest
        .get("key_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            DaemonError::BadRequest("Undo refused. Restore Point missing key_id.".to_owned())
        })?;
    let key = load_existing_key(state_dir, key_id, keys)?;
    let pre_blobs = manifest
        .get("pre_blobs")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            DaemonError::BadRequest("Undo refused. Restore Point missing pre_blobs.".to_owned())
        })?;
    let sealed_map = manifest
        .get("pre_digests_sealed")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            DaemonError::BadRequest(
                "Undo refused. Restore Point missing pre_digests_sealed.".to_owned(),
            )
        })?;
    if pre_blobs.len() != sealed_map.len() {
        return Err(DaemonError::BadRequest(
            "Undo refused. Restore Point manifest maps do not match.".to_owned(),
        ));
    }

    let mut digests = BTreeMap::new();
    for rel in pre_blobs.keys() {
        if is_unsafe_rel(rel) {
            return Err(DaemonError::BadRequest(
                "Undo refused. Restore Point path is invalid.".to_owned(),
            ));
        }
        let sealed_hex = sealed_map
            .get(rel)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                DaemonError::BadRequest(
                    "Undo refused. Restore Point missing sealed digest entry.".to_owned(),
                )
            })?;
        let sealed = hex_to_bytes(sealed_hex)?;
        let opened =
            open_checkpoint_bytes(&key, &binding_aad(DIGEST_AAD_DOMAIN, stem, rel), &sealed)
                .map_err(|e| DaemonError::BadRequest(format!("Undo refused. {e}")))?;
        if opened.len() != 32 {
            return Err(DaemonError::BadRequest(
                "Undo refused. Decrypted Restore Point digest length is invalid.".to_owned(),
            ));
        }
        digests.insert(rel.clone(), bytes_to_hex(&opened));
    }
    let created = validate_created_paths(manifest)?;
    Ok((digests, created))
}

/// Decrypts and verifies all pre-image blobs before writing any file into `workspace`.
pub(crate) fn restore_encrypted_pre_images(
    state_dir: &Path,
    workspace: &Path,
    stem: &str,
    manifest: &serde_json::Value,
    keys: &dyn CheckpointKeyStore,
) -> Result<(), DaemonError> {
    check_v2_schema(manifest)?;
    let key_id = manifest
        .get("key_id")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            DaemonError::BadRequest("Undo refused. Restore Point missing key_id.".to_owned())
        })?;
    let key = load_existing_key(state_dir, key_id, keys)?;
    let pre_blobs = manifest
        .get("pre_blobs")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            DaemonError::BadRequest("Undo refused. Restore Point missing pre_blobs.".to_owned())
        })?;
    let sealed_digests = manifest
        .get("pre_digests_sealed")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            DaemonError::BadRequest(
                "Undo refused. Restore Point missing pre_digests_sealed.".to_owned(),
            )
        })?;
    if pre_blobs.len() != sealed_digests.len() {
        return Err(DaemonError::BadRequest(
            "Undo refused. Restore Point manifest maps do not match.".to_owned(),
        ));
    }

    let pre_modes = manifest
        .get("pre_modes")
        .and_then(serde_json::Value::as_object);
    let cas_dir = state_dir.join("restore-cas");
    let mut verified: Vec<(PathBuf, Zeroizing<Vec<u8>>, Option<u32>)> =
        Vec::with_capacity(pre_blobs.len());
    for (rel, cipher_val) in pre_blobs {
        if is_unsafe_rel(rel) {
            return Err(DaemonError::BadRequest(
                "Undo refused. Restore Point path is invalid.".to_owned(),
            ));
        }
        ensure_ancestors_not_symlink(workspace, rel, "restore workspace file")?;
        let cipher_hex = cipher_val.as_str().ok_or_else(|| {
            DaemonError::BadRequest("Undo refused. Restore Point blob digest invalid.".to_owned())
        })?;
        if !is_valid_blake3_hex(cipher_hex) {
            return Err(DaemonError::BadRequest(
                "Undo refused. Restore Point blob digest invalid.".to_owned(),
            ));
        }
        let expected_cipher: [u8; 32] = hex_to_bytes(cipher_hex)?.try_into().map_err(|_| {
            DaemonError::BadRequest("Undo refused. Restore Point blob digest invalid.".to_owned())
        })?;
        let sealed_digest_hex = sealed_digests
            .get(rel)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                DaemonError::BadRequest(
                    "Undo refused. Restore Point missing sealed digest entry.".to_owned(),
                )
            })?;
        let sealed_digest = hex_to_bytes(sealed_digest_hex)?;
        let expected_plain_vec = open_checkpoint_bytes(
            &key,
            &binding_aad(DIGEST_AAD_DOMAIN, stem, rel),
            &sealed_digest,
        )
        .map_err(|e| DaemonError::BadRequest(format!("Undo refused. {e}")))?;
        let expected_plain_digest: [u8; 32] = expected_plain_vec.try_into().map_err(|_| {
            DaemonError::BadRequest(
                "Undo refused. Decrypted Restore Point digest length is invalid.".to_owned(),
            )
        })?;

        let blob_path = cas_dir.join(format!("{cipher_hex}.enc"));
        let sealed_blob = read_private_regular_capped(
            &blob_path,
            MAX_RESTORE_ARTIFACT_BYTES + 28,
            "encrypted restore cas blob",
        )?;
        let actual_cipher: [u8; 32] = *blake3::hash(&sealed_blob).as_bytes();
        if !ct_eq_32(&actual_cipher, &expected_cipher) {
            return Err(DaemonError::BadRequest(
                "Undo refused. Encrypted Restore Point blob digest mismatch.".to_owned(),
            ));
        }
        let plain = Zeroizing::new(
            open_checkpoint_bytes(&key, &binding_aad(PRE_AAD_DOMAIN, stem, rel), &sealed_blob)
                .map_err(|e| DaemonError::BadRequest(format!("Undo refused. {e}")))?,
        );
        let actual_plain: [u8; 32] = *blake3::hash(&plain).as_bytes();
        if !ct_eq_32(&actual_plain, &expected_plain_digest) {
            return Err(DaemonError::BadRequest(
                "Undo refused. Decrypted Restore Point digest mismatch.".to_owned(),
            ));
        }
        let saved_mode = pre_modes
            .and_then(|m| m.get(rel))
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&m| m <= 0o777);
        verified.push((workspace.join(rel), plain, saved_mode));
    }

    for (dest, plain, saved_mode) in verified {
        write_atomic_with_mode(&dest, &plain, saved_mode, "restore workspace file")?;
    }
    Ok(())
}

fn remove_unencrypted_cas_blobs(cas_dir: &Path) -> Result<usize, DaemonError> {
    let mut removed = 0usize;
    if !is_real_dir_nofollow(cas_dir, "restore-cas")? {
        return Ok(0);
    }
    let entries = fs::read_dir(cas_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_valid_blake3_hex(name) {
            fs::remove_file(&path).map_err(|e| DaemonError::Io(e.to_string()))?;
            removed += 1;
        }
    }
    Ok(removed)
}

fn remove_legacy_pre_dirs(rp_dir: &Path) -> Result<usize, DaemonError> {
    let mut removed = 0usize;
    if !is_real_dir_nofollow(rp_dir, "restore-points")? {
        return Ok(0);
    }
    let entries = fs::read_dir(rp_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.ends_with(".pre") {
            fs::remove_dir_all(&path).map_err(|e| DaemonError::Io(e.to_string()))?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Deletes legacy plaintext `v1` Restore Points, `*.pre` directories, and unencrypted CAS blobs.
///
/// Encrypted `v2` manifests and `*.enc` blobs are preserved.
pub fn purge_plaintext_restore_points(
    state_dir: &Path,
) -> Result<PlaintextPurgeReport, DaemonError> {
    let mut report = PlaintextPurgeReport::default();
    let rp_dir = state_dir.join("restore-points");
    if is_real_dir_nofollow(&rp_dir, "restore-points")? {
        report.pre_dirs_removed = remove_legacy_pre_dirs(&rp_dir)?;
        let entries = fs::read_dir(&rp_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let is_v1 = read_manifest_json(&path).is_ok_and(|val| {
                matches!(
                    val.get("schema").and_then(serde_json::Value::as_str),
                    Some(RESTORE_POINT_SCHEMA_V1) | None
                )
            });
            if !is_v1 {
                continue;
            }
            fs::remove_file(&path).map_err(|e| DaemonError::Io(e.to_string()))?;
            report.manifests_removed += 1;
            for ext in ["post", "diff"] {
                let sidecar = rp_dir.join(format!("{stem}.{ext}"));
                if let Ok(sm) = fs::symlink_metadata(&sidecar)
                    && !sm.file_type().is_symlink()
                    && sm.file_type().is_file()
                {
                    let _ = fs::remove_file(&sidecar);
                }
            }
        }
    }
    report.plaintext_blobs_removed = remove_unencrypted_cas_blobs(&state_dir.join("restore-cas"))?;
    Ok(report)
}

/// Encrypts legacy plaintext `v1` Restore Points in place using the OS keyring,
/// then deletes `*.pre` directories and unencrypted 64-hex `restore-cas` blobs.
///
/// Fails closed before writing any migrated file when the OS keyring is unavailable.
pub fn migrate_plaintext_restore_points(
    state_dir: &Path,
    keys: &dyn CheckpointKeyStore,
) -> Result<PlaintextMigrateReport, DaemonError> {
    let mut report = PlaintextMigrateReport::default();
    let rp_dir = state_dir.join("restore-points");
    let cas_dir = state_dir.join("restore-cas");

    let mut legacy_manifests: Vec<(String, PathBuf, serde_json::Value)> = Vec::new();
    if is_real_dir_nofollow(&rp_dir, "restore-points")? {
        let entries = fs::read_dir(&rp_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let val = read_manifest_json(&path)?;
            if matches!(
                val.get("schema").and_then(serde_json::Value::as_str),
                Some(RESTORE_POINT_SCHEMA_V1) | None
            ) {
                legacy_manifests.push((stem.to_owned(), path, val));
            }
        }
    }

    if legacy_manifests.is_empty() {
        report.pre_dirs_removed = remove_legacy_pre_dirs(&rp_dir)?;
        report.plaintext_blobs_removed = remove_unencrypted_cas_blobs(&cas_dir)?;
        return Ok(report);
    }

    let (key_id, key) = load_or_create_key(state_dir, keys)?;
    srx_sys::ensure_private_dir(&cas_dir, "restore cas dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;

    for (stem, path, val) in legacy_manifests {
        let pre_dir = rp_dir.join(format!("{stem}.pre"));
        let mut pre_blobs = BTreeMap::new();
        let mut pre_digests_sealed = BTreeMap::new();

        if let Some(pre_cas) = val.get("pre_cas").and_then(serde_json::Value::as_object) {
            for (rel, digest_val) in pre_cas {
                if is_unsafe_rel(rel) {
                    return Err(DaemonError::BadRequest(format!(
                        "Migration refused. Invalid path in {stem}.json."
                    )));
                }
                let expected_hex = digest_val.as_str().ok_or_else(|| {
                    DaemonError::BadRequest(format!(
                        "Migration refused. Invalid digest in {stem}.json."
                    ))
                })?;
                if !is_valid_blake3_hex(expected_hex) {
                    return Err(DaemonError::BadRequest(format!(
                        "Migration refused. Invalid digest in {stem}.json."
                    )));
                }
                let pre_file = pre_dir.join(rel);
                let bytes = if fs::symlink_metadata(&pre_file)
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    srx_sys::read_regular_file_capped(
                        &pre_file,
                        MAX_RESTORE_ARTIFACT_BYTES,
                        "legacy restore pre-image",
                    )
                    .map_err(|e| DaemonError::Io(e.to_string()))?
                } else {
                    srx_sys::read_regular_file_capped(
                        &cas_dir.join(expected_hex),
                        MAX_RESTORE_ARTIFACT_BYTES,
                        "legacy restore cas blob",
                    )
                    .map_err(|e| DaemonError::Io(e.to_string()))?
                };
                if blake3::hash(&bytes).to_hex().as_str() != expected_hex {
                    return Err(DaemonError::BadRequest(format!(
                        "Migration refused. Plaintext digest mismatch for {rel} in {stem}."
                    )));
                }
                let (cipher_hex, sealed_digest_hex) =
                    seal_pre_image_entry(&cas_dir, &key, &stem, rel, &bytes)?;
                pre_blobs.insert(rel.clone(), cipher_hex);
                pre_digests_sealed.insert(rel.clone(), sealed_digest_hex);
                report.blobs_encrypted += 1;
            }
        }

        let created_paths = validate_created_paths(&val)?;
        let session_id = val
            .get("session_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let head = val
            .get("head")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let created_ns = val
            .get("created_ns")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let migrated = serde_json::json!({
            "schema": RESTORE_POINT_SCHEMA_V2,
            "session_id": session_id,
            "head": head,
            "created_ns": created_ns,
            "key_id": key_id,
            "pre_blobs": pre_blobs,
            "pre_digests_sealed": pre_digests_sealed,
            "created_paths": created_paths,
        })
        .to_string();
        write_private_atomic(&path, migrated.as_bytes(), "migrated restore manifest")?;
        if fs::symlink_metadata(&pre_dir)
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        {
            fs::remove_dir_all(&pre_dir).map_err(|e| DaemonError::Io(e.to_string()))?;
            report.pre_dirs_removed += 1;
        }
        report.manifests_migrated += 1;
    }

    report.pre_dirs_removed += remove_legacy_pre_dirs(&rp_dir)?;
    report.plaintext_blobs_removed = remove_unencrypted_cas_blobs(&cas_dir)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use srx_sandbox_sys::keychain::InMemoryKeychainStore;

    struct UnavailableKeys;

    impl CheckpointKeyStore for UnavailableKeys {
        fn load(&self, _key_id: &str) -> Result<Option<CheckpointKey>, KernelError> {
            Err(KernelError::Storage("keyring locked".to_owned()))
        }

        fn save(&self, _key_id: &str, _key: &CheckpointKey) -> Result<(), KernelError> {
            Err(KernelError::Storage("keyring locked".to_owned()))
        }

        fn delete(&self, _key_id: &str) -> Result<(), KernelError> {
            Err(KernelError::Storage("keyring locked".to_owned()))
        }
    }

    fn temp_base(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("srxd-rp-{tag}-{}", uuid::Uuid::now_v7().simple()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {tag}: {e}"));
        dir
    }

    fn dir_contains_bytes(root: &Path, needle: &[u8]) -> bool {
        let Ok(entries) = fs::read_dir(root) else {
            return false;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                if dir_contains_bytes(&p, needle) {
                    return true;
                }
            } else if let Ok(data) = fs::read(&p)
                && data.windows(needle.len()).any(|w| w == needle)
            {
                return true;
            }
        }
        false
    }

    #[test]
    fn encrypted_restore_point_hides_secrets_and_restores_exact_bytes()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = temp_base("enc-rt");
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("src"))?;
        let secret: &[u8] = b"API_KEY=sk-live-super-secret-value\r\n\x00\xff";
        let secret_hex = blake3::hash(secret).to_hex().to_string();
        fs::write(ws.join("src/env.bin"), secret)?;

        let keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());
        let diff = "--- a/src/env.bin\n+++ b/src/env.bin\n--- /dev/null\n+++ b/new.txt\n";
        save_encrypted_restore_point(
            &state,
            &ws,
            "sess-1",
            "deadbeef",
            10,
            &["src/env.bin".to_owned(), "new.txt".to_owned()],
            diff.as_bytes(),
            &keys,
        )?;

        assert!(!state.join("restore-points/sess-1-10.pre").exists());
        assert!(!dir_contains_bytes(&state, b"sk-live-super-secret-value"));
        assert!(!dir_contains_bytes(&state, secret_hex.as_bytes()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let rp_mode = fs::metadata(state.join("restore-points"))?
                .permissions()
                .mode()
                & 0o777;
            let cas_mode = fs::metadata(state.join("restore-cas"))?
                .permissions()
                .mode()
                & 0o777;
            let m_mode = fs::metadata(state.join("restore-points/sess-1-10.json"))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(rp_mode, 0o700);
            assert_eq!(cas_mode, 0o700);
            assert_eq!(m_mode, 0o600);
        }

        fs::write(ws.join("src/env.bin"), b"overwritten")?;
        let manifest = read_manifest_json(&state.join("restore-points/sess-1-10.json"))?;
        restore_encrypted_pre_images(&state, &ws, "sess-1-10", &manifest, &keys)?;
        assert_eq!(fs::read(ws.join("src/env.bin"))?, secret);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn unavailable_keyring_fails_closed_without_writing_plaintext()
    -> Result<(), Box<dyn std::error::Error>> {
        let base = temp_base("no-key");
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws)?;
        fs::write(ws.join("a.txt"), b"token=secret123\n")?;

        let err = save_encrypted_restore_point(
            &state,
            &ws,
            "sess-lock",
            "abc",
            1,
            &["a.txt".to_owned()],
            b"--- a/a.txt\n+++ b/a.txt\n",
            &UnavailableKeys,
        );
        assert!(err.is_err());
        assert!(!state.join("restore-points/key-id").exists());
        assert!(!state.join("restore-points/sess-lock-1.json").exists());
        assert!(!state.join("restore-points/sess-lock-1.pre").exists());
        assert!(!state.join("restore-cas").exists());
        assert!(!dir_contains_bytes(&state, b"secret123"));

        // Save with a live key, then attempt undo with unavailable keyring -> fails closed.
        let live_keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());
        save_encrypted_restore_point(
            &state,
            &ws,
            "sess-lock",
            "abc",
            2,
            &["a.txt".to_owned()],
            b"--- a/a.txt\n+++ b/a.txt\n",
            &live_keys,
        )?;
        fs::write(ws.join("a.txt"), b"after-turn\n")?;
        let manifest = read_manifest_json(&state.join("restore-points/sess-lock-2.json"))?;
        assert!(
            restore_encrypted_pre_images(&state, &ws, "sess-lock-2", &manifest, &UnavailableKeys)
                .is_err()
        );
        assert!(
            load_encrypted_pre_digests(&state, "sess-lock-2", &manifest, &UnavailableKeys).is_err()
        );
        assert_eq!(fs::read(ws.join("a.txt"))?, b"after-turn\n");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn tamper_swap_and_wrong_key_fail_closed_atomically() -> Result<(), Box<dyn std::error::Error>>
    {
        let base = temp_base("tamper");
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws)?;
        fs::write(ws.join("a.txt"), b"alpha-secret\n")?;
        fs::write(ws.join("b.txt"), b"beta-secret\n")?;

        let keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());
        save_encrypted_restore_point(
            &state,
            &ws,
            "sess-t",
            "h",
            7,
            &["a.txt".to_owned(), "b.txt".to_owned()],
            b"",
            &keys,
        )?;
        fs::write(ws.join("a.txt"), b"changed-a")?;
        fs::write(ws.join("b.txt"), b"changed-b")?;

        let manifest = read_manifest_json(&state.join("restore-points/sess-t-7.json"))?;

        // Wrong key fails closed.
        let wrong_keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());
        assert!(
            restore_encrypted_pre_images(&state, &ws, "sess-t-7", &manifest, &wrong_keys).is_err()
        );
        assert_eq!(fs::read(ws.join("a.txt"))?, b"changed-a");

        // Swapping blob references fails closed without touching workspace.
        let mut swapped = manifest.clone();
        let a_blob = manifest["pre_blobs"]["a.txt"].clone();
        let b_blob = manifest["pre_blobs"]["b.txt"].clone();
        swapped["pre_blobs"]["a.txt"] = b_blob;
        swapped["pre_blobs"]["b.txt"] = a_blob.clone();
        assert!(restore_encrypted_pre_images(&state, &ws, "sess-t-7", &swapped, &keys).is_err());
        assert_eq!(fs::read(ws.join("a.txt"))?, b"changed-a");
        assert_eq!(fs::read(ws.join("b.txt"))?, b"changed-b");

        // Flipping 1 bit in an encrypted blob fails closed.
        let hex = a_blob.as_str().ok_or("missing a blob hex")?;
        let blob_path = state.join("restore-cas").join(format!("{hex}.enc"));
        let mut raw = fs::read(&blob_path)?;
        raw[0] ^= 0x01;
        fs::write(&blob_path, &raw)?;
        assert!(restore_encrypted_pre_images(&state, &ws, "sess-t-7", &manifest, &keys).is_err());
        assert_eq!(fs::read(ws.join("a.txt"))?, b"changed-a");
        assert_eq!(fs::read(ws.join("b.txt"))?, b"changed-b");

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn legacy_v1_is_refused_migrated_and_purged_safely() -> Result<(), Box<dyn std::error::Error>> {
        let base = temp_base("legacy");
        let state = base.join("state");
        let ws = base.join("ws");
        let rp = state.join("restore-points");
        let cas = state.join("restore-cas");
        fs::create_dir_all(rp.join("sess-old-1.pre"))?;
        fs::create_dir_all(&cas)?;
        fs::create_dir_all(&ws)?;

        let old_secret = b"LEGACY_SECRET=hunter2\n";
        let old_hex = blake3::hash(old_secret).to_hex().to_string();
        fs::write(rp.join("sess-old-1.pre/secret.env"), old_secret)?;
        fs::write(cas.join(&old_hex), old_secret)?;
        let v1_manifest = serde_json::json!({
            "schema": RESTORE_POINT_SCHEMA_V1,
            "session_id": "sess-old",
            "head": "deadbeef",
            "created_ns": 1i64,
            "pre_cas": { "secret.env": old_hex },
            "created_paths": [],
        });
        fs::write(rp.join("sess-old-1.json"), v1_manifest.to_string())?;

        // Direct read/restore of v1 fails closed with migration/purge guidance.
        let keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());
        let err = load_encrypted_pre_digests(&state, "sess-old-1", &v1_manifest, &keys)
            .err()
            .ok_or("expected v1 refusal")?;
        assert!(
            err.to_string()
                .contains("--migrate-plaintext-restore-points")
        );

        // Migration with unavailable keyring leaves legacy files intact.
        assert!(migrate_plaintext_restore_points(&state, &UnavailableKeys).is_err());
        assert!(rp.join("sess-old-1.pre").is_dir());
        assert!(cas.join(&old_hex).is_file());

        // Migration with live keyring encrypts v1 -> v2 and removes all plaintext copies.
        let mig = migrate_plaintext_restore_points(&state, &keys)?;
        assert_eq!(mig.manifests_migrated, 1);
        assert_eq!(mig.blobs_encrypted, 1);
        assert_eq!(mig.pre_dirs_removed, 1);
        assert_eq!(mig.plaintext_blobs_removed, 1);
        assert!(!rp.join("sess-old-1.pre").exists());
        assert!(!cas.join(&old_hex).exists());
        assert!(!dir_contains_bytes(&state, b"hunter2"));

        // Migrated v2 restores exact bytes.
        fs::write(ws.join("secret.env"), b"changed\n")?;
        let v2_manifest = read_manifest_json(&rp.join("sess-old-1.json"))?;
        restore_encrypted_pre_images(&state, &ws, "sess-old-1", &v2_manifest, &keys)?;
        assert_eq!(fs::read(ws.join("secret.env"))?, old_secret);

        // Seed another v1 record and verify purge deletes ONLY plaintext artifacts.
        let p2_secret = b"PURGE_ME=xyz\n";
        let p2_hex = blake3::hash(p2_secret).to_hex().to_string();
        fs::create_dir_all(rp.join("sess-old-2.pre"))?;
        fs::write(rp.join("sess-old-2.pre/p.env"), p2_secret)?;
        fs::write(cas.join(&p2_hex), p2_secret)?;
        fs::write(rp.join("sess-old-2.diff"), "--- a/p.env\n+++ b/p.env\n")?;
        fs::write(
            rp.join("sess-old-2.json"),
            serde_json::json!({
                "schema": RESTORE_POINT_SCHEMA_V1,
                "pre_cas": { "p.env": p2_hex },
                "created_paths": [],
            })
            .to_string(),
        )?;

        let purge = purge_plaintext_restore_points(&state)?;
        assert_eq!(purge.manifests_removed, 1);
        assert_eq!(purge.pre_dirs_removed, 1);
        assert_eq!(purge.plaintext_blobs_removed, 1);
        assert!(!rp.join("sess-old-2.json").exists());
        assert!(!rp.join("sess-old-2.pre").exists());
        assert!(!rp.join("sess-old-2.diff").exists());
        assert!(!cas.join(&p2_hex).exists());
        // Encrypted v2 record remains intact.
        assert!(rp.join("sess-old-1.json").is_file());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn restore_private_read_and_purge_enforce_hardlink_mode_and_symlink_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = temp_base("unix-guards");
        let state = base.join("state");
        let ws = base.join("ws");
        let outside = base.join("outside");
        fs::create_dir_all(ws.join("sub"))?;
        fs::create_dir_all(&outside)?;
        fs::write(ws.join("sub/file.txt"), b"orig-secret")?;
        let keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());

        save_encrypted_restore_point(
            &state,
            &ws,
            "s-sym",
            "deadbeef",
            1,
            &["sub/file.txt".to_owned()],
            b"",
            &keys,
        )?;
        let manifest = read_manifest_json(&state.join("restore-points/s-sym-1.json"))?;
        // Swap workspace/sub to a symlink pointing outside the workspace.
        fs::remove_dir_all(ws.join("sub"))?;
        symlink(&outside, ws.join("sub"))?;
        assert!(restore_encrypted_pre_images(&state, &ws, "s-sym-1", &manifest, &keys).is_err());
        assert!(!outside.join("file.txt").exists());

        // read_private_regular_capped rejects 0o644 and hardlinked files.
        let sample = base.join("secret.bin");
        fs::write(&sample, b"hello")?;
        fs::set_permissions(&sample, fs::Permissions::from_mode(0o644))?;
        assert!(read_private_regular_capped(&sample, 64, "sample").is_err());
        fs::set_permissions(&sample, fs::Permissions::from_mode(0o600))?;
        assert_eq!(
            read_private_regular_capped(&sample, 64, "sample")?,
            b"hello".to_vec()
        );
        let alias = base.join("alias.bin");
        fs::hard_link(&sample, &alias)?;
        assert!(read_private_regular_capped(&sample, 64, "sample").is_err());

        // purge_plaintext_restore_points refuses symlinked restore-points / restore-cas dirs.
        let sym_state = base.join("sym-state");
        fs::create_dir_all(&sym_state)?;
        symlink(&outside, sym_state.join("restore-points"))?;
        assert!(purge_plaintext_restore_points(&sym_state).is_err());

        let _ = fs::remove_file(sym_state.join("restore-points"));
        symlink(&outside, sym_state.join("restore-cas"))?;
        assert!(purge_plaintext_restore_points(&sym_state).is_err());

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn restore_deleted_file_preserves_original_unix_mode() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::os::unix::fs::PermissionsExt;

        let base = temp_base("preserve-mode");
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws)?;
        let script = ws.join("run.sh");
        fs::write(&script, b"#!/bin/sh\necho ok\n")?;
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755))?;
        let keys = KeychainRestoreKeys::new(InMemoryKeychainStore::new());

        save_encrypted_restore_point(
            &state,
            &ws,
            "s-mode",
            "deadbeef",
            2,
            &["run.sh".to_owned()],
            b"",
            &keys,
        )?;
        let manifest = read_manifest_json(&state.join("restore-points/s-mode-2.json"))?;
        assert_eq!(
            manifest
                .get("pre_modes")
                .and_then(|m| m.get("run.sh"))
                .and_then(serde_json::Value::as_u64),
            Some(0o755)
        );
        fs::remove_file(&script)?;
        restore_encrypted_pre_images(&state, &ws, "s-mode-2", &manifest, &keys)?;
        assert_eq!(fs::read(&script)?, b"#!/bin/sh\necho ok\n");
        let restored_mode = fs::metadata(&script)?.permissions().mode() & 0o777;
        assert_eq!(restored_mode, 0o755);

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
