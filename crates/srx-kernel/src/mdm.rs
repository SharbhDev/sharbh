//! Fail-closed OS root-owned `OrgMdm` policy loader (`ConfigLayer::OrgMdm = 4`, `FF-011`).

use crate::config::MdmPolicyLoader;
use crate::dag::KernelError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

/// Maximum accepted byte size for one `OrgMdm` policy file (`256 KiB`).
pub const MAX_ORG_MDM_POLICY_BYTES: usize = 256 * 1024;
/// Maximum accepted byte size for one detached `OrgMdm` Ed25519 signature file.
const MAX_ORG_MDM_SIG_BYTES: usize = 256;
/// Domain-separation prefix bound into detached `OrgMdm` Ed25519 signatures.
pub const MDM_SIGNATURE_DOMAIN: &[u8] = b"sharbh-org-mdm-v1\n";

/// Platform `O_NOFOLLOW` flag for symlink-safe opens with `#![forbid(unsafe_code)]`.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

/// Platform `O_NONBLOCK` flag so FIFOs never block `open_mdm_nofollow`.
#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

/// Returns the default OS root-owned `OrgMdm` policy path.
pub fn default_os_mdm_path() -> &'static Path {
    #[cfg(target_os = "macos")]
    {
        Path::new("/Library/Managed Preferences/dev.sharbh.policy.json")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        Path::new("/etc/sharbh/org-mdm.json")
    }
    #[cfg(windows)]
    {
        Path::new(r"C:\ProgramData\Sharbh\org-mdm.json")
    }
}

/// Signs raw `OrgMdm` policy bytes with the canonical domain-separation prefix.
pub fn sign_mdm_policy_payload(payload: &[u8], signing_key: &SigningKey) -> [u8; 64] {
    let mut msg = Vec::with_capacity(MDM_SIGNATURE_DOMAIN.len() + payload.len());
    msg.extend_from_slice(MDM_SIGNATURE_DOMAIN);
    msg.extend_from_slice(payload);
    signing_key.sign(&msg).to_bytes()
}

#[cfg(windows)]
const WIN_FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const WIN_FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const WIN_FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
#[cfg(windows)]
const WIN_READ_CONTROL: u32 = 0x0002_0000;

/// Filesystem `OrgMdm` policy loader enforcing `O_NOFOLLOW`, owner UID / Windows admin SID & DACL,
/// non-writable mode, bounded reads, and optional detached Ed25519 signature verification (`FF-011`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMdmPolicyLoader {
    path: PathBuf,
    sig_path: Option<PathBuf>,
    pinned_verifying_key: Option<[u8; 32]>,
    required_uid: Option<u32>,
    enforce_owner_acl: bool,
    max_bytes: usize,
}

impl FsMdmPolicyLoader {
    /// Constructs a loader targeting the default OS root-owned `OrgMdm` path.
    pub fn os_default() -> Self {
        Self::new(default_os_mdm_path())
    }

    /// Constructs a loader for `path` requiring root UID (`0`) on Unix or `SYSTEM`/Administrators
    /// ownership and non-writable DACL on Windows.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        #[cfg(unix)]
        let required_uid = Some(0);
        #[cfg(not(unix))]
        let required_uid = None;
        Self {
            path: path.into(),
            sig_path: None,
            pinned_verifying_key: None,
            required_uid,
            enforce_owner_acl: true,
            max_bytes: MAX_ORG_MDM_POLICY_BYTES,
        }
    }

    /// Requires a detached Ed25519 signature at `sig_path` verified against `verifying_key_bytes`.
    pub fn with_ed25519_pin(
        mut self,
        sig_path: impl Into<PathBuf>,
        verifying_key_bytes: [u8; 32],
    ) -> Self {
        self.sig_path = Some(sig_path.into());
        self.pinned_verifying_key = Some(verifying_key_bytes);
        self
    }

    /// Overrides the expected Unix owner UID (for example in isolated non-root tests).
    pub fn with_required_uid(mut self, uid: u32) -> Self {
        self.required_uid = Some(uid);
        self
    }

    /// Sets the maximum accepted policy file size, clamped to `1..=MAX_ORG_MDM_POLICY_BYTES`.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes.clamp(1, MAX_ORG_MDM_POLICY_BYTES);
        self
    }

    /// Returns the configured policy file path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn validate_mdm_path(path: &Path, label: &str) -> Result<(), KernelError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(KernelError::PolicyDenied(format!(
            "{label} path must be absolute"
        )));
    }
    if path
        .to_string_lossy()
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(KernelError::PolicyDenied(format!(
            "{label} path must not contain control or invisible characters"
        )));
    }
    let raw = path.to_string_lossy();
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || raw.split(['/', '\\']).any(|s| s == "." || s == "..")
    {
        return Err(KernelError::PolicyDenied(format!(
            "{label} path must not contain parent or current-dir traversal"
        )));
    }
    let mut anc = path.parent();
    while let Some(dir) = anc {
        if let Ok(meta) = std::fs::symlink_metadata(dir)
            && meta.file_type().is_symlink()
        {
            return Err(KernelError::PolicyDenied(format!(
                "{label} ancestor directory must not be a symlink"
            )));
        }
        anc = dir.parent();
    }
    Ok(())
}

fn open_mdm_nofollow(path: &Path, label: &str) -> Result<Option<File>, KernelError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(WIN_FILE_FLAG_OPEN_REPARSE_POINT);
    }
    match opts.open(path) {
        Ok(file) => Ok(Some(file)),
        Err(err) => {
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && meta.file_type().is_symlink()
            {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} path must not be a symlink"
                )));
            }
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(None);
            }
            Err(KernelError::PolicyDenied(format!(
                "failed to open {label}: {err}"
            )))
        }
    }
}

fn read_confined_mdm_file(
    path: &Path,
    required_uid: Option<u32>,
    enforce_owner_acl: bool,
    max_bytes: usize,
    label: &str,
) -> Result<Option<Vec<u8>>, KernelError> {
    validate_mdm_path(path, label)?;
    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(KernelError::PolicyDenied(format!(
                "failed to stat {label}: {err}"
            )));
        }
    };
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be a regular non-symlink file"
        )));
    }
    let Some(file) = open_mdm_nofollow(path, label)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .map_err(|e| KernelError::PolicyDenied(format!("failed to stat {label}: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(KernelError::PolicyDenied(format!(
            "{label} must be a regular file"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err(KernelError::PolicyDenied(format!(
                "{label} changed during open"
            )));
        }
        if let Some(parent) = path.parent() {
            let parent_meta = std::fs::symlink_metadata(parent).map_err(|e| {
                KernelError::PolicyDenied(format!("failed to stat {label} parent: {e}"))
            })?;
            if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} parent must be a regular directory"
                )));
            }
            if (parent_meta.mode() & 0o022) != 0 {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} parent mode {:04o} must not be group or world writable",
                    parent_meta.mode() & 0o7777
                )));
            }
            if let Some(expected_uid) = required_uid
                && parent_meta.uid() != expected_uid
            {
                return Err(KernelError::PolicyDenied(format!(
                    "{label} parent owner uid {} does not match required uid {expected_uid}",
                    parent_meta.uid()
                )));
            }
        }
        if let Some(expected_uid) = required_uid
            && meta.uid() != expected_uid
        {
            return Err(KernelError::PolicyDenied(format!(
                "{label} owner uid {} does not match required uid {expected_uid}",
                meta.uid()
            )));
        }
        if (meta.mode() & 0o6022) != 0 {
            return Err(KernelError::PolicyDenied(format!(
                "{label} mode {:04o} must not be setuid/setgid or group/world writable",
                meta.mode() & 0o7777
            )));
        }
        let _ = enforce_owner_acl;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use std::os::windows::io::AsHandle;
        let _ = required_uid;
        let _ = &pre_meta;
        if (meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(KernelError::PolicyDenied(format!(
                "{label} must not be a reparse point"
            )));
        }
        if enforce_owner_acl {
            srx_proto::verify_windows_admin_owned_handle(file.as_handle()).map_err(|e| {
                KernelError::PolicyDenied(format!("{label} windows acl check failed: {e}"))
            })?;
            if let Some(parent) = path.parent() {
                let parent_file = OpenOptions::new()
                    .access_mode(WIN_READ_CONTROL)
                    .custom_flags(WIN_FILE_FLAG_BACKUP_SEMANTICS | WIN_FILE_FLAG_OPEN_REPARSE_POINT)
                    .open(parent)
                    .map_err(|e| {
                        KernelError::PolicyDenied(format!("failed to open {label} parent: {e}"))
                    })?;
                let parent_meta = parent_file.metadata().map_err(|e| {
                    KernelError::PolicyDenied(format!("failed to stat {label} parent: {e}"))
                })?;
                if (parent_meta.file_attributes() & WIN_FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(KernelError::PolicyDenied(format!(
                        "{label} parent must not be a reparse point"
                    )));
                }
                srx_proto::verify_windows_admin_owned_handle(parent_file.as_handle()).map_err(
                    |e| {
                        KernelError::PolicyDenied(format!(
                            "{label} parent windows acl check failed: {e}"
                        ))
                    },
                )?;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = required_uid;
        let _ = enforce_owner_acl;
        let _ = &pre_meta;
    }

    if meta.len() > max_bytes as u64 {
        return Err(KernelError::PolicyDenied(format!(
            "{label} exceeds {max_bytes} byte limit"
        )));
    }

    let mut bytes = Vec::new();
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| KernelError::PolicyDenied(format!("failed to read {label}: {e}")))?;
    if bytes.len() > max_bytes {
        return Err(KernelError::PolicyDenied(format!(
            "{label} exceeds {max_bytes} byte limit"
        )));
    }
    Ok(Some(bytes))
}

fn decode_hex_64(hex: &str) -> Result<[u8; 64], KernelError> {
    let raw = hex.as_bytes();
    if raw.len() != 128 {
        return Err(KernelError::PolicyDenied(
            "org mdm hex signature must be 128 characters".to_owned(),
        ));
    }
    let mut out = [0u8; 64];
    for (idx, pair) in raw.as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, KernelError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(KernelError::PolicyDenied(
            "invalid hex character in org mdm signature".to_owned(),
        )),
    }
}

fn parse_ed25519_signature(raw: &[u8]) -> Result<Signature, KernelError> {
    let sig_bytes: [u8; 64] = if raw.len() == 64 {
        let mut arr = [0u8; 64];
        arr.copy_from_slice(raw);
        arr
    } else {
        let text = std::str::from_utf8(raw).map_err(|_| {
            KernelError::PolicyDenied("org mdm signature must be 64 raw bytes or hex".to_owned())
        })?;
        decode_hex_64(text.trim())?
    };
    if sig_bytes == [0u8; 64] {
        return Err(KernelError::PolicyDenied(
            "org mdm all-zero ed25519 signature rejected".to_owned(),
        ));
    }
    Ok(Signature::from_bytes(&sig_bytes))
}

impl MdmPolicyLoader for FsMdmPolicyLoader {
    fn load_org_policy(&self) -> Result<Option<String>, KernelError> {
        let Some(bytes) = read_confined_mdm_file(
            &self.path,
            self.required_uid,
            self.enforce_owner_acl,
            self.max_bytes,
            "org mdm policy",
        )?
        else {
            if let (Some(sig_path), Some(_)) = (&self.sig_path, &self.pinned_verifying_key) {
                validate_mdm_path(sig_path, "org mdm signature")?;
                if std::fs::symlink_metadata(sig_path).is_ok() {
                    return Err(KernelError::PolicyDenied(
                        "org mdm policy missing while signature file exists".to_owned(),
                    ));
                }
            }
            return Ok(None);
        };

        if self.sig_path.is_some() != self.pinned_verifying_key.is_some() {
            return Err(KernelError::PolicyDenied(
                "incomplete org mdm signature pin configuration".to_owned(),
            ));
        }
        if let (Some(sig_path), Some(pk_bytes)) = (&self.sig_path, &self.pinned_verifying_key) {
            if sig_path == &self.path {
                return Err(KernelError::PolicyDenied(
                    "org mdm signature path must differ from policy path".to_owned(),
                ));
            }
            let Some(sig_raw) = read_confined_mdm_file(
                sig_path,
                self.required_uid,
                self.enforce_owner_acl,
                MAX_ORG_MDM_SIG_BYTES,
                "org mdm signature",
            )?
            else {
                return Err(KernelError::PolicyDenied(
                    "missing org mdm signature file".to_owned(),
                ));
            };
            let sig = parse_ed25519_signature(&sig_raw)?;
            if pk_bytes == &[0u8; 32] {
                return Err(KernelError::PolicyDenied(
                    "invalid pinned org mdm verifying key: all-zero key rejected".to_owned(),
                ));
            }
            let vk = VerifyingKey::from_bytes(pk_bytes).map_err(|e| {
                KernelError::PolicyDenied(format!("invalid pinned org mdm verifying key: {e}"))
            })?;
            if vk.is_weak() {
                return Err(KernelError::PolicyDenied(
                    "weak small-order org mdm verifying key rejected".to_owned(),
                ));
            }
            let mut msg = Vec::with_capacity(MDM_SIGNATURE_DOMAIN.len() + bytes.len());
            msg.extend_from_slice(MDM_SIGNATURE_DOMAIN);
            msg.extend_from_slice(&bytes);
            vk.verify_strict(&msg, &sig).map_err(|_| {
                KernelError::PolicyDenied(
                    "org mdm ed25519 signature verification failed".to_owned(),
                )
            })?;
        }

        let raw = String::from_utf8(bytes).map_err(|_| {
            KernelError::ConfigWeakenDenied("org mdm policy must be valid UTF-8".to_owned())
        })?;
        let parsed: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
            KernelError::ConfigWeakenDenied(format!("malformed org mdm policy json: {e}"))
        })?;
        if !parsed.is_object() {
            return Err(KernelError::ConfigWeakenDenied(
                "org mdm policy json must be an object".to_owned(),
            ));
        }
        let _ = crate::to_jcs(&parsed)?;
        Ok(Some(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ed25519_signature_rejects_all_zero_raw_and_hex() {
        assert!(parse_ed25519_signature(&[0u8; 64]).is_err());
        assert!(parse_ed25519_signature("0".repeat(128).as_bytes()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn load_org_policy_rejects_weak_small_order_key_and_same_sig_path() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-kernel-mdm-unit-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .unwrap_or_else(|e| panic!("chmod dir: {e}"));
        let canon = std::fs::canonicalize(&dir).unwrap_or_else(|e| panic!("canon: {e}"));
        let uid = std::fs::symlink_metadata(&canon)
            .unwrap_or_else(|e| panic!("stat dir: {e}"))
            .uid();

        let pol = canon.join("org-mdm.json");
        let sig = canon.join("org-mdm.sig");
        std::fs::write(&pol, br#"{"schema_version":1}"#)
            .unwrap_or_else(|e| panic!("write pol: {e}"));
        std::fs::write(&sig, [1u8; 64]).unwrap_or_else(|e| panic!("write sig: {e}"));
        std::fs::set_permissions(&pol, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod pol: {e}"));
        std::fs::set_permissions(&sig, std::fs::Permissions::from_mode(0o600))
            .unwrap_or_else(|e| panic!("chmod sig: {e}"));

        let mut weak_pk = [0u8; 32];
        weak_pk[0] = 1;
        let weak_loader = FsMdmPolicyLoader::new(&pol)
            .with_required_uid(uid)
            .with_ed25519_pin(&sig, weak_pk);
        assert!(matches!(
            weak_loader.load_org_policy(),
            Err(KernelError::PolicyDenied(_))
        ));

        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let same_path_loader = FsMdmPolicyLoader::new(&pol)
            .with_required_uid(uid)
            .with_ed25519_pin(&pol, sk.verifying_key().to_bytes());
        assert!(matches!(
            same_path_loader.load_org_policy(),
            Err(KernelError::PolicyDenied(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
