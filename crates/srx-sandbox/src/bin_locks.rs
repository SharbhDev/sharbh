//! Resolve-then-pin TOFU binary custody (`bin-locks.toml`, `ADR-0035` Decision #4).

use crate::SandboxError;
use sha2::{Digest, Sha256};
use srx_proto::{EgressTier, is_invisible_or_control};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use subtle::ConstantTimeEq;

/// Current schema version for `bin-locks.toml` (v2 adds optional `bundle_merkle_blake3`).
pub const BIN_LOCKS_SCHEMA_VERSION: u32 = 2;
/// Canonical filename stored under `$XDG_STATE_HOME/srx/`.
pub const BIN_LOCKS_FILENAME: &str = "bin-locks.toml";
/// Maximum accepted size for `bin-locks.toml` (`1 MiB`).
pub const MAX_BIN_LOCKS_FILE_BYTES: usize = 1024 * 1024;
/// Maximum number of pinned tool entries allowed in one lockfile.
pub const MAX_BIN_LOCK_ENTRIES: usize = 512;
/// Maximum binary size hashed during resolve-then-pin verification (`256 MiB`).
pub const MAX_BIN_LOCK_BINARY_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum UTF-8 byte length for a `tool_id`.
pub const MAX_TOOL_ID_BYTES: usize = 128;

/// Provenance class governing whether TOFU auto-pinning is allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolProvenance {
    /// Operator-owned local toolchain binary eligible for read-only air-gapped TOFU auto-pin.
    OperatorLocal,
    /// Repository-declared or external binary that always requires explicit pinning.
    RepoDeclared,
}

/// Security policy describing one protocol helper or external tool launch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinLockPolicy {
    pub tool_id: String,
    pub provenance: ToolProvenance,
    pub read_only: bool,
    pub egress_tier: EgressTier,
}

impl BinLockPolicy {
    /// Returns `true` only for operator-owned, read-only, air-gapped tools.
    pub fn allows_tofu_auto_pin(&self) -> bool {
        self.provenance == ToolProvenance::OperatorLocal
            && self.read_only
            && self.egress_tier == EgressTier::AirgapLocal
    }
}

/// One persisted `[[bin]]` entry inside `bin-locks.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinLockEntry {
    pub tool_id: String,
    pub canonical_path: PathBuf,
    pub sha256: String,
    pub pinned_at_secs: u64,
    pub read_only: bool,
    pub auto_pinned: bool,
    /// Optional BLAKE3 Merkle root for directory-bundled CLIs (`bin-locks.toml` v2, `ADR-0046`).
    pub bundle_merkle_blake3: Option<String>,
}

/// Outcome returned by [`BinLockStore::resolve_or_verify`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinVerifyOutcome {
    /// Binary matched an existing pinned entry with strict `O_NOFOLLOW` verification.
    Verified(BinLockEntry),
    /// Operator-owned read-only air-gapped tool was resolved and auto-pinned in memory.
    AutoPinned(BinLockEntry),
}

impl PinVerifyOutcome {
    /// Returns the verified or newly auto-pinned lock entry.
    pub fn entry(&self) -> &BinLockEntry {
        match self {
            Self::Verified(e) | Self::AutoPinned(e) => e,
        }
    }
}

/// In-memory representation of `$XDG_STATE_HOME/srx/bin-locks.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BinLockStore {
    pub schema_version: u32,
    entries: BTreeMap<String, BinLockEntry>,
}

impl Default for BinLockStore {
    fn default() -> Self {
        Self::new()
    }
}

fn ensure_no_symlink_parent_ancestors(parent: &Path, label: &str) -> Result<(), SandboxError> {
    for anc in parent.ancestors() {
        if anc.as_os_str().is_empty() || anc == Path::new("/") || anc == Path::new(".") {
            continue;
        }
        #[cfg(target_os = "macos")]
        if matches!(anc.to_str(), Some("/var" | "/tmp" | "/etc")) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(anc)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(SandboxError::PolicyDenied(format!(
                "{label} '{}' must be a non-symlink directory",
                anc.display()
            )));
        }
    }
    Ok(())
}

fn validate_bin_locks_file_path(path: &Path) -> Result<(), SandboxError> {
    srx_sys::validate_clean_dir_path(path, "bin-locks path")
        .map_err(|e| SandboxError::PolicyDenied(format!("invalid bin-locks path: {e}")))?;
    let raw = path.to_string_lossy();
    let untrimmed_leaf = path.file_name().is_some_and(|n| {
        let s = n.to_string_lossy();
        s.trim() != s
    });
    if raw.trim() != raw.as_ref() || untrimmed_leaf {
        return Err(SandboxError::PolicyDenied(
            "bin-locks path must not have leading or trailing whitespace".to_owned(),
        ));
    }
    Ok(())
}

impl BinLockStore {
    /// Creates an empty lockfile store at [`BIN_LOCKS_SCHEMA_VERSION`].
    pub fn new() -> Self {
        Self {
            schema_version: BIN_LOCKS_SCHEMA_VERSION,
            entries: BTreeMap::new(),
        }
    }

    /// Returns all pinned entries keyed by `tool_id`.
    pub fn entries(&self) -> &BTreeMap<String, BinLockEntry> {
        &self.entries
    }

    /// Loads `bin-locks.toml` with symlink, permission, hardlink, and size checks. Missing files return an empty store.
    pub fn load(path: &Path) -> Result<Self, SandboxError> {
        validate_bin_locks_file_path(path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            ensure_no_symlink_parent_ancestors(parent, "bin-locks parent directory")?;
        }
        let Some(file) = srx_sys::open_regular_read_nofollow_if_exists(path)
            .map_err(|e| SandboxError::PolicyDenied(format!("open bin-locks.toml failed: {e}")))?
        else {
            return Ok(Self::new());
        };
        let meta = file
            .metadata()
            .map_err(|e| SandboxError::PolicyDenied(format!("stat bin-locks.toml failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(SandboxError::PolicyDenied(
                "bin-locks.toml must be a non-symlink regular file".to_owned(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 || (meta.mode() & 0o077) != 0 {
                return Err(SandboxError::PolicyDenied(
                    "bin-locks.toml must be owner-only 0600 with a single link".to_owned(),
                ));
            }
        }
        let max_bytes = MAX_BIN_LOCKS_FILE_BYTES as u64;
        if meta.len() > max_bytes {
            return Err(SandboxError::BodyTooLarge {
                actual: meta.len(),
                limit: max_bytes,
            });
        }
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| SandboxError::PolicyDenied(format!("read bin-locks.toml failed: {e}")))?;
        if bytes.len() > MAX_BIN_LOCKS_FILE_BYTES {
            return Err(SandboxError::BodyTooLarge {
                actual: bytes.len() as u64,
                limit: max_bytes,
            });
        }
        let text = String::from_utf8(bytes).map_err(|e| {
            SandboxError::PolicyDenied(format!("bin-locks.toml must be valid UTF-8: {e}"))
        })?;
        Self::parse_toml(&text)
    }

    /// Saves `bin-locks.toml` atomically inside a `0700` parent dir with `0600` file mode.
    pub fn save(&self, path: &Path) -> Result<(), SandboxError> {
        validate_bin_locks_file_path(path)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                SandboxError::PolicyDenied(
                    "bin-locks path must include a parent directory".to_owned(),
                )
            })?;
        ensure_no_symlink_parent_ancestors(parent, "bin-locks parent directory")?;
        let filename = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            SandboxError::PolicyDenied("bin-locks path must end in a UTF-8 filename".to_owned())
        })?;
        if filename.is_empty() || filename.chars().any(is_invisible_or_control) {
            return Err(SandboxError::PolicyDenied(
                "bin-locks filename must be non-empty and free of control chars".to_owned(),
            ));
        }
        let encoded = self.to_toml()?;
        let confined = srx_sys::ensure_private_dir(parent, "bin-locks dir").map_err(|e| {
            SandboxError::PolicyDenied(format!("prepare bin-locks dir failed: {e}"))
        })?;
        srx_sys::write_atomic_batch_under(
            &srx_sys::NativeFs,
            &confined,
            &[(filename, encoded.as_bytes())],
        )
        .map_err(|e| {
            SandboxError::HelperSpawnFailed(format!("write bin-locks.toml failed: {e}"))
        })?;
        srx_sys::harden_regular_file_mode_0600(path, "bin-locks.toml")
            .map_err(|e| SandboxError::PolicyDenied(format!("chmod bin-locks.toml failed: {e}")))?;
        Ok(())
    }

    /// Resolves symlinks on `candidate`, hashes the canonical target, and records an explicit pin.
    pub fn pin_explicit(
        &mut self,
        tool_id: &str,
        candidate: &Path,
        read_only: bool,
        now_secs: u64,
    ) -> Result<BinLockEntry, SandboxError> {
        validate_tool_id(tool_id)?;
        if !self.entries.contains_key(tool_id) && self.entries.len() >= MAX_BIN_LOCK_ENTRIES {
            return Err(SandboxError::PolicyDenied(format!(
                "bin-locks entry cap exceeded ({MAX_BIN_LOCK_ENTRIES})"
            )));
        }
        let (canonical_path, sha256) = resolve_and_hash_binary(candidate)?;
        let entry = BinLockEntry {
            tool_id: tool_id.to_owned(),
            canonical_path,
            sha256,
            pinned_at_secs: now_secs,
            read_only,
            auto_pinned: false,
            bundle_merkle_blake3: None,
        };
        self.entries.insert(entry.tool_id.clone(), entry.clone());
        Ok(entry)
    }

    /// Verifies an existing pin with strict `O_NOFOLLOW`, or TOFU auto-pins eligible local tools.
    pub fn resolve_or_verify(
        &mut self,
        policy: &BinLockPolicy,
        candidate: &Path,
        now_secs: u64,
    ) -> Result<PinVerifyOutcome, SandboxError> {
        validate_tool_id(&policy.tool_id)?;
        if let Some(existing) = self.entries.get(&policy.tool_id).cloned() {
            if existing.auto_pinned && !policy.allows_tofu_auto_pin() {
                return Err(SandboxError::PolicyDenied(format!(
                    "auto-pinned tool '{}' requires explicit pin before non-read-only, networked, or repo-declared launch",
                    policy.tool_id
                )));
            }
            if existing.read_only && !policy.read_only {
                return Err(SandboxError::PolicyDenied(format!(
                    "read-only pin for tool '{}' requires explicit non-read-only pin before launch",
                    policy.tool_id
                )));
            }
            verify_canonical_binary_nofollow(&existing.canonical_path, &existing.sha256)?;
            return Ok(PinVerifyOutcome::Verified(existing));
        }
        if !policy.allows_tofu_auto_pin() {
            return Err(SandboxError::PolicyDenied(format!(
                "tool '{}' requires explicit pin before launch (provenance={:?}, read_only={}, egress={:?})",
                policy.tool_id, policy.provenance, policy.read_only, policy.egress_tier
            )));
        }
        if self.entries.len() >= MAX_BIN_LOCK_ENTRIES {
            return Err(SandboxError::PolicyDenied(format!(
                "bin-locks entry cap exceeded ({MAX_BIN_LOCK_ENTRIES})"
            )));
        }
        let (canonical_path, sha256) = resolve_and_hash_binary(candidate)?;
        let entry = BinLockEntry {
            tool_id: policy.tool_id.clone(),
            canonical_path,
            sha256,
            pinned_at_secs: now_secs,
            read_only: policy.read_only,
            auto_pinned: true,
            bundle_merkle_blake3: None,
        };
        self.entries.insert(entry.tool_id.clone(), entry.clone());
        Ok(PinVerifyOutcome::AutoPinned(entry))
    }

    /// Serializes this store to deterministic TOML text.
    pub fn to_toml(&self) -> Result<String, SandboxError> {
        if self.schema_version != BIN_LOCKS_SCHEMA_VERSION {
            return Err(SandboxError::PolicyDenied(format!(
                "unsupported bin-locks schema_version {}",
                self.schema_version
            )));
        }
        let mut out = String::new();
        out.push_str(&format!("schema_version = {}\n", self.schema_version));
        for entry in self.entries.values() {
            validate_tool_id(&entry.tool_id)?;
            validate_abs_clean_path(&entry.canonical_path, "canonical_path")?;
            let _ = decode_sha256_lower(&entry.sha256)?;
            let canonical = entry.canonical_path.to_str().ok_or_else(|| {
                SandboxError::PolicyDenied("canonical_path must be valid UTF-8".to_owned())
            })?;
            out.push_str("\n[[bin]]\n");
            out.push_str(&format!(
                "tool_id = \"{}\"\n",
                escape_toml_string(&entry.tool_id)
            ));
            out.push_str(&format!(
                "canonical_path = \"{}\"\n",
                escape_toml_string(canonical)
            ));
            out.push_str(&format!("sha256 = \"{}\"\n", entry.sha256));
            out.push_str(&format!("pinned_at_secs = {}\n", entry.pinned_at_secs));
            out.push_str(&format!("read_only = {}\n", entry.read_only));
            out.push_str(&format!("auto_pinned = {}\n", entry.auto_pinned));
            if let Some(ref merkle) = entry.bundle_merkle_blake3 {
                let _ = decode_sha256_lower(merkle)?;
                out.push_str(&format!("bundle_merkle_blake3 = \"{merkle}\"\n"));
            }
        }
        Ok(out)
    }

    /// Parses strict `bin-locks.toml` content, rejecting unknown keys and duplicates.
    pub fn parse_toml(raw: &str) -> Result<Self, SandboxError> {
        if raw.len() > MAX_BIN_LOCKS_FILE_BYTES {
            return Err(SandboxError::BodyTooLarge {
                actual: raw.len() as u64,
                limit: MAX_BIN_LOCKS_FILE_BYTES as u64,
            });
        }
        let mut schema_version: Option<u32> = None;
        let mut entries: BTreeMap<String, BinLockEntry> = BTreeMap::new();
        let mut current: Option<PartialEntry> = None;

        for (idx, raw_line) in raw.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line == "[[bin]]" {
                if let Some(partial) = current.take() {
                    insert_partial_entry(&mut entries, partial, line_no)?;
                }
                current = Some(PartialEntry::default());
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(SandboxError::PolicyDenied(format!(
                    "bin-locks.toml line {line_no}: expected key = value"
                )));
            };
            let key = raw_key.trim();
            let val = raw_val.trim();
            if let Some(ref mut partial) = current {
                partial.apply(key, val, line_no)?;
            } else if key == "schema_version" {
                if schema_version.is_some() {
                    return Err(SandboxError::PolicyDenied(format!(
                        "bin-locks.toml line {line_no}: duplicate schema_version"
                    )));
                }
                let parsed = val.parse::<u32>().map_err(|_| {
                    SandboxError::PolicyDenied(format!(
                        "bin-locks.toml line {line_no}: invalid schema_version"
                    ))
                })?;
                schema_version = Some(parsed);
            } else {
                return Err(SandboxError::PolicyDenied(format!(
                    "bin-locks.toml line {line_no}: unknown top-level key '{key}'"
                )));
            }
        }
        if let Some(partial) = current.take() {
            insert_partial_entry(&mut entries, partial, raw.lines().count())?;
        }
        let ver = schema_version.ok_or_else(|| {
            SandboxError::PolicyDenied("bin-locks.toml missing schema_version".to_owned())
        })?;
        if ver != 1 && ver != BIN_LOCKS_SCHEMA_VERSION {
            return Err(SandboxError::PolicyDenied(format!(
                "unsupported bin-locks schema_version {ver}"
            )));
        }
        Ok(Self {
            schema_version: ver,
            entries,
        })
    }
}

/// Resolves symlinks at registration time, then hashes the canonical regular file via `O_NOFOLLOW`.
pub fn resolve_and_hash_binary(candidate: &Path) -> Result<(PathBuf, String), SandboxError> {
    if candidate.as_os_str().is_empty() {
        return Err(SandboxError::PolicyDenied(
            "binary path must not be empty".to_owned(),
        ));
    }
    let raw = candidate
        .to_str()
        .ok_or_else(|| SandboxError::PolicyDenied("binary path must be valid UTF-8".to_owned()))?;
    if raw.chars().any(is_invisible_or_control) {
        return Err(SandboxError::PolicyDenied(
            "binary path contains control or invisible characters".to_owned(),
        ));
    }
    let canonical = fs::canonicalize(candidate)
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("canonicalize binary failed: {e}")))?;
    validate_abs_clean_path(&canonical, "canonical binary path")?;
    let digest = hash_regular_binary_nofollow(&canonical)?;
    Ok((canonical, encode_hex_lower(&digest)))
}

fn ensure_no_symlink_ancestors(path: &Path, label: &str) -> Result<(), SandboxError> {
    for anc in path.ancestors().skip(1) {
        if anc.as_os_str().is_empty() {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(SandboxError::PolicyDenied(format!(
                        "{label} ancestor '{}' must be a non-symlink directory",
                        anc.display()
                    )));
                }
            }
            Err(e) => {
                return Err(SandboxError::PolicyDenied(format!(
                    "stat {label} ancestor '{}' failed: {e}",
                    anc.display()
                )));
            }
        }
    }
    Ok(())
}

/// Opens `canonical_path` with `O_NOFOLLOW` and verifies its SHA-256 matches `expected_sha256`.
pub fn verify_canonical_binary_nofollow(
    canonical_path: &Path,
    expected_sha256: &str,
) -> Result<(), SandboxError> {
    validate_abs_clean_path(canonical_path, "canonical binary path")?;
    ensure_no_symlink_ancestors(canonical_path, "canonical binary path")?;
    let expected = decode_sha256_lower(expected_sha256)?;
    let actual = hash_regular_binary_nofollow(canonical_path)?;
    if !bool::from(actual.ct_eq(&expected)) {
        return Err(SandboxError::PolicyDenied(format!(
            "binary SHA-256 drift detected for '{}'; explicit re-pin required",
            canonical_path.display()
        )));
    }
    Ok(())
}

fn hash_regular_binary_nofollow(path: &Path) -> Result<[u8; 32], SandboxError> {
    let mut file = srx_sys::open_regular_read_nofollow(path)
        .map_err(|e| SandboxError::PolicyDenied(format!("open binary nofollow failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| SandboxError::HelperSpawnFailed(format!("fstat binary failed: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(SandboxError::PolicyDenied(
            "pinned binary must be a non-symlink regular file".to_owned(),
        ));
    }
    if meta.len() == 0 {
        return Err(SandboxError::PolicyDenied(
            "pinned binary must not be empty".to_owned(),
        ));
    }
    if meta.len() > MAX_BIN_LOCK_BINARY_BYTES {
        return Err(SandboxError::BodyTooLarge {
            actual: meta.len(),
            limit: MAX_BIN_LOCK_BINARY_BYTES,
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o002) != 0 {
            return Err(SandboxError::PolicyDenied(
                "pinned binary must not be world-writable".to_owned(),
            ));
        }
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| SandboxError::HelperSpawnFailed(format!("read binary failed: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_BIN_LOCK_BINARY_BYTES {
            return Err(SandboxError::BodyTooLarge {
                actual: total,
                limit: MAX_BIN_LOCK_BINARY_BYTES,
            });
        }
        hasher.update(&buf[..n]);
    }
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&hasher.finalize());
    Ok(digest)
}

#[derive(Default)]
struct PartialEntry {
    tool_id: Option<String>,
    canonical_path: Option<PathBuf>,
    sha256: Option<String>,
    pinned_at_secs: Option<u64>,
    read_only: Option<bool>,
    auto_pinned: Option<bool>,
    bundle_merkle_blake3: Option<String>,
}

impl PartialEntry {
    fn apply(&mut self, key: &str, val: &str, line_no: usize) -> Result<(), SandboxError> {
        match key {
            "tool_id" => {
                if self.tool_id.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                self.tool_id = Some(unescape_toml_string(val, line_no)?);
            }
            "canonical_path" => {
                if self.canonical_path.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                self.canonical_path = Some(PathBuf::from(unescape_toml_string(val, line_no)?));
            }
            "sha256" => {
                if self.sha256.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                let s = unescape_toml_string(val, line_no)?;
                let _ = decode_sha256_lower(&s)?;
                self.sha256 = Some(s);
            }
            "pinned_at_secs" => {
                if self.pinned_at_secs.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                let n = val.parse::<u64>().map_err(|_| {
                    SandboxError::PolicyDenied(format!(
                        "bin-locks.toml line {line_no}: invalid pinned_at_secs"
                    ))
                })?;
                self.pinned_at_secs = Some(n);
            }
            "read_only" => {
                if self.read_only.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                self.read_only = Some(parse_toml_bool(val, line_no)?);
            }
            "auto_pinned" => {
                if self.auto_pinned.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                self.auto_pinned = Some(parse_toml_bool(val, line_no)?);
            }
            "bundle_merkle_blake3" => {
                if self.bundle_merkle_blake3.is_some() {
                    return Err(dup_key_err(line_no, key));
                }
                let s = unescape_toml_string(val, line_no)?;
                let _ = decode_sha256_lower(&s)?;
                self.bundle_merkle_blake3 = Some(s);
            }
            _ => {
                return Err(SandboxError::PolicyDenied(format!(
                    "bin-locks.toml line {line_no}: unknown [[bin]] key '{key}'"
                )));
            }
        }
        Ok(())
    }

    fn finish(self, line_no: usize) -> Result<BinLockEntry, SandboxError> {
        let tool_id = self
            .tool_id
            .ok_or_else(|| missing_field_err(line_no, "tool_id"))?;
        validate_tool_id(&tool_id)?;
        let canonical_path = self
            .canonical_path
            .ok_or_else(|| missing_field_err(line_no, "canonical_path"))?;
        validate_abs_clean_path(&canonical_path, "canonical_path")?;
        let sha256 = self
            .sha256
            .ok_or_else(|| missing_field_err(line_no, "sha256"))?;
        let _ = decode_sha256_lower(&sha256)?;
        let pinned_at_secs = self
            .pinned_at_secs
            .ok_or_else(|| missing_field_err(line_no, "pinned_at_secs"))?;
        let read_only = self
            .read_only
            .ok_or_else(|| missing_field_err(line_no, "read_only"))?;
        let auto_pinned = self
            .auto_pinned
            .ok_or_else(|| missing_field_err(line_no, "auto_pinned"))?;
        Ok(BinLockEntry {
            tool_id,
            canonical_path,
            sha256,
            pinned_at_secs,
            read_only,
            auto_pinned,
            bundle_merkle_blake3: self.bundle_merkle_blake3,
        })
    }
}

fn insert_partial_entry(
    entries: &mut BTreeMap<String, BinLockEntry>,
    partial: PartialEntry,
    line_no: usize,
) -> Result<(), SandboxError> {
    if entries.len() >= MAX_BIN_LOCK_ENTRIES {
        return Err(SandboxError::PolicyDenied(format!(
            "bin-locks entry cap exceeded ({MAX_BIN_LOCK_ENTRIES})"
        )));
    }
    let entry = partial.finish(line_no)?;
    if entries.contains_key(&entry.tool_id) {
        return Err(SandboxError::PolicyDenied(format!(
            "bin-locks.toml line {line_no}: duplicate tool_id '{}'",
            entry.tool_id
        )));
    }
    entries.insert(entry.tool_id.clone(), entry);
    Ok(())
}

fn dup_key_err(line_no: usize, key: &str) -> SandboxError {
    SandboxError::PolicyDenied(format!(
        "bin-locks.toml line {line_no}: duplicate key '{key}'"
    ))
}

fn missing_field_err(line_no: usize, field: &str) -> SandboxError {
    SandboxError::PolicyDenied(format!(
        "bin-locks.toml near line {line_no}: missing required field '{field}'"
    ))
}

fn parse_toml_bool(val: &str, line_no: usize) -> Result<bool, SandboxError> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(SandboxError::PolicyDenied(format!(
            "bin-locks.toml line {line_no}: expected true or false"
        ))),
    }
}

fn escape_toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    out
}

fn unescape_toml_string(val: &str, line_no: usize) -> Result<String, SandboxError> {
    let inner = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| {
            SandboxError::PolicyDenied(format!(
                "bin-locks.toml line {line_no}: expected quoted string"
            ))
        })?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if is_invisible_or_control(ch) {
            return Err(SandboxError::PolicyDenied(format!(
                "bin-locks.toml line {line_no}: control character in string"
            )));
        }
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                _ => {
                    return Err(SandboxError::PolicyDenied(format!(
                        "bin-locks.toml line {line_no}: unsupported escape sequence"
                    )));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn validate_tool_id(tool_id: &str) -> Result<(), SandboxError> {
    if tool_id.is_empty()
        || tool_id.len() > MAX_TOOL_ID_BYTES
        || tool_id.starts_with('-')
        || tool_id.contains("..")
        || !tool_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/'))
    {
        return Err(SandboxError::PolicyDenied(
            "invalid tool_id for bin-locks.toml".to_owned(),
        ));
    }
    Ok(())
}

fn validate_abs_clean_path(path: &Path, label: &str) -> Result<(), SandboxError> {
    let raw = path
        .to_str()
        .ok_or_else(|| SandboxError::PolicyDenied(format!("{label} must be valid UTF-8")))?;
    if raw.is_empty()
        || raw.chars().any(is_invisible_or_control)
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SandboxError::PolicyDenied(format!(
            "{label} must be absolute and free of '..' or control chars"
        )));
    }
    Ok(())
}

fn decode_sha256_lower(raw: &str) -> Result<[u8; 32], SandboxError> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SandboxError::PolicyDenied(
            "sha256 must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    let bytes = raw.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, SandboxError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + (b - b'a')),
        _ => Err(SandboxError::PolicyDenied(
            "sha256 contains non-hex byte".to_owned(),
        )),
    }
}

fn encode_hex_lower(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_temp_dir(label: &str) -> Result<PathBuf, String> {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-bin-locks-{label}-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir: {e}"))?;
        Ok(dir)
    }

    #[cfg(unix)]
    #[test]
    fn resolve_then_pin_and_tofu_auto_pin_persist_0600() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = test_temp_dir("tofu")?;
        let real_bin = dir.join("rust-analyzer-real");
        let link_bin = dir.join("rust-analyzer");
        let lock_path = dir.join("state").join(BIN_LOCKS_FILENAME);
        fs::write(&real_bin, b"#!/bin/sh\necho ok\n").map_err(|e| e.to_string())?;
        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
        symlink(&real_bin, &link_bin).map_err(|e| e.to_string())?;

        let policy = BinLockPolicy {
            tool_id: "lsp:rust-analyzer".to_owned(),
            provenance: ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        let mut store = BinLockStore::load(&lock_path).map_err(|e| e.to_string())?;
        let outcome = store
            .resolve_or_verify(&policy, &link_bin, 1_700_000_000)
            .map_err(|e| e.to_string())?;
        let entry = match outcome {
            PinVerifyOutcome::AutoPinned(e) => e,
            other => return Err(format!("expected AutoPinned, got {other:?}")),
        };
        assert!(entry.auto_pinned);
        assert_eq!(
            entry.canonical_path,
            fs::canonicalize(&real_bin).map_err(|e| e.to_string())?
        );

        store.save(&lock_path).map_err(|e| e.to_string())?;
        let mode = fs::symlink_metadata(&lock_path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let mut reloaded = BinLockStore::load(&lock_path).map_err(|e| e.to_string())?;
        let second = reloaded
            .resolve_or_verify(&policy, &link_bin, 1_700_000_001)
            .map_err(|e| e.to_string())?;
        assert!(matches!(second, PinVerifyOutcome::Verified(_)));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn drift_detection_and_explicit_repin_work() -> Result<(), String> {
        use std::os::unix::fs::PermissionsExt;

        let dir = test_temp_dir("drift")?;
        let bin = dir.join("tool-bin");
        fs::write(&bin, b"version-1-bytes").map_err(|e| e.to_string())?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

        let policy = BinLockPolicy {
            tool_id: "mcp:local".to_owned(),
            provenance: ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        let mut store = BinLockStore::new();
        let _ = store
            .resolve_or_verify(&policy, &bin, 10)
            .map_err(|e| e.to_string())?;

        fs::write(&bin, b"version-2-tampered").map_err(|e| e.to_string())?;
        let err = store
            .resolve_or_verify(&policy, &bin, 20)
            .err()
            .ok_or_else(|| "expected drift error".to_owned())?;
        assert!(err.to_string().contains("drift"), "unexpected error: {err}");

        let repinned = store
            .pin_explicit("mcp:local", &bin, true, 30)
            .map_err(|e| e.to_string())?;
        assert!(!repinned.auto_pinned);
        assert!(matches!(
            store
                .resolve_or_verify(&policy, &bin, 31)
                .map_err(|e| e.to_string())?,
            PinVerifyOutcome::Verified(_)
        ));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_repo_mutating_network_and_canonical_symlink_swap() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = test_temp_dir("failclosed")?;
        let bin = dir.join("tool-bin");
        let decoy = dir.join("decoy-bin");
        fs::write(&bin, b"safe-bytes").map_err(|e| e.to_string())?;
        fs::write(&decoy, b"safe-bytes").map_err(|e| e.to_string())?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;

        let mut store = BinLockStore::new();
        for bad_policy in [
            BinLockPolicy {
                tool_id: "repo:tool".to_owned(),
                provenance: ToolProvenance::RepoDeclared,
                read_only: true,
                egress_tier: EgressTier::AirgapLocal,
            },
            BinLockPolicy {
                tool_id: "mut:tool".to_owned(),
                provenance: ToolProvenance::OperatorLocal,
                read_only: false,
                egress_tier: EgressTier::AirgapLocal,
            },
            BinLockPolicy {
                tool_id: "net:tool".to_owned(),
                provenance: ToolProvenance::OperatorLocal,
                read_only: true,
                egress_tier: EgressTier::InternetRelay,
            },
        ] {
            assert!(
                store.resolve_or_verify(&bad_policy, &bin, 1).is_err(),
                "expected fail-closed denial for {bad_policy:?}"
            );
        }

        let good_policy = BinLockPolicy {
            tool_id: "ok:tool".to_owned(),
            provenance: ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        let _ = store
            .resolve_or_verify(&good_policy, &bin, 2)
            .map_err(|e| e.to_string())?;
        fs::remove_file(&bin).map_err(|e| e.to_string())?;
        symlink(&decoy, &bin).map_err(|e| e.to_string())?;
        assert!(
            store.resolve_or_verify(&good_policy, &bin, 3).is_err(),
            "expected O_NOFOLLOW rejection after canonical path symlink swap"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn toml_roundtrip_and_malformed_rejection() -> Result<(), String> {
        let mut store = BinLockStore::new();
        store.entries.insert(
            "lsp:alpha".to_owned(),
            BinLockEntry {
                tool_id: "lsp:alpha".to_owned(),
                canonical_path: PathBuf::from("/usr/local/bin/alpha"),
                sha256: "a".repeat(64),
                pinned_at_secs: 42,
                read_only: true,
                auto_pinned: true,
                bundle_merkle_blake3: Some("c".repeat(64)),
            },
        );
        let encoded = store.to_toml().map_err(|e| e.to_string())?;
        let decoded = BinLockStore::parse_toml(&encoded).map_err(|e| e.to_string())?;
        assert_eq!(decoded, store);

        // v1 files remain readable with bundle_merkle_blake3 = None.
        let v1 = format!(
            "schema_version = 1\n\n[[bin]]\ntool_id = \"lsp:v1\"\ncanonical_path = \"/usr/local/bin/v1\"\nsha256 = \"{}\"\npinned_at_secs = 1\nread_only = true\nauto_pinned = false\n",
            "d".repeat(64)
        );
        let v1_store = BinLockStore::parse_toml(&v1).map_err(|e| e.to_string())?;
        assert_eq!(
            v1_store
                .entries()
                .get("lsp:v1")
                .and_then(|e| e.bundle_merkle_blake3.as_deref()),
            None
        );

        assert!(BinLockStore::parse_toml("schema_version = 3\n").is_err());
        assert!(BinLockStore::parse_toml("unknown = 1\n").is_err());
        let dup = format!(
            "{encoded}\n[[bin]]\ntool_id = \"lsp:alpha\"\ncanonical_path = \"/usr/bin/a\"\nsha256 = \"{}\"\npinned_at_secs = 1\nread_only = true\nauto_pinned = false\n",
            "b".repeat(64)
        );
        assert!(BinLockStore::parse_toml(&dup).is_err());
        assert!(BinLockStore::parse_toml(&encoded.replace("true", "maybe")).is_err());
        assert!(BinLockStore::parse_toml(&format!("{encoded}# \u{202e}")).is_ok());
        let ctrl_str = encoded.replace("lsp:alpha", "lsp:\u{202e}alpha");
        assert!(BinLockStore::parse_toml(&ctrl_str).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn load_rejects_permissive_hardlinked_and_symlink_parent_lockfile() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = test_temp_dir("load-hardening")?;
        let state = dir.join("state");
        let lock_path = state.join(BIN_LOCKS_FILENAME);
        let store = BinLockStore::new();
        store.save(&lock_path).map_err(|e| e.to_string())?;
        assert!(BinLockStore::load(&lock_path).is_ok());

        // Permissive mode rejected.
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
        assert!(BinLockStore::load(&lock_path).is_err());

        // Hardlink rejected.
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        let alias = state.join("alias.toml");
        fs::hard_link(&lock_path, &alias).map_err(|e| e.to_string())?;
        assert!(BinLockStore::load(&lock_path).is_err());
        let _ = fs::remove_file(&alias);

        // Symlinked parent dir rejected.
        let sym_state = dir.join("sym-state");
        symlink(&state, &sym_state).map_err(|e| e.to_string())?;
        assert!(BinLockStore::load(&sym_state.join(BIN_LOCKS_FILENAME)).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn resolve_blocks_pin_privilege_escalation_and_symlink_ancestors() -> Result<(), String> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = test_temp_dir("escalate")?;
        let bin = dir.join("tool-bin");
        fs::write(&bin, b"safe-bytes").map_err(|e| e.to_string())?;
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

        let mut store = BinLockStore::new();
        let ro_policy = BinLockPolicy {
            tool_id: "lsp:local".to_owned(),
            provenance: ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        let _ = store
            .resolve_or_verify(&ro_policy, &bin, 10)
            .map_err(|e| e.to_string())?;

        // Escalating an auto-pinned read-only airgapped tool fails closed.
        for escalated in [
            BinLockPolicy {
                read_only: false,
                ..ro_policy.clone()
            },
            BinLockPolicy {
                egress_tier: EgressTier::InternetRelay,
                ..ro_policy.clone()
            },
            BinLockPolicy {
                provenance: ToolProvenance::RepoDeclared,
                ..ro_policy.clone()
            },
        ] {
            assert!(store.resolve_or_verify(&escalated, &bin, 11).is_err());
        }

        // Escalating an explicit read-only pin to read_only=false also fails closed.
        let _ = store
            .pin_explicit("mcp:ro", &bin, true, 12)
            .map_err(|e| e.to_string())?;
        let rw_policy = BinLockPolicy {
            tool_id: "mcp:ro".to_owned(),
            provenance: ToolProvenance::OperatorLocal,
            read_only: false,
            egress_tier: EgressTier::AirgapLocal,
        };
        assert!(store.resolve_or_verify(&rw_policy, &bin, 13).is_err());

        // Symlinked ancestor directory rejected during verify_canonical_binary_nofollow.
        let canon = fs::canonicalize(&bin).map_err(|e| e.to_string())?;
        let real_parent = canon.parent().ok_or_else(|| "expected parent".to_owned())?;
        let sym_parent = dir.join("sym-parent");
        symlink(real_parent, &sym_parent).map_err(|e| e.to_string())?;
        let (_, sha) = resolve_and_hash_binary(&bin).map_err(|e| e.to_string())?;
        assert!(verify_canonical_binary_nofollow(&sym_parent.join("tool-bin"), &sha).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn bin_locks_load_and_save_reject_symlink_ancestors_and_padded_paths() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("srx-bl-anc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let real = dir.join("real");
        let sub = real.join("sub");
        fs::create_dir_all(&sub).map_err(|e| e.to_string())?;

        let store = BinLockStore::new();
        let padded_root = PathBuf::from(format!(" {}", sub.display()));
        assert!(BinLockStore::load(&padded_root.join(BIN_LOCKS_FILENAME)).is_err());
        assert!(store.save(&padded_root.join(BIN_LOCKS_FILENAME)).is_err());
        assert!(BinLockStore::load(&sub.join(format!(" {BIN_LOCKS_FILENAME}"))).is_err());
        assert!(
            store
                .save(&sub.join(format!(" {BIN_LOCKS_FILENAME}")))
                .is_err()
        );

        #[cfg(unix)]
        {
            let sym = dir.join("sym");
            std::os::unix::fs::symlink(&real, &sym).map_err(|e| e.to_string())?;
            assert!(BinLockStore::load(&sym.join(BIN_LOCKS_FILENAME)).is_err());
            assert!(store.save(&sym.join(BIN_LOCKS_FILENAME)).is_err());
            assert!(BinLockStore::load(&sym.join("sub").join(BIN_LOCKS_FILENAME)).is_err());
            assert!(
                store
                    .save(&sym.join("sub").join(BIN_LOCKS_FILENAME))
                    .is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
