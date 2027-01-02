#![forbid(unsafe_code)]

//! Streaming `.srx-depot/` offline transfer bundle primitives (`ADR-0017`, `--features depot`).

#[cfg(unix)]
use crate::fs::check_parent_dir_not_symlink;
use crate::fs::{ensure_clean_dir, ensure_private_dir, remove_dir_all_nofollow};
pub use crate::fs::{
    open_new_private_file, open_regular_read_nofollow, read_regular_file_capped,
    validate_clean_dir_path,
};
use crate::is_invisible_format;
use crate::{ConfinedDir, NativeFs, OsFs, SysError};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

/// Canonical manifest filename inside a `.srx-depot/` directory.
pub const DEPOT_MANIFEST_FILE: &str = "manifest.toml";
/// Canonical detached `G17.5` signature filename inside a `.srx-depot/` directory.
pub const DEPOT_SIG_FILE: &str = "manifest.sig";
/// Maximum permitted `manifest.toml` size (`256 KiB`).
pub const DEPOT_MAX_MANIFEST_BYTES: u64 = 256 * 1024;
/// Maximum permitted slice file size (`3.5 GiB`, FAT32-safe).
pub const DEPOT_MAX_SLICE_BYTES: u64 = 3_584 * 1024 * 1024;
/// Exact detached `G17.5` `id-MLDSA65-Ed25519-SHA512` signature length (`3,405` bytes).
pub const DEPOT_COMPSIG_BYTES: usize = 3_405;
/// Bounded streaming IO buffer size (`64 KiB`).
pub const DEPOT_STREAM_BUF_BYTES: usize = 64 * 1024;
/// Domain context for `BLAKE3` XOF 48-byte manifest commitments (`ADR-0017`).
pub const DEPOT_COMMITMENT_CONTEXT: &str = "SRX-BUNDLE-MANIFEST-COMMITMENT-V1";
/// Optional signed plaintext waterline summary filename inside `.srx-depot/`.
pub const DEPOT_SYNC_FRONTIER_FILE: &str = "sync-frontier.toml";
/// Maximum permitted slice count inside a depot manifest.
pub const DEPOT_MAX_SLICES: usize = 256;
/// Maximum permitted entry count inside a depot manifest.
pub const DEPOT_MAX_ENTRIES: usize = 4_096;
/// Maximum permitted unique entries inside an offline revoked-keys list.
pub const DEPOT_MAX_REVOKED_KEYS: usize = 16_384;
/// Maximum permitted byte size of an offline revoked-keys list (`2 MiB`).
pub const DEPOT_MAX_REVOKED_KEYS_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum staging root entries scanned during orphan staging GC.
pub const DEPOT_MAX_STAGING_GC_ENTRIES: usize = 4_096;
const DEPOT_MAX_PATH_BYTES: usize = 512;
const DEPOT_MAX_KIND_BYTES: usize = 64;
const DEPOT_MAX_SPDX_BYTES: usize = 128;

/// Streaming `BLAKE3` + `SHA-256` digest summary for one immutable slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepotDigest {
    pub byte_len: u64,
    pub blake3_hex: String,
    pub sha256_hex: String,
}

/// One ordered immutable slice inside `.srx-depot/slices/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepotSlice {
    pub name: String,
    pub byte_len: u64,
    pub blake3_hex: String,
    pub sha256_hex: String,
}

/// One payload entry listed inside `manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepotEntry {
    pub kind: String,
    pub path: String,
    pub license_spdx: String,
    pub slice_ref: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_slices: Vec<String>,
}

/// Parsed `.srx-depot/manifest.toml` (`format_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepotManifest {
    pub format_version: u32,
    pub bundle_id: String,
    pub created_unix_ns: i64,
    pub export_ttl_ns: i64,
    pub export_scan_class: String,
    pub manifest_commitment_xof48: String,
    pub crl_epoch: u64,
    pub slices: Vec<DepotSlice>,
    pub entries: Vec<DepotEntry>,
}

impl DepotManifest {
    /// Validates format version, TTL bounds, scan class, commitment, slice limits, and entries.
    pub fn validate(&self, now_ns: i64) -> Result<u64, SysError> {
        if self.format_version != 1 {
            return Err(SysError::Io(format!(
                "unsupported depot format_version {}",
                self.format_version
            )));
        }
        if !is_safe_bundle_id(&self.bundle_id) {
            return Err(SysError::Io(
                "bundle_id must be 1..=128 clean non-traversal bytes".to_owned(),
            ));
        }
        if self.export_ttl_ns <= 0 || self.created_unix_ns <= 0 || self.created_unix_ns > now_ns {
            return Err(SysError::Io("manifest timing bounds invalid".to_owned()));
        }
        let expires_ns = self
            .created_unix_ns
            .checked_add(self.export_ttl_ns)
            .ok_or_else(|| SysError::Io("manifest TTL overflow".to_owned()))?;
        if now_ns > expires_ns {
            return Err(SysError::Io("manifest expired".to_owned()));
        }
        if !matches!(
            self.export_scan_class.as_str(),
            "Clean" | "MatchedSecret" | "OpaqueUnscannable"
        ) {
            return Err(SysError::Io(format!(
                "invalid export_scan_class `{}`",
                self.export_scan_class
            )));
        }
        if !is_nonzero_hex(&self.manifest_commitment_xof48, 96) {
            return Err(SysError::Io(
                "manifest_commitment_xof48 must be 96 non-zero ASCII hex chars".to_owned(),
            ));
        }
        if self.slices.is_empty() || self.slices.len() > DEPOT_MAX_SLICES {
            return Err(SysError::Io(format!(
                "slice count {} outside 1..={DEPOT_MAX_SLICES}",
                self.slices.len()
            )));
        }
        if self.entries.len() > DEPOT_MAX_ENTRIES {
            return Err(SysError::Io(format!(
                "entry count {} exceeds {DEPOT_MAX_ENTRIES}",
                self.entries.len()
            )));
        }
        let mut total_bytes = 0u64;
        let mut seen_slices_exact = BTreeSet::new();
        let mut seen_slices_lower = BTreeSet::new();
        for slice in &self.slices {
            if slice.byte_len > DEPOT_MAX_SLICE_BYTES {
                return Err(SysError::Io(format!(
                    "slice `{}` exceeds {} bytes",
                    slice.name, DEPOT_MAX_SLICE_BYTES
                )));
            }
            if !is_safe_slice_name(&slice.name) {
                return Err(SysError::PathTraversal(format!(
                    "unsafe slice name `{}`",
                    slice.name
                )));
            }
            if !seen_slices_lower.insert(slice.name.to_ascii_lowercase()) {
                return Err(SysError::PathTraversal(format!(
                    "duplicate or case-colliding slice name `{}`",
                    slice.name
                )));
            }
            seen_slices_exact.insert(slice.name.as_str());
            if !is_nonzero_hex(&slice.blake3_hex, 64) || !is_nonzero_hex(&slice.sha256_hex, 64) {
                return Err(SysError::Io(format!(
                    "slice `{}` digests must be 64 non-zero ASCII hex chars",
                    slice.name
                )));
            }
            total_bytes = total_bytes
                .checked_add(slice.byte_len)
                .ok_or_else(|| SysError::Io("depot total byte count overflow".to_owned()))?;
        }
        let mut seen_entry_paths_lower = BTreeSet::new();
        for entry in &self.entries {
            if entry.kind.is_empty()
                || entry.kind.len() > DEPOT_MAX_KIND_BYTES
                || entry.kind.chars().any(is_invisible_format)
                || !entry
                    .kind
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(SysError::Io(format!("invalid entry kind `{}`", entry.kind)));
            }
            if !is_safe_entry_path(&entry.path) {
                return Err(SysError::PathTraversal(format!(
                    "unsafe entry path `{}`",
                    entry.path
                )));
            }
            if !seen_entry_paths_lower.insert(entry.path.to_ascii_lowercase()) {
                return Err(SysError::PathTraversal(format!(
                    "duplicate or case-colliding entry path `{}`",
                    entry.path
                )));
            }
            if entry.license_spdx.is_empty()
                || entry.license_spdx.len() > DEPOT_MAX_SPDX_BYTES
                || entry.license_spdx.chars().any(is_invisible_format)
            {
                return Err(SysError::Io(format!(
                    "invalid entry license_spdx `{}`",
                    entry.license_spdx
                )));
            }
            if !is_safe_slice_name(&entry.slice_ref)
                || !seen_slices_exact.contains(entry.slice_ref.as_str())
            {
                return Err(SysError::Io(format!(
                    "entry `{}` references unknown slice `{}`",
                    entry.path, entry.slice_ref
                )));
            }
            if entry.extra_slices.len() >= DEPOT_MAX_SLICES {
                return Err(SysError::Io(format!(
                    "entry `{}` extra_slices count {} exceeds limit",
                    entry.path,
                    entry.extra_slices.len()
                )));
            }
            let mut entry_seen = BTreeSet::new();
            entry_seen.insert(entry.slice_ref.as_str());
            for extra in &entry.extra_slices {
                if !is_safe_slice_name(extra) || !seen_slices_exact.contains(extra.as_str()) {
                    return Err(SysError::Io(format!(
                        "entry `{}` references unknown extra slice `{extra}`",
                        entry.path
                    )));
                }
                if !entry_seen.insert(extra.as_str()) {
                    return Err(SysError::Io(format!(
                        "entry `{}` references duplicate slice `{extra}`",
                        entry.path
                    )));
                }
            }
        }
        Ok(total_bytes)
    }
}

/// Detached `G17.5` signature verification seam implemented outside `srx-sys`.
pub trait DepotSigVerifier: Send + Sync {
    /// Returns `Ok(())` only if `sig_bytes` (`3,405` B) validly signs `manifest_bytes`.
    fn verify_manifest(&self, manifest_bytes: &[u8], sig_bytes: &[u8]) -> Result<(), SysError>;
}

/// Detached `G17.5` signature generation seam implemented outside `srx-sys`.
pub trait DepotSigSigner: Send + Sync {
    /// Signs canonical `manifest_bytes` and returns the exact `3,405`-byte detached signature.
    fn sign_manifest(&self, manifest_bytes: &[u8]) -> Result<[u8; DEPOT_COMPSIG_BYTES], SysError>;
}

/// Input specification for one artifact packed into `.srx-depot/` via [`export_depot_local`].
#[derive(Debug, Clone, Copy)]
pub struct DepotInputSpec<'a> {
    pub source_path: &'a Path,
    pub kind: &'a str,
    pub logical_path: &'a str,
    pub license_spdx: &'a str,
}

fn feed_lp(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    let len = bytes.len() as u64;
    hasher.update(&len.to_le_bytes());
    hasher.update(bytes);
}

/// Computes the deterministic 48-byte `BLAKE3` XOF manifest commitment binding slices, entries,
/// timing, `crl_epoch`, and optional single-use `receipt_id`.
#[allow(clippy::too_many_arguments)]
pub fn compute_manifest_commitment_xof48(
    bundle_id: &str,
    created_unix_ns: i64,
    export_ttl_ns: i64,
    export_scan_class: &str,
    crl_epoch: u64,
    slices: &[DepotSlice],
    entries: &[DepotEntry],
    receipt_id: Option<&str>,
) -> [u8; 48] {
    let mut hasher = blake3::Hasher::new_derive_key(DEPOT_COMMITMENT_CONTEXT);
    hasher.update(&1u32.to_le_bytes());
    feed_lp(&mut hasher, bundle_id.as_bytes());
    hasher.update(&created_unix_ns.to_le_bytes());
    hasher.update(&export_ttl_ns.to_le_bytes());
    feed_lp(&mut hasher, export_scan_class.as_bytes());
    hasher.update(&crl_epoch.to_le_bytes());

    hasher.update(&(slices.len() as u64).to_le_bytes());
    for slice in slices {
        feed_lp(&mut hasher, slice.name.as_bytes());
        hasher.update(&slice.byte_len.to_le_bytes());
        feed_lp(
            &mut hasher,
            slice.blake3_hex.to_ascii_lowercase().as_bytes(),
        );
        feed_lp(
            &mut hasher,
            slice.sha256_hex.to_ascii_lowercase().as_bytes(),
        );
    }

    hasher.update(&(entries.len() as u64).to_le_bytes());
    for entry in entries {
        feed_lp(&mut hasher, entry.kind.as_bytes());
        feed_lp(&mut hasher, entry.path.as_bytes());
        feed_lp(&mut hasher, entry.license_spdx.as_bytes());
        feed_lp(&mut hasher, entry.slice_ref.as_bytes());
        if !entry.extra_slices.is_empty() {
            hasher.update(&[0xFFu8]);
            hasher.update(&(entry.extra_slices.len() as u64).to_le_bytes());
            for extra in &entry.extra_slices {
                feed_lp(&mut hasher, extra.as_bytes());
            }
        }
    }

    match receipt_id {
        Some(id) => {
            hasher.update(&[1u8]);
            feed_lp(&mut hasher, id.as_bytes());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }

    let mut out = [0u8; 48];
    let mut xof = hasher.finalize_xof();
    xof.fill(&mut out);
    out
}

/// Returns lowercase 96-char hex encoding of [`compute_manifest_commitment_xof48`].
#[allow(clippy::too_many_arguments)]
pub fn compute_manifest_commitment_xof48_hex(
    bundle_id: &str,
    created_unix_ns: i64,
    export_ttl_ns: i64,
    export_scan_class: &str,
    crl_epoch: u64,
    slices: &[DepotSlice],
    entries: &[DepotEntry],
    receipt_id: Option<&str>,
) -> String {
    let raw = compute_manifest_commitment_xof48(
        bundle_id,
        created_unix_ns,
        export_ttl_ns,
        export_scan_class,
        crl_epoch,
        slices,
        entries,
        receipt_id,
    );
    lower_hex(&raw)
}

/// Seals a `.srx-depot/` bundle into a local `0700` staging directory before any media copy.
/// Uses `O_NOFOLLOW` on every input file and removes `stage_dir` on error.
/// Parses a newline-delimited offline revoked verifying-key fingerprint list (`SHA-256` hex).
/// Blank lines and `#` comments are skipped; malformed entries, control/invisible chars, and
/// oversized inputs fail closed.
pub fn parse_revoked_key_fingerprints(text: &str) -> Result<BTreeSet<String>, SysError> {
    if text.len() as u64 > DEPOT_MAX_REVOKED_KEYS_BYTES {
        return Err(SysError::Io(format!(
            "revoked keys list exceeds {DEPOT_MAX_REVOKED_KEYS_BYTES} bytes"
        )));
    }
    let mut set = BTreeSet::new();
    for (idx, line) in text.lines().enumerate() {
        if line
            .chars()
            .any(|c| c != '\t' && (c.is_control() || is_invisible_format(c)))
        {
            return Err(SysError::Io(format!(
                "revoked keys list contains control or invisible character on line {}",
                idx + 1
            )));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !is_nonzero_hex(trimmed, 64) {
            return Err(SysError::Io(format!(
                "invalid revoked key SHA-256 fingerprint on line {}",
                idx + 1
            )));
        }
        set.insert(trimmed.to_ascii_lowercase());
        if set.len() > DEPOT_MAX_REVOKED_KEYS {
            return Err(SysError::Io(format!(
                "revoked keys list exceeds {DEPOT_MAX_REVOKED_KEYS} entries"
            )));
        }
    }
    Ok(set)
}

#[allow(clippy::too_many_arguments)]
pub fn export_depot_local(
    inputs: &[DepotInputSpec<'_>],
    stage_dir: &Path,
    bundle_id: &str,
    export_scan_class: &str,
    crl_epoch: u64,
    now_ns: i64,
    export_ttl_ns: i64,
    receipt_id: Option<&str>,
    signer: &dyn DepotSigSigner,
) -> Result<(DepotManifest, [u8; DEPOT_COMPSIG_BYTES]), SysError> {
    export_depot_local_with_slice_cap(
        inputs,
        stage_dir,
        bundle_id,
        export_scan_class,
        crl_epoch,
        now_ns,
        export_ttl_ns,
        receipt_id,
        DEPOT_MAX_SLICE_BYTES,
        signer,
    )
}

/// Streams `inputs` into a local `.srx-depot/` staging directory, splitting any input across
/// multiple `part-NNNN.bin` slices whenever a slice reaches `max_slice_bytes`.
#[allow(clippy::too_many_arguments)]
pub fn export_depot_local_with_slice_cap(
    inputs: &[DepotInputSpec<'_>],
    stage_dir: &Path,
    bundle_id: &str,
    export_scan_class: &str,
    crl_epoch: u64,
    now_ns: i64,
    export_ttl_ns: i64,
    receipt_id: Option<&str>,
    max_slice_bytes: u64,
    signer: &dyn DepotSigSigner,
) -> Result<(DepotManifest, [u8; DEPOT_COMPSIG_BYTES]), SysError> {
    if max_slice_bytes == 0 || max_slice_bytes > DEPOT_MAX_SLICE_BYTES {
        return Err(SysError::Io(format!(
            "max_slice_bytes {max_slice_bytes} outside 1..={DEPOT_MAX_SLICE_BYTES}"
        )));
    }
    if inputs.is_empty() || inputs.len() > DEPOT_MAX_ENTRIES {
        return Err(SysError::Io(format!(
            "input count {} outside 1..={DEPOT_MAX_ENTRIES}",
            inputs.len()
        )));
    }
    if !is_safe_bundle_id(bundle_id) {
        return Err(SysError::PathTraversal(
            "bundle_id must be 1..=128 clean non-traversal bytes".to_owned(),
        ));
    }
    validate_clean_dir_path(stage_dir, "stage_dir")?;
    if fs::symlink_metadata(stage_dir).is_ok() {
        return Err(SysError::Io(format!(
            "staging directory already exists: {}",
            stage_dir.display()
        )));
    }
    let _ = ensure_non_symlink_dir(stage_dir, true)?;

    let seal_res = (|| -> Result<(DepotManifest, [u8; DEPOT_COMPSIG_BYTES]), SysError> {
        let slices_dir = stage_dir.join("slices");
        let _ = ensure_non_symlink_dir(&slices_dir, true)?;

        let nfs = NativeFs;
        let mut buf = vec![0u8; DEPOT_STREAM_BUF_BYTES];
        let mut slices = Vec::with_capacity(inputs.len());
        let mut entries = Vec::with_capacity(inputs.len());
        let mut slice_seq = 0usize;

        let open_next_slice = |seq: &mut usize| -> Result<(String, File), SysError> {
            *seq = seq
                .checked_add(1)
                .ok_or_else(|| SysError::Io("slice sequence overflow".to_owned()))?;
            if *seq > DEPOT_MAX_SLICES {
                return Err(SysError::Io(format!(
                    "slice count exceeds {DEPOT_MAX_SLICES}"
                )));
            }
            let slice_name = format!("part-{:04}.bin", *seq);
            let dst_path = slices_dir.join(&slice_name);
            let dst_file = open_new_private_file(&dst_path, &slice_name)?;
            Ok((slice_name, dst_file))
        };

        for spec in inputs {
            let parent = spec.source_path.parent().ok_or_else(|| {
                SysError::PathTraversal(format!(
                    "input path has no parent directory: {}",
                    spec.source_path.display()
                ))
            })?;
            let file_name = spec
                .source_path
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| {
                    SysError::PathTraversal(format!(
                        "input path has invalid filename: {}",
                        spec.source_path.display()
                    ))
                })?;
            let parent_dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let parent_root = ConfinedDir::open(parent_dir)?;
            let mut src_file = nfs.open_read_nofollow_under(&parent_root, file_name)?;

            let mut entry_slice_names: Vec<String> = Vec::new();
            let mut active: Option<(String, File, blake3::Hasher, Sha256, u64)> = None;

            loop {
                let remaining = match active.as_ref() {
                    Some((_, _, _, _, seen)) => max_slice_bytes.saturating_sub(*seen),
                    None => max_slice_bytes,
                };
                let max_read = (buf.len() as u64).min(remaining.max(1)) as usize;
                let n = src_file
                    .read(&mut buf[..max_read])
                    .map_err(|e| SysError::Io(format!("read input `{file_name}` failed: {e}")))?;
                if n == 0 {
                    if let Some((slice_name, dst_file, blake, sha, seen)) = active.take() {
                        dst_file.sync_all().map_err(|e| {
                            SysError::Io(format!("sync slice `{slice_name}` failed: {e}"))
                        })?;
                        slices.push(DepotSlice {
                            name: slice_name.clone(),
                            byte_len: seen,
                            blake3_hex: blake.finalize().to_hex().to_string(),
                            sha256_hex: lower_hex(&sha.finalize()),
                        });
                        entry_slice_names.push(slice_name);
                    } else if entry_slice_names.is_empty() {
                        let (slice_name, dst_file) = open_next_slice(&mut slice_seq)?;
                        dst_file.sync_all().map_err(|e| {
                            SysError::Io(format!("sync slice `{slice_name}` failed: {e}"))
                        })?;
                        slices.push(DepotSlice {
                            name: slice_name.clone(),
                            byte_len: 0,
                            blake3_hex: blake3::hash(&[]).to_hex().to_string(),
                            sha256_hex: lower_hex(&Sha256::digest([])),
                        });
                        entry_slice_names.push(slice_name);
                    }
                    break;
                }

                if active.is_none() {
                    let (slice_name, dst_file) = open_next_slice(&mut slice_seq)?;
                    active = Some((
                        slice_name,
                        dst_file,
                        blake3::Hasher::new(),
                        Sha256::new(),
                        0,
                    ));
                }

                let mut written = 0usize;
                while written < n {
                    let Some((slice_name, mut dst_file, mut blake, mut sha, seen)) = active.take()
                    else {
                        break;
                    };
                    let space = max_slice_bytes.saturating_sub(seen);
                    let take = ((n - written) as u64).min(space) as usize;
                    if take > 0 {
                        blake.update(&buf[written..written + take]);
                        sha.update(&buf[written..written + take]);
                        dst_file
                            .write_all(&buf[written..written + take])
                            .map_err(|e| {
                                SysError::Io(format!("write slice `{slice_name}` failed: {e}"))
                            })?;
                        written += take;
                    }
                    let new_seen = seen
                        .checked_add(take as u64)
                        .ok_or_else(|| SysError::Io("slice length overflow".to_owned()))?;
                    if new_seen >= max_slice_bytes {
                        dst_file.sync_all().map_err(|e| {
                            SysError::Io(format!("sync slice `{slice_name}` failed: {e}"))
                        })?;
                        slices.push(DepotSlice {
                            name: slice_name.clone(),
                            byte_len: new_seen,
                            blake3_hex: blake.finalize().to_hex().to_string(),
                            sha256_hex: lower_hex(&sha.finalize()),
                        });
                        entry_slice_names.push(slice_name);
                        if written < n {
                            let (next_name, next_file) = open_next_slice(&mut slice_seq)?;
                            active = Some((
                                next_name,
                                next_file,
                                blake3::Hasher::new(),
                                Sha256::new(),
                                0,
                            ));
                        }
                    } else {
                        active = Some((slice_name, dst_file, blake, sha, new_seen));
                    }
                }
            }

            let primary_slice = entry_slice_names
                .first()
                .cloned()
                .ok_or_else(|| SysError::Io("entry missing primary slice".to_owned()))?;
            let extra_slices = if entry_slice_names.len() > 1 {
                entry_slice_names[1..].to_vec()
            } else {
                Vec::new()
            };
            entries.push(DepotEntry {
                kind: spec.kind.to_owned(),
                path: spec.logical_path.to_owned(),
                license_spdx: spec.license_spdx.to_owned(),
                slice_ref: primary_slice,
                extra_slices,
            });
        }

        let commitment_hex = compute_manifest_commitment_xof48_hex(
            bundle_id,
            now_ns,
            export_ttl_ns,
            export_scan_class,
            crl_epoch,
            &slices,
            &entries,
            receipt_id,
        );
        let manifest = DepotManifest {
            format_version: 1,
            bundle_id: bundle_id.to_owned(),
            created_unix_ns: now_ns,
            export_ttl_ns,
            export_scan_class: export_scan_class.to_owned(),
            manifest_commitment_xof48: commitment_hex,
            crl_epoch,
            slices,
            entries,
        };
        let _ = manifest.validate(now_ns)?;

        let manifest_toml = toml::to_string(&manifest)
            .map_err(|e| SysError::Io(format!("serialize manifest.toml failed: {e}")))?;
        let manifest_bytes = manifest_toml.as_bytes();
        if manifest_bytes.len() as u64 > DEPOT_MAX_MANIFEST_BYTES {
            return Err(SysError::Io(format!(
                "manifest exceeds {DEPOT_MAX_MANIFEST_BYTES} bytes"
            )));
        }

        let sig = signer.sign_manifest(manifest_bytes)?;
        write_new_private_file(
            &stage_dir.join(DEPOT_MANIFEST_FILE),
            manifest_bytes,
            DEPOT_MANIFEST_FILE,
        )?;
        write_new_private_file(&stage_dir.join(DEPOT_SIG_FILE), &sig, DEPOT_SIG_FILE)?;

        Ok((manifest, sig))
    })();

    if seal_res.is_err() {
        let _ = remove_dir_all_nofollow(stage_dir, "stage_dir");
    }
    seal_res
}

fn stream_copy_file(src: &Path, dst: &Path, max_bytes: u64) -> Result<u64, SysError> {
    let mut reader = open_regular_read_nofollow(src)?;
    let mut writer = create_regular_nofollow(dst)?;
    let mut buf = vec![0u8; DEPOT_STREAM_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf).map_err(|e| {
            SysError::Io(format!("read copy source `{}` failed: {e}", src.display()))
        })?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| SysError::Io("copy byte count overflow".to_owned()))?;
        if total > max_bytes {
            return Err(SysError::Io(format!(
                "copy source `{}` exceeds {max_bytes} bytes",
                src.display()
            )));
        }
        writer.write_all(&buf[..n]).map_err(|e| {
            SysError::Io(format!("write copy target `{}` failed: {e}", dst.display()))
        })?;
    }
    writer
        .sync_all()
        .map_err(|e| SysError::Io(format!("sync copy target `{}` failed: {e}", dst.display())))?;
    Ok(total)
}

/// Copies a locally sealed `.srx-depot/` directory onto destination media with bounded streaming IO.
/// Rejects non-directory or symlink destinations and cleans up newly created output on error.
pub fn copy_depot_dir(src_stage: &Path, dst_media: &Path) -> Result<u64, SysError> {
    validate_clean_dir_path(src_stage, "src_stage")?;
    validate_clean_dir_path(dst_media, "dst_media")?;
    let src_meta = fs::symlink_metadata(src_stage).map_err(|e| {
        SysError::Io(format!(
            "stat staging dir `{}` failed: {e}",
            src_stage.display()
        ))
    })?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "staging dir is not a regular directory: {}",
            src_stage.display()
        )));
    }
    let src_slices = src_stage.join("slices");
    let src_slices_meta = fs::symlink_metadata(&src_slices).map_err(|e| {
        SysError::Io(format!(
            "stat staging slices dir `{}` failed: {e}",
            src_slices.display()
        ))
    })?;
    if src_slices_meta.file_type().is_symlink() || !src_slices_meta.file_type().is_dir() {
        return Err(SysError::PathTraversal(format!(
            "staging slices dir is not a regular directory: {}",
            src_slices.display()
        )));
    }

    let dst_existed = ensure_non_symlink_dir(dst_media, true)?;

    let copy_res = (|| -> Result<u64, SysError> {
        let mut total = 0u64;
        let dst_slices = dst_media.join("slices");
        let _ = ensure_non_symlink_dir(&dst_slices, true)?;

        let mut slice_count = 0usize;
        for entry in fs::read_dir(&src_slices)
            .map_err(|e| SysError::Io(format!("read staging slices dir failed: {e}")))?
        {
            slice_count = slice_count
                .checked_add(1)
                .ok_or_else(|| SysError::Io("slice count overflow".to_owned()))?;
            if slice_count > DEPOT_MAX_SLICES {
                return Err(SysError::Io(format!(
                    "slice count exceeds {DEPOT_MAX_SLICES}"
                )));
            }
            let entry =
                entry.map_err(|e| SysError::Io(format!("read staging slice entry failed: {e}")))?;
            let name = entry.file_name();
            let name_str = name
                .to_str()
                .ok_or_else(|| SysError::PathTraversal("non-UTF-8 slice filename".to_owned()))?;
            if !is_safe_slice_name(name_str) {
                return Err(SysError::PathTraversal(format!(
                    "unsafe slice filename `{name_str}`"
                )));
            }
            total = total
                .checked_add(stream_copy_file(
                    &entry.path(),
                    &dst_slices.join(name_str),
                    DEPOT_MAX_SLICE_BYTES,
                )?)
                .ok_or_else(|| SysError::Io("copy total overflow".to_owned()))?;
        }

        total = total
            .checked_add(stream_copy_file(
                &src_stage.join(DEPOT_MANIFEST_FILE),
                &dst_media.join(DEPOT_MANIFEST_FILE),
                DEPOT_MAX_MANIFEST_BYTES,
            )?)
            .ok_or_else(|| SysError::Io("copy total overflow".to_owned()))?;
        total = total
            .checked_add(stream_copy_file(
                &src_stage.join(DEPOT_SIG_FILE),
                &dst_media.join(DEPOT_SIG_FILE),
                DEPOT_COMPSIG_BYTES as u64,
            )?)
            .ok_or_else(|| SysError::Io("copy total overflow".to_owned()))?;

        let frontier = src_stage.join(DEPOT_SYNC_FRONTIER_FILE);
        if let Ok(meta) = fs::symlink_metadata(&frontier) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SysError::PathTraversal(format!(
                    "sync frontier is not a regular file: {}",
                    frontier.display()
                )));
            }
            total = total
                .checked_add(stream_copy_file(
                    &frontier,
                    &dst_media.join(DEPOT_SYNC_FRONTIER_FILE),
                    DEPOT_MAX_MANIFEST_BYTES,
                )?)
                .ok_or_else(|| SysError::Io("copy total overflow".to_owned()))?;
        }
        Ok(total)
    })();

    if copy_res.is_err() && !dst_existed {
        let _ = remove_dir_all_nofollow(dst_media, "dst_media");
    }
    copy_res
}

/// Removes abandoned staging subdirectories older than `max_age_secs` without an active `.lock`.
pub fn cleanup_stale_staging_dirs(staging_root: &Path, max_age_secs: u64) -> Result<u64, SysError> {
    validate_clean_dir_path(staging_root, "staging_root")?;
    match fs::symlink_metadata(staging_root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SysError::PathTraversal(format!(
                    "staging root is not a regular directory: {}",
                    staging_root.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat staging root `{}` failed: {e}",
                staging_root.display()
            )));
        }
    }
    let now = std::time::SystemTime::now();
    let mut removed = 0u64;
    let mut scanned = 0usize;
    for entry in fs::read_dir(staging_root)
        .map_err(|e| SysError::Io(format!("read staging root failed: {e}")))?
    {
        bump_staging_gc_entries(&mut scanned)?;
        let entry = entry.map_err(|e| SysError::Io(format!("read staging entry failed: {e}")))?;
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink()
            || !meta.file_type().is_dir()
            || fs::symlink_metadata(path.join(".lock")).is_ok()
        {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let age = now
            .duration_since(modified)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if age >= max_age_secs && remove_dir_all_nofollow(&path, "staging_dir").is_ok() {
            removed = removed.saturating_add(1);
        }
    }
    Ok(removed)
}

/// Summary returned by [`import_depot_manifest_first`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepotImportReport {
    pub bundle_id: String,
    pub slices_imported: usize,
    pub total_bytes: u64,
    pub crl_epoch: u64,
}

/// Streams `reader` with a bounded `64 KiB` buffer and computes `(byte_len, blake3_hex, sha256_hex)`.
pub fn stream_digest_pair(mut reader: impl Read) -> Result<DepotDigest, SysError> {
    let mut blake = blake3::Hasher::new();
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; DEPOT_STREAM_BUF_BYTES];
    let mut byte_len = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| SysError::Io(format!("stream read failed: {e}")))?;
        if n == 0 {
            break;
        }
        blake.update(&buf[..n]);
        sha.update(&buf[..n]);
        byte_len = byte_len
            .checked_add(n as u64)
            .ok_or_else(|| SysError::Io("stream byte count overflow".to_owned()))?;
    }
    Ok(DepotDigest {
        byte_len,
        blake3_hex: blake.finalize().to_hex().to_string(),
        sha256_hex: lower_hex(&sha.finalize()),
    })
}

/// Reads and parses `manifest.toml` under `src_root`, rejecting files larger than `256 KiB`.
pub fn parse_manifest_capped(src_root: &ConfinedDir) -> Result<(Vec<u8>, DepotManifest), SysError> {
    let fs = NativeFs;
    let raw = fs.read_capped_under(src_root, DEPOT_MANIFEST_FILE, DEPOT_MAX_MANIFEST_BYTES + 1)?;
    if raw.len() as u64 > DEPOT_MAX_MANIFEST_BYTES {
        return Err(SysError::Io(format!(
            "manifest exceeds {DEPOT_MAX_MANIFEST_BYTES} bytes"
        )));
    }
    let text =
        std::str::from_utf8(&raw).map_err(|e| SysError::Io(format!("manifest not UTF-8: {e}")))?;
    let manifest: DepotManifest =
        toml::from_str(text).map_err(|e| SysError::Io(format!("invalid manifest.toml: {e}")))?;
    Ok((raw, manifest))
}

/// Executes manifest-first single-pass `.srx-depot/` import into a `0700` quarantine directory.
/// Verifies `manifest.toml`, detached `manifest.sig`, `crl_epoch`, and `available_bytes`
/// before copying any slice bytes. Removes `quarantine_dir` contents on any failure.
pub fn import_depot_manifest_first(
    src_dir: &Path,
    quarantine_dir: &Path,
    sig_verifier: &dyn DepotSigVerifier,
    min_crl_epoch: u64,
    available_bytes: u64,
    now_ns: i64,
) -> Result<DepotImportReport, SysError> {
    validate_clean_dir_path(src_dir, "src_dir")?;
    validate_clean_dir_path(quarantine_dir, "quarantine_dir")?;
    let src_root = ConfinedDir::open(src_dir)?;
    let (manifest_raw, manifest) = parse_manifest_capped(&src_root)?;
    let total_bytes = manifest.validate(now_ns)?;

    // Verify detached G17.5 signature before copying any slice bytes.
    let fs = NativeFs;
    let sig_raw =
        fs.read_capped_under(&src_root, DEPOT_SIG_FILE, (DEPOT_COMPSIG_BYTES + 1) as u64)?;
    if sig_raw.len() != DEPOT_COMPSIG_BYTES {
        return Err(SysError::Io(format!(
            "manifest.sig must be exactly {DEPOT_COMPSIG_BYTES} bytes"
        )));
    }
    if sig_raw.iter().all(|&b| b == 0) {
        return Err(SysError::Io(
            "manifest.sig must not be all zeros".to_owned(),
        ));
    }
    sig_verifier.verify_manifest(&manifest_raw, &sig_raw)?;

    if manifest.crl_epoch < min_crl_epoch {
        return Err(SysError::Io(format!(
            "revocation epoch {} is older than minimum {min_crl_epoch}",
            manifest.crl_epoch
        )));
    }
    if total_bytes > available_bytes {
        return Err(SysError::Io(format!(
            "insufficient quota: need {total_bytes} bytes, have {available_bytes}"
        )));
    }

    let created_quarantine = match fs::symlink_metadata(quarantine_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SysError::PathTraversal(
                    "quarantine_dir must be a regular non-symlink directory".to_owned(),
                ));
            }
            false
        }
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(e) => {
            return Err(SysError::Io(format!("stat quarantine dir failed: {e}")));
        }
    };
    let _ = ensure_private_dir(quarantine_dir, "quarantine_dir")?;

    let copy_res = (|| -> Result<DepotImportReport, SysError> {
        let slices_dst = quarantine_dir.join("slices");
        let _ = ensure_clean_dir(&slices_dst, "quarantine slices dir")?;

        let mut buf = vec![0u8; DEPOT_STREAM_BUF_BYTES];
        let mut copied_total = 0u64;
        for slice in &manifest.slices {
            let rel = format!("slices/{}", slice.name);
            let mut src_file = fs.open_read_nofollow_under(&src_root, &rel)?;
            let dst_path = slices_dst.join(&slice.name);
            let mut dst_file = open_new_private_file(&dst_path, &slice.name)?;

            let mut blake = blake3::Hasher::new();
            let mut sha = Sha256::new();
            let mut seen = 0u64;
            loop {
                let n = src_file.read(&mut buf).map_err(|e| {
                    SysError::Io(format!("read slice `{}` failed: {e}", slice.name))
                })?;
                if n == 0 {
                    break;
                }
                seen = seen
                    .checked_add(n as u64)
                    .ok_or_else(|| SysError::Io("slice length overflow".to_owned()))?;
                if seen > slice.byte_len || seen > DEPOT_MAX_SLICE_BYTES {
                    return Err(SysError::Io(format!(
                        "slice `{}` exceeded declared length",
                        slice.name
                    )));
                }
                blake.update(&buf[..n]);
                sha.update(&buf[..n]);
                dst_file.write_all(&buf[..n]).map_err(|e| {
                    SysError::Io(format!("write slice `{}` failed: {e}", slice.name))
                })?;
            }
            dst_file
                .sync_all()
                .map_err(|e| SysError::Io(format!("sync slice `{}` failed: {e}", slice.name)))?;

            if seen != slice.byte_len {
                return Err(SysError::Io(format!(
                    "slice `{}` truncated: expected {} bytes, got {seen}",
                    slice.name, slice.byte_len
                )));
            }
            let got_b3 = blake.finalize().to_hex().to_string();
            let got_sha = lower_hex(&sha.finalize());
            if got_b3 != slice.blake3_hex.to_ascii_lowercase()
                || got_sha != slice.sha256_hex.to_ascii_lowercase()
            {
                return Err(SysError::Io(format!(
                    "slice `{}` digest mismatch",
                    slice.name
                )));
            }
            copied_total = copied_total
                .checked_add(seen)
                .ok_or_else(|| SysError::Io("copied total overflow".to_owned()))?;
        }

        // Write verified manifest and signature into quarantine after all slices succeed.
        write_new_private_file(
            &quarantine_dir.join(DEPOT_MANIFEST_FILE),
            &manifest_raw,
            DEPOT_MANIFEST_FILE,
        )?;
        write_new_private_file(
            &quarantine_dir.join(DEPOT_SIG_FILE),
            &sig_raw,
            DEPOT_SIG_FILE,
        )?;

        Ok(DepotImportReport {
            bundle_id: manifest.bundle_id,
            slices_imported: manifest.slices.len(),
            total_bytes: copied_total,
            crl_epoch: manifest.crl_epoch,
        })
    })();

    if copy_res.is_err() && created_quarantine {
        let _ = remove_dir_all_nofollow(quarantine_dir, "quarantine_dir");
    }
    copy_res
}

fn create_regular_nofollow(path: &Path) -> Result<File, SysError> {
    validate_clean_dir_path(path, "target")?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(SysError::PathTraversal(format!(
            "target is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, fchmod, openat};
        let parent = check_parent_dir_not_symlink(path)?;
        let name = path.file_name().ok_or_else(|| {
            SysError::PathTraversal(format!("missing target file name: {}", path.display()))
        })?;
        let dir_fd = openat(
            rustix::fs::CWD,
            &parent,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            SysError::PathTraversal(format!(
                "open target parent `{}` failed: {e}",
                parent.display()
            ))
        })?;
        let fd = openat(
            &dir_fd,
            name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .map_err(|e| SysError::Io(format!("create target `{}` failed: {e}", path.display())))?;
        let file = File::from(fd);
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat target `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target is not a regular file: {}",
                path.display()
            )));
        }
        file.set_len(0).map_err(|e| {
            SysError::Io(format!("truncate target `{}` failed: {e}", path.display()))
        })?;
        let _ = fchmod(&file, Mode::from_bits_truncate(0o600));
        file
    };
    #[cfg(not(unix))]
    let file = {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true);
        let file = opts
            .open(path)
            .map_err(|e| SysError::Io(format!("create target `{}` failed: {e}", path.display())))?;
        let fmeta = file
            .metadata()
            .map_err(|e| SysError::Io(format!("fstat target `{}` failed: {e}", path.display())))?;
        if !fmeta.is_file() {
            return Err(SysError::PathTraversal(format!(
                "target is not a regular file: {}",
                path.display()
            )));
        }
        file.set_len(0).map_err(|e| {
            SysError::Io(format!("truncate target `{}` failed: {e}", path.display()))
        })?;
        file
    };
    Ok(file)
}

fn ensure_non_symlink_dir(path: &Path, mode_0700: bool) -> Result<bool, SysError> {
    let existed = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SysError::PathTraversal(format!(
                    "path is not a regular directory: {}",
                    path.display()
                )));
            }
            true
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => {
            return Err(SysError::Io(format!(
                "stat dir `{}` failed: {e}",
                path.display()
            )));
        }
    };
    if mode_0700 {
        let _ = ensure_private_dir(path, "dir")?;
    } else {
        let _ = ensure_clean_dir(path, "dir")?;
    }
    Ok(existed)
}

fn write_new_private_file(path: &Path, bytes: &[u8], label: &str) -> Result<(), SysError> {
    let mut file = open_new_private_file(path, label)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| SysError::Io(format!("write `{label}` failed: {e}")))
}

fn is_windows_reserved_stem(name: &str) -> bool {
    crate::is_windows_reserved_name(name)
}

fn is_nonzero_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b != b'0')
}

fn is_safe_bundle_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && !id.starts_with('-')
        && !id.ends_with('.')
        && !id.contains(':')
        && !id.contains('/')
        && !id.contains('\\')
        && !id.contains("..")
        && !is_windows_reserved_stem(id)
        && !id
            .chars()
            .any(|c| is_invisible_format(c) || c.is_whitespace())
}

fn is_safe_entry_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > DEPOT_MAX_PATH_BYTES
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.contains('\\')
        || path.contains(':')
        || path.chars().any(is_invisible_format)
    {
        return false;
    }
    for seg in path.split('/') {
        if seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.eq_ignore_ascii_case(".git")
            || seg.ends_with('.')
            || seg.ends_with(' ')
            || is_windows_reserved_stem(seg)
        {
            return false;
        }
    }
    true
}

fn is_safe_slice_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !is_windows_reserved_stem(name)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Header prefix for optical Base45 QR `SyncFrontier` frames.
pub const FRONTIER_QR_PREFIX: &str = "SRX-FRONTIER-V1:";
/// Maximum binary payload per QR version-40 byte frame.
pub const FRONTIER_QR_MAX_BINARY_BYTES: usize = 2_953;
/// Maximum RFC 9285 Base45 alphanumeric characters per QR frame (ISO/IEC 18004 V40-L).
pub const FRONTIER_QR_MAX_BASE45_CHARS: usize = 4_296;
/// Byte length of the `SRX-FRONTIER-V1:<idx>/<total>:` optical frame header.
pub const FRONTIER_QR_HEADER_BYTES: usize = FRONTIER_QR_PREFIX.len() + 4;
/// Maximum Base45 payload characters per frame after subtracting the optical header.
pub const FRONTIER_QR_MAX_PAYLOAD_BASE45_CHARS: usize =
    FRONTIER_QR_MAX_BASE45_CHARS - FRONTIER_QR_HEADER_BYTES;
/// Maximum numbered optical frames permitted for one `SyncFrontier` waterline.
pub const FRONTIER_QR_MAX_FRAMES: u8 = 8;

const BASE45_ALPHABET: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

fn base45_digit(byte: u8) -> Option<u32> {
    BASE45_ALPHABET
        .iter()
        .position(|&c| c == byte)
        .map(|i| i as u32)
}

/// Encodes `input` into canonical RFC 9285 Base45 ASCII text.
pub fn encode_base45(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 3).div_ceil(2) + 1);
    let (pairs, rem) = input.as_chunks::<2>();
    for pair in pairs {
        let mut val = u32::from(pair[0]) * 256 + u32::from(pair[1]);
        let c = val % 45;
        val /= 45;
        let d = val % 45;
        let e = val / 45;
        out.push(BASE45_ALPHABET[c as usize] as char);
        out.push(BASE45_ALPHABET[d as usize] as char);
        out.push(BASE45_ALPHABET[e as usize] as char);
    }
    if let [b] = rem {
        let val = u32::from(*b);
        let c = val % 45;
        let d = val / 45;
        out.push(BASE45_ALPHABET[c as usize] as char);
        out.push(BASE45_ALPHABET[d as usize] as char);
    }
    out
}

/// Decodes canonical RFC 9285 Base45 text, rejecting non-canonical encodings and oversize inputs.
pub fn decode_base45(encoded: &str) -> Result<Vec<u8>, SysError> {
    let bytes = encoded.as_bytes();
    if bytes.is_empty() || bytes.len() > FRONTIER_QR_MAX_BASE45_CHARS || bytes.len() % 3 == 1 {
        return Err(SysError::Io("invalid Base45 input length".to_owned()));
    }
    let mut out = Vec::with_capacity((bytes.len() * 2) / 3 + 1);
    let (triplets, rem) = bytes.as_chunks::<3>();
    for chunk in triplets {
        let c = base45_digit(chunk[0])
            .ok_or_else(|| SysError::Io("invalid Base45 character".to_owned()))?;
        let d = base45_digit(chunk[1])
            .ok_or_else(|| SysError::Io("invalid Base45 character".to_owned()))?;
        let e = base45_digit(chunk[2])
            .ok_or_else(|| SysError::Io("invalid Base45 character".to_owned()))?;
        let val = c + d * 45 + e * 45 * 45;
        if val > 65_535 {
            return Err(SysError::Io("non-canonical Base45 triplet".to_owned()));
        }
        out.push((val / 256) as u8);
        out.push((val % 256) as u8);
    }
    if rem.len() == 2 {
        let c = base45_digit(rem[0])
            .ok_or_else(|| SysError::Io("invalid Base45 character".to_owned()))?;
        let d = base45_digit(rem[1])
            .ok_or_else(|| SysError::Io("invalid Base45 character".to_owned()))?;
        let val = c + d * 45;
        if val > 255 {
            return Err(SysError::Io("non-canonical Base45 pair".to_owned()));
        }
        out.push(val as u8);
    }
    Ok(out)
}

/// Compact offline `SyncFrontier` waterline suitable for optical Base45 QR bootstrap.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncFrontierWaterline {
    pub version: u8,
    pub workspace_id: String,
    pub repo_head_oid_hex: String,
    pub crdt_frontier_blake3_hex: String,
    pub created_unix_secs: u64,
    #[serde(default)]
    pub signature_hex: Option<String>,
}

impl SyncFrontierWaterline {
    /// Validates version, identifiers, and digest hex strings.
    pub fn validate(&self) -> Result<(), SysError> {
        if self.version != 1 {
            return Err(SysError::Io(format!(
                "unsupported SyncFrontier version {}",
                self.version
            )));
        }
        if self.workspace_id.is_empty()
            || self.workspace_id.len() > 128
            || self.workspace_id == "."
            || self.workspace_id == ".."
            || self.workspace_id.starts_with('-')
            || self.workspace_id.starts_with('.')
            || self.workspace_id.ends_with('.')
            || self.workspace_id.contains("..")
            || is_windows_reserved_stem(&self.workspace_id)
            || !self
                .workspace_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(SysError::Io("invalid SyncFrontier workspace_id".to_owned()));
        }
        if (self.repo_head_oid_hex.len() != 40 && self.repo_head_oid_hex.len() != 64)
            || !self
                .repo_head_oid_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || !self.repo_head_oid_hex.bytes().any(|b| b != b'0')
        {
            return Err(SysError::Io(
                "invalid SyncFrontier repo_head_oid_hex".to_owned(),
            ));
        }
        if self.crdt_frontier_blake3_hex.len() != 64
            || !self
                .crdt_frontier_blake3_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
            || !self.crdt_frontier_blake3_hex.bytes().any(|b| b != b'0')
        {
            return Err(SysError::Io(
                "invalid SyncFrontier crdt_frontier_blake3_hex".to_owned(),
            ));
        }
        if self.created_unix_secs == 0 {
            return Err(SysError::Io(
                "SyncFrontier created_unix_secs must be positive".to_owned(),
            ));
        }
        if let Some(ref sig_hex) = self.signature_hex
            && (sig_hex.len() != DEPOT_COMPSIG_BYTES * 2
                || !sig_hex.bytes().all(|b| b.is_ascii_hexdigit())
                || !sig_hex.bytes().any(|b| b != b'0'))
        {
            return Err(SysError::Io(
                "invalid SyncFrontier signature_hex length or encoding".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns canonical unsigned bytes used for detached `G17.5` signing and verification.
    pub fn canonical_unsigned_bytes(&self) -> Result<Vec<u8>, SysError> {
        self.validate()?;
        Ok(format!(
            "v={}\nws={}\nhead={}\ncrdt={}\nts={}\n",
            self.version,
            self.workspace_id,
            self.repo_head_oid_hex.to_ascii_lowercase(),
            self.crdt_frontier_blake3_hex.to_ascii_lowercase(),
            self.created_unix_secs
        )
        .into_bytes())
    }
}

/// Encodes a validated [`SyncFrontierWaterline`] into `1..=8` numbered Base45 QR frames.
pub fn encode_frontier_optical_frames(
    waterline: &SyncFrontierWaterline,
) -> Result<Vec<String>, SysError> {
    waterline.validate()?;
    let encoded = toml::to_string(waterline)
        .map_err(|e| SysError::Io(format!("encode SyncFrontier TOML failed: {e}")))?;
    let json = encoded.into_bytes();
    let max_chunk_bytes = (FRONTIER_QR_MAX_PAYLOAD_BASE45_CHARS / 3) * 2;
    let max_total = max_chunk_bytes * usize::from(FRONTIER_QR_MAX_FRAMES);
    if json.is_empty() || json.len() > max_total {
        return Err(SysError::Io(format!(
            "SyncFrontier payload {} bytes outside 1..={max_total}",
            json.len()
        )));
    }
    let chunk_count = json.len().div_ceil(max_chunk_bytes);
    let total_u8 = u8::try_from(chunk_count)
        .map_err(|_| SysError::Io("SyncFrontier frame count overflow".to_owned()))?;
    let mut frames = Vec::with_capacity(chunk_count);
    for (idx, chunk) in json.chunks(max_chunk_bytes).enumerate() {
        let b45 = encode_base45(chunk);
        if b45.len() > FRONTIER_QR_MAX_PAYLOAD_BASE45_CHARS {
            return Err(SysError::Io(
                "SyncFrontier Base45 payload exceeds QR limit".to_owned(),
            ));
        }
        let frame = format!("{FRONTIER_QR_PREFIX}{}/{total_u8}:{b45}", idx + 1);
        if frame.len() > FRONTIER_QR_MAX_BASE45_CHARS {
            return Err(SysError::Io(
                "SyncFrontier optical frame exceeds QR V40-L limit".to_owned(),
            ));
        }
        frames.push(frame);
    }
    Ok(frames)
}

fn is_forbidden_waterline_toml_char(ch: char) -> bool {
    if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
        return true;
    }
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Decodes `1..=8` Base45 QR frames (in any order) into a validated [`SyncFrontierWaterline`].
pub fn decode_frontier_optical_frames(
    frames: &[String],
) -> Result<SyncFrontierWaterline, SysError> {
    if frames.is_empty() || frames.len() > usize::from(FRONTIER_QR_MAX_FRAMES) {
        return Err(SysError::Io(
            "SyncFrontier frame count must be within 1..=8".to_owned(),
        ));
    }
    let mut expected_total: Option<u8> = None;
    let mut parts: Vec<Option<Vec<u8>>> = Vec::new();
    let max_frame_bytes = FRONTIER_QR_MAX_BASE45_CHARS;
    for frame in frames {
        if frame.len() > max_frame_bytes {
            return Err(SysError::Io(
                "frontier QR frame exceeds size cap".to_owned(),
            ));
        }
        let rest = frame
            .strip_prefix(FRONTIER_QR_PREFIX)
            .ok_or_else(|| SysError::Io("missing frontier QR prefix".to_owned()))?;
        let (header, b45) = rest
            .split_once(':')
            .ok_or_else(|| SysError::Io("missing frontier QR separator".to_owned()))?;
        if b45.len() > FRONTIER_QR_MAX_PAYLOAD_BASE45_CHARS {
            return Err(SysError::Io(
                "frontier QR payload exceeds size cap".to_owned(),
            ));
        }
        let (idx_s, total_s) = header
            .split_once('/')
            .ok_or_else(|| SysError::Io("missing frontier QR fraction".to_owned()))?;
        if idx_s.len() != 1
            || total_s.len() != 1
            || !idx_s.as_bytes()[0].is_ascii_digit()
            || !total_s.as_bytes()[0].is_ascii_digit()
        {
            return Err(SysError::Io(
                "invalid frontier QR frame header digits".to_owned(),
            ));
        }
        let idx = idx_s.as_bytes()[0] - b'0';
        let total = total_s.as_bytes()[0] - b'0';
        if idx == 0 || total == 0 || idx > total || total > FRONTIER_QR_MAX_FRAMES {
            return Err(SysError::Io(
                "frontier QR index/total out of range".to_owned(),
            ));
        }
        match expected_total {
            None => {
                expected_total = Some(total);
                parts.resize_with(usize::from(total), || None);
            }
            Some(prev) if prev != total => {
                return Err(SysError::Io("inconsistent frontier QR total".to_owned()));
            }
            _ => {}
        }
        let slot = usize::from(idx - 1);
        if parts[slot].is_some() {
            return Err(SysError::Io(format!("duplicate frontier QR frame {idx}")));
        }
        let decoded = decode_base45(b45)?;
        if decoded.len() > FRONTIER_QR_MAX_BINARY_BYTES {
            return Err(SysError::Io(
                "frontier QR frame exceeds binary cap".to_owned(),
            ));
        }
        parts[slot] = Some(decoded);
    }
    let expected = expected_total.ok_or_else(|| SysError::Io("no frontier frames".to_owned()))?;
    if frames.len() != usize::from(expected) {
        return Err(SysError::Io(format!(
            "incomplete frontier QR set: got {} of {expected}",
            frames.len()
        )));
    }
    let mut joined = Vec::new();
    for (i, part) in parts.into_iter().enumerate() {
        let bytes =
            part.ok_or_else(|| SysError::Io(format!("missing frontier QR frame {}", i + 1)))?;
        joined.extend_from_slice(&bytes);
    }
    let text = std::str::from_utf8(&joined)
        .map_err(|_| SysError::Io("SyncFrontier TOML payload is not valid UTF-8".to_owned()))?;
    if text.chars().any(is_forbidden_waterline_toml_char) {
        return Err(SysError::Io(
            "SyncFrontier TOML contains forbidden control or invisible characters".to_owned(),
        ));
    }
    let waterline: SyncFrontierWaterline = toml::from_str(text)
        .map_err(|e| SysError::Io(format!("decode SyncFrontier TOML failed: {e}")))?;
    waterline.validate()?;
    Ok(waterline)
}

#[cfg(test)]
mod optical_tests {
    use super::*;

    fn sample_signed_waterline() -> SyncFrontierWaterline {
        SyncFrontierWaterline {
            version: 1,
            workspace_id: "sharbh-airgap-ws.1".to_owned(),
            repo_head_oid_hex: "ab".repeat(20),
            crdt_frontier_blake3_hex: "cd".repeat(32),
            created_unix_secs: 1_735_000_000,
            signature_hex: Some("ef".repeat(DEPOT_COMPSIG_BYTES)),
        }
    }

    #[test]
    fn base45_rfc9285_vectors_and_fail_closed_rejects() {
        let vectors: &[(&[u8], &str)] = &[
            (b"AB", "BB8"),
            (b"Hello!!", "%69 VD92EX0"),
            (b"base-45", "UJCLQE7W581"),
            (b"ietf!", "QED8WEX0"),
        ];
        for &(plain, expected) in vectors {
            let enc = encode_base45(plain);
            assert_eq!(enc, expected);
            let dec = decode_base45(&enc)
                .unwrap_or_else(|e| panic!("decode failed for {expected}: {e:?}"));
            assert_eq!(dec, plain);
        }
        for bad in ["", "A", "ZZZ", "::", "ab"] {
            assert!(
                decode_base45(bad).is_err(),
                "expected rejection for base45 input {bad:?}"
            );
        }
    }

    #[test]
    fn frontier_optical_frames_roundtrip_out_of_order_and_fail_closed() {
        let waterline = sample_signed_waterline();
        let mut frames = encode_frontier_optical_frames(&waterline)
            .unwrap_or_else(|e| panic!("encode optical frames failed: {e:?}"));
        assert!(frames.len() >= 2);
        for frame in &frames {
            assert!(
                frame.len() <= FRONTIER_QR_MAX_BASE45_CHARS,
                "frame length {} exceeds QR V40-L cap {FRONTIER_QR_MAX_BASE45_CHARS}",
                frame.len()
            );
        }
        frames.reverse();
        let decoded = decode_frontier_optical_frames(&frames)
            .unwrap_or_else(|e| panic!("decode out-of-order frames failed: {e:?}"));
        assert_eq!(decoded, waterline);

        // Duplicate frame rejected.
        let mut dup = frames.clone();
        dup[0] = dup[1].clone();
        assert!(decode_frontier_optical_frames(&dup).is_err());

        // Missing frame rejected.
        let missing = &frames[..frames.len() - 1];
        assert!(decode_frontier_optical_frames(missing).is_err());

        // Inconsistent total rejected.
        let mut bad_total = frames.clone();
        bad_total[0] = bad_total[0].replacen(&format!("/{}:", frames.len()), "/8:", 1);
        assert!(decode_frontier_optical_frames(&bad_total).is_err());

        // Leading zero, plus sign, wrong prefix, and oversize frame rejected.
        let bad_singles = [
            format!("{FRONTIER_QR_PREFIX}01/1:BB8"),
            format!("{FRONTIER_QR_PREFIX}+1/1:BB8"),
            "WRONG:1/1:BB8".to_owned(),
            format!(
                "{FRONTIER_QR_PREFIX}1/1:{}",
                "0".repeat(FRONTIER_QR_MAX_PAYLOAD_BASE45_CHARS + 1)
            ),
            format!(
                "{FRONTIER_QR_PREFIX}1/1:{}",
                "0".repeat(FRONTIER_QR_MAX_BASE45_CHARS + 1)
            ),
        ];
        for frame in bad_singles {
            assert!(
                decode_frontier_optical_frames(std::slice::from_ref(&frame)).is_err(),
                "expected rejection for frame={frame:?}"
            );
        }
    }

    #[test]
    fn sync_frontier_waterline_rejects_traversal_leading_dash_and_zero_timestamp() {
        let base = sample_signed_waterline();
        assert!(base.validate().is_ok());

        for bad_ws in [".", "..", "a..b", "-ws", ".ws", "ws.", "CON", "NUL.toml"] {
            let w = SyncFrontierWaterline {
                workspace_id: bad_ws.to_owned(),
                ..base.clone()
            };
            assert!(w.validate().is_err(), "expected rejection for {bad_ws:?}");
            assert!(w.canonical_unsigned_bytes().is_err());
            assert!(encode_frontier_optical_frames(&w).is_err());
        }

        for bad_bundle in ["-rf", "bnd.", "a:b", "CON", "NUL.bin", ".dot"] {
            assert!(
                !is_safe_bundle_id(bad_bundle),
                "expected rejection for bundle_id={bad_bundle:?}"
            );
        }
        assert!(is_safe_bundle_id("bnd-01_ok.v2"));

        for zero_head in ["0".repeat(40), "0".repeat(64)] {
            assert!(
                SyncFrontierWaterline {
                    repo_head_oid_hex: zero_head,
                    ..base.clone()
                }
                .validate()
                .is_err()
            );
        }
        assert!(
            SyncFrontierWaterline {
                crdt_frontier_blake3_hex: "0".repeat(64),
                ..base.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            SyncFrontierWaterline {
                signature_hex: Some("0".repeat(DEPOT_COMPSIG_BYTES * 2)),
                ..base.clone()
            }
            .validate()
            .is_err()
        );

        let zero_ts = SyncFrontierWaterline {
            created_unix_secs: 0,
            ..base
        };
        assert!(zero_ts.validate().is_err());
        assert!(zero_ts.canonical_unsigned_bytes().is_err());
        assert!(encode_frontier_optical_frames(&zero_ts).is_err());
    }

    #[test]
    fn decode_frontier_optical_frames_rejects_control_and_bidi_in_toml() {
        let base_toml = toml::to_string(&sample_signed_waterline())
            .unwrap_or_else(|e| panic!("serialize waterline failed: {e}"));
        let max_chunk_bytes = (FRONTIER_QR_MAX_PAYLOAD_BASE45_CHARS / 3) * 2;
        for prefix in [
            "# \x1b[31m\n",
            "# \u{202E}\n",
            "# \u{E0001}\n",
            "# \0\n",
            "# \u{FE0F}\n",
            "# \u{E0100}\n",
            "# \u{115F}\n",
            "# \u{17B4}\n",
            "# \u{FFF9}\n",
            "# \u{0600}\n",
            "# \u{06DD}\n",
            "# \u{070F}\n",
            "# \u{0890}\n",
            "# \u{08E2}\n",
            "# \u{180B}\n",
            "# \u{1BCA0}\n",
            "# \u{1D173}\n",
        ] {
            let poisoned = format!("{prefix}{base_toml}");
            let bytes = poisoned.as_bytes();
            let count = bytes.len().div_ceil(max_chunk_bytes);
            let frames: Vec<String> = bytes
                .chunks(max_chunk_bytes)
                .enumerate()
                .map(|(i, chunk)| {
                    format!(
                        "{FRONTIER_QR_PREFIX}{}/{count}:{}",
                        i + 1,
                        encode_base45(chunk)
                    )
                })
                .collect();
            assert!(
                decode_frontier_optical_frames(&frames).is_err(),
                "expected rejection for poisoned prefix {prefix:?}"
            );
        }
    }
}

fn bump_staging_gc_entries(scanned: &mut usize) -> Result<(), SysError> {
    if *scanned >= DEPOT_MAX_STAGING_GC_ENTRIES {
        return Err(SysError::Io(format!(
            "staging GC directory scan exceeds {DEPOT_MAX_STAGING_GC_ENTRIES} entries"
        )));
    }
    *scanned += 1;
    Ok(())
}

#[cfg(test)]
mod staging_gc_limit_tests {
    use super::*;

    #[test]
    fn bump_staging_gc_entries_enforces_limit() {
        let mut scanned = DEPOT_MAX_STAGING_GC_ENTRIES - 1;
        assert!(bump_staging_gc_entries(&mut scanned).is_ok());
        assert_eq!(scanned, DEPOT_MAX_STAGING_GC_ENTRIES);
        assert!(bump_staging_gc_entries(&mut scanned).is_err());
    }

    #[test]
    fn depot_identifiers_reject_conin_conout_com0_lpt0_and_trailing_spaces() {
        for bad in ["CONIN$", "CONOUT$", "com0", "lpt0", "CON .txt"] {
            assert!(
                !is_safe_bundle_id(bad),
                "expected is_safe_bundle_id rejection for {bad:?}"
            );
            assert!(
                !is_safe_entry_path(bad),
                "expected is_safe_entry_path rejection for {bad:?}"
            );
            assert!(
                !is_safe_slice_name(bad),
                "expected is_safe_slice_name rejection for {bad:?}"
            );
        }
        assert!(!is_safe_entry_path("dir/CONIN$/a.bin"));
        assert!(is_safe_bundle_id("console-01"));
        assert!(is_safe_slice_name("console-01"));
        assert!(is_safe_entry_path("dir/config.toml"));
    }

    #[test]
    fn parse_revoked_key_fingerprints_rejects_control_chars_in_comments_and_lines() {
        let valid_fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for bad in [
            "# \x1b[31mcomment\n",
            "# null\x00comment\n",
            "# bell\x07comment\n",
            "# del\x7fcomment\n",
            "# bare\rcomment\n",
            &format!("{valid_fp}\x1b[0m\n"),
            &format!("{valid_fp}\x00\n"),
        ] {
            let input = format!("{bad}{valid_fp}\n");
            assert!(
                parse_revoked_key_fingerprints(&input).is_err(),
                "expected rejection for revoked key input {bad:?}"
            );
        }
        let ok = format!("# comment\tok\n{valid_fp}\n");
        let parsed = parse_revoked_key_fingerprints(&ok);
        assert!(parsed.is_ok(), "expected tab in comment to be allowed");
        assert!(
            parsed
                .as_ref()
                .is_ok_and(|set| set.len() == 1 && set.contains(valid_fp))
        );
    }
}
