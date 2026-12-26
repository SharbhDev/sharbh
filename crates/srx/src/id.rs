//! `srx id` CLI subcommands for local `SrxId`, devices, TV link, Recovery Kit, and vault sync.
//!
//! Uses 3-part ASD-STE100 error messages (`What happened`, `Why`, `Fix`).

use clap::Subcommand;
use ed25519_dalek::SigningKey;
use srx_collab::{
    DeviceAddPayload, DeviceRevokePayload, RECOVERY_KIT_PREFIX, build_recovery_rotation_checklist,
    decode_recovery_kit, derive_recovery_x25519_keypair, derive_root_ed25519_seed, derive_srx_id,
    encode_recovery_kit, format_srx_id, merge_id_log_dag, sign_bind_intent, sign_id_log_entry,
    verify_bind_intent, verify_oidc_jwt_with_jwks, verify_policy_vault_apply,
};
use srx_proto::{
    ApprovalReceipt, CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE,
    CMD_ID_FEDERATION_BIND, CMD_ID_FEDERATION_LIST, CMD_ID_FEDERATION_REVOKE, CMD_ID_INIT,
    CMD_ID_LINK_TV, CMD_ID_POLICY_APPLY, CMD_ID_PROFILE_LIST, CMD_ID_RECOVERY_EXPORT,
    CMD_ID_RECOVERY_ROTATE, CMD_ID_STATUS, CMD_ID_UNLINK, CMD_ID_VAULT_PURGE_CHUNK,
    CMD_ID_VAULT_SYNC, CMD_PING, FederatedAttestationRecord, IDENTITY_ENVELOPE_VER_V2_XWING,
    IdDeviceAddReq, IdDeviceAddResp, IdDeviceListResp, IdDeviceRevokeReq, IdDeviceRevokeResp,
    IdFederationBindReq, IdFederationBindResp, IdFederationListResp, IdFederationRevokeReq,
    IdFederationRevokeResp, IdInitReq, IdInitResp, IdLinkTvReq, IdLinkTvResp, IdLogKind,
    IdProfileListResp, IdRecoveryExportResp, IdRecoveryRotateReq, IdRecoveryRotateResp,
    IdStatusResp, IdUnlinkResp, IdVaultPurgeChunkReq, IdVaultPurgeChunkResp, IdVaultSyncReq,
    IdVaultSyncResp, IdentityFailureCode, IdentityProfileSummary, PolicyVaultApplyReq,
    PolicyVaultApplyResp, SignerRole, SocketPlane, SurfaceKind, VAULT_MASK_ALL_V020,
    VAULT_MASK_DISPLAY, VaultId,
};
use srx_store::{
    FederatedBindingRow, IdentityRootRow, IdentityStore, resolve_profile_state_dir,
    validate_profile_slug,
};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAX_DEVICE_LABEL_BYTES: usize = 128;
const MAX_REVOKE_REASON_BYTES: usize = 256;

fn is_unsafe_identity_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_id_state_dir(dir: &Path) -> Result<(), String> {
    let raw = dir.to_string_lossy();
    if raw.is_empty() {
        return Err(ste_err(
            "Invalid state directory",
            "The state directory path is empty",
            "Pass a non-empty --state-dir path",
        ));
    }
    if raw.chars().any(is_unsafe_identity_char) {
        return Err(ste_err(
            "Invalid state directory",
            "The path contains forbidden control or BiDi characters",
            "Remove hidden or control characters from --state-dir",
        ));
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ste_err(
            "Invalid state directory",
            "Parent directory traversal ('..') is not allowed",
            "Pass a canonical --state-dir path without '..'",
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(ste_err(
                    "Unsafe state directory",
                    "The state directory must be a real directory, not a symlink",
                    "Use a direct non-symlink directory for --state-dir",
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ste_err(
            "Cannot inspect state directory",
            &format!("Metadata lookup failed with {e}"),
            "Check permissions on the parent directory",
        )),
    }
}

fn validate_label(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ste_err(
            "Invalid device label",
            "The device label is empty",
            "Pass a non-empty --label value",
        ));
    }
    if trimmed.len() > MAX_DEVICE_LABEL_BYTES {
        return Err(ste_err(
            "Invalid device label",
            &format!("The device label exceeds {MAX_DEVICE_LABEL_BYTES} bytes"),
            "Shorten --label to 128 bytes or fewer",
        ));
    }
    if trimmed.chars().any(is_unsafe_identity_char) {
        return Err(ste_err(
            "Invalid device label",
            "The device label contains forbidden control or BiDi characters",
            "Remove hidden or control characters from --label",
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_reason(raw: Option<String>) -> Result<Option<String>, String> {
    let Some(reason) = raw else {
        return Ok(None);
    };
    if reason.len() > MAX_REVOKE_REASON_BYTES {
        return Err(ste_err(
            "Invalid revocation reason",
            &format!("The reason exceeds {MAX_REVOKE_REASON_BYTES} bytes"),
            "Shorten --reason to 256 bytes or fewer",
        ));
    }
    if reason.chars().any(is_unsafe_identity_char) {
        return Err(ste_err(
            "Invalid revocation reason",
            "The reason contains forbidden control or BiDi characters",
            "Remove hidden or control characters from --reason",
        ));
    }
    Ok(Some(reason))
}

fn ensure_identity_db_safe(db_path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(db_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ste_err(
                    "Unsafe identity database",
                    "srx-identity.db must be a regular non-symlink file",
                    "Remove the symlink or special file and re-run srx id init",
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(ste_err(
            "Cannot inspect identity database",
            &format!("Metadata lookup failed with {e}"),
            "Check file permissions in the state directory",
        )),
    }
}

fn remove_regular_file_if_present(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        let _ = fs::remove_file(path);
    }
}

/// Subcommands under `srx id`.
#[derive(Debug, Subcommand)]
pub enum IdAction {
    /// Create a local SrxId, offline Recovery Kit, and genesis IdLog entry.
    Init {
        #[arg(long, default_value = "Primary Host")]
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show local SrxId status, device count, and vault epochs.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Detach the host from the local SrxId without deleting kernel or audit databases.
    Unlink {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// List, add, or revoke paired devices in the IdLog causal DAG.
    Device {
        #[command(subcommand)]
        action: IdDeviceAction,
    },
    /// Enroll a read-only TV wallboard kiosk limited to Vault 0.
    LinkTv {
        code: String,
        #[arg(long, default_value = "TV Wallboard")]
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Export or import the offline SRX-RK1- Recovery Kit.
    Recovery {
        #[command(subcommand)]
        action: IdRecoveryAction,
    },
    /// Manage Vault 4 history chunks and purge tombstones.
    Vault {
        #[command(subcommand)]
        action: IdVaultAction,
    },
    /// Apply signed Vault 2 security policy updates.
    Policy {
        #[command(subcommand)]
        action: IdPolicyAction,
    },
    /// Manage stateless OIDC/JWKS and did:web federation bindings (`ADR-0031`).
    Federation {
        #[command(subcommand)]
        action: IdFederationAction,
    },
    /// Manage isolated named local SrxId profiles (`ADR-0031`).
    Profile {
        #[command(subcommand)]
        action: IdProfileAction,
    },
    /// Check or trigger encrypted vault sync status.
    Sync {
        #[arg(long)]
        vault: Option<u8>,
        /// Require hybrid X-Wing (ML-KEM-768 + X25519, envelope_ver = 2) sealing.
        #[arg(long)]
        pqc: bool,
        /// Minimum acceptable envelope version (defaults to stored policy or 1).
        #[arg(long)]
        min_envelope_ver: Option<u16>,
        /// Optional loopback srx-relay gateway URL (`http://127.0.0.1:<port>`).
        #[arg(long)]
        relay: Option<String>,
        /// Optional Bearer token for `--relay` (defaults to `SRX_RELAY_TOKEN`).
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Device subcommands under `srx id device`.
#[derive(Debug, Subcommand)]
pub enum IdDeviceAction {
    /// List active and revoked devices in the IdLog DAG.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Add one operational device to the IdLog DAG.
    Add {
        #[arg(long)]
        label: String,
        #[arg(long, default_value = "desktop")]
        surface: String,
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a device and rotate affected vault epochs.
    Revoke {
        #[arg(long)]
        node_id: String,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Recovery Kit subcommands under `srx id recovery`.
#[derive(Debug, Subcommand)]
pub enum IdRecoveryAction {
    /// Export recovery kit metadata and offline storage guidance.
    Export {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Restore local SrxId root material from an SRX-RK1- Recovery Kit.
    Import {
        #[arg(long)]
        kit: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Rotate pk_rec_x25519 with monotonic min_envelope_ver and output a BYOK checklist.
    Rotate {
        #[arg(long, conflicts_with = "generate_kit")]
        pk_rec_hex: Option<String>,
        #[arg(long, conflicts_with = "pk_rec_hex")]
        generate_kit: bool,
        #[arg(long)]
        min_envelope_ver: Option<u16>,
        /// Shortcut to enforce hybrid X-Wing (envelope_ver >= 2).
        #[arg(long)]
        pqc: bool,
        #[arg(long = "provider")]
        providers: Vec<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Vault subcommands under `srx id vault`.
#[derive(Debug, Subcommand)]
pub enum IdVaultAction {
    /// Record an immutable purge tombstone for one Vault 4 chunk hash.
    Purge {
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        chunk_hash: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Policy subcommands under `srx id policy`.
#[derive(Debug, Subcommand)]
pub enum IdPolicyAction {
    /// Verify an ApprovalReceipt and apply a Vault 2 security policy update.
    Apply {
        #[arg(long)]
        epoch: u64,
        #[arg(long)]
        policy_digest: String,
        #[arg(long)]
        receipt_file: Option<PathBuf>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Stateless federation subcommands under `srx id federation` (`ADR-0031`).
#[derive(Debug, Subcommand)]
pub enum IdFederationAction {
    /// Verify an EdDSA JWT against a local JWKS file and bind it to the local SrxId.
    Bind {
        #[arg(long)]
        jwt_file: PathBuf,
        #[arg(long)]
        jwks_file: PathBuf,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        audience: String,
        #[arg(long)]
        did_web: Option<String>,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// List recorded federation bindings (including revoked entries).
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Revoke a federation binding without deleting its audit row.
    Revoke {
        #[arg(long)]
        attestation_id: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
}

/// Multi-profile isolation subcommands under `srx id profile` (`ADR-0031`).
#[derive(Debug, Subcommand)]
pub enum IdProfileAction {
    /// List isolated SrxId profiles inside `<state_dir>/profiles/`.
    List {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        via_daemon: bool,
        #[arg(long, conflicts_with = "via_daemon")]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Initialize an isolated SrxId inside `<state_dir>/profiles/<slug>`.
    Init {
        #[arg(long)]
        slug: String,
        #[arg(long, default_value = "Profile Host")]
        label: String,
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

const MAX_FED_FILE_BYTES: usize = 64 * 1024;

fn load_safe_utf8_file(path: &Path, max_bytes: usize, label: &str) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.chars().any(is_unsafe_identity_char) {
        return Err(ste_err(
            &format!("Invalid {label} path"),
            "The path is empty or contains forbidden control or BiDi characters",
            "Pass a clean path to a regular file",
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ste_err(
            &format!("Invalid {label} path"),
            "Parent directory traversal ('..') is not allowed",
            "Pass a canonical path without '..'",
        ));
    }
    let pre = fs::symlink_metadata(path).map_err(|e| {
        ste_err(
            &format!("Cannot inspect {label}"),
            &format!("Metadata lookup failed with {e}"),
            "Verify the file path exists",
        )
    })?;
    if pre.file_type().is_symlink() || !pre.is_file() {
        return Err(ste_err(
            &format!("Unsafe {label}"),
            "The target must be a regular non-symlink file",
            "Store the input in a regular file",
        ));
    }
    if pre.len() as usize > max_bytes {
        return Err(ste_err(
            &format!("{label} too large"),
            &format!("File exceeds {max_bytes} bytes"),
            "Pass a smaller valid file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|e| {
        ste_err(
            &format!("Cannot open {label}"),
            &format!("Open failed with {e}"),
            "Check file permissions",
        )
    })?;
    let mut buf = Vec::with_capacity(pre.len() as usize);
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            ste_err(
                &format!("Cannot read {label}"),
                &format!("Read failed with {e}"),
                "Check file permissions",
            )
        })?;
    if buf.len() > max_bytes {
        return Err(ste_err(
            &format!("{label} too large"),
            &format!("File exceeds {max_bytes} bytes"),
            "Pass a smaller valid file",
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        ste_err(
            &format!("Invalid {label} encoding"),
            "File contents must be valid UTF-8",
            "Save the file as UTF-8 and retry",
        )
    })
}

const MAX_RECEIPT_FILE_BYTES: usize = 16 * 1024;
const MAX_ROTATION_PROVIDERS: usize = 32;
const MAX_PROVIDER_NAME_BYTES: usize = 64;

fn validate_rotation_providers(providers: &[String]) -> Result<(), String> {
    if providers.len() > MAX_ROTATION_PROVIDERS {
        return Err(ste_err(
            "Too many secret providers",
            "At most 32 --provider entries are permitted",
            "Pass 32 or fewer --provider names",
        ));
    }
    for p in providers {
        if p.is_empty()
            || p.len() > MAX_PROVIDER_NAME_BYTES
            || p.chars()
                .any(|c| c.is_whitespace() || is_unsafe_identity_char(c))
        {
            return Err(ste_err(
                "Invalid secret provider name",
                "Provider names must be 1..=64 bytes without whitespace, control, or BiDi characters",
                "Pass clean --provider names",
            ));
        }
    }
    Ok(())
}

fn load_approval_receipt_file(path: &Path) -> Result<ApprovalReceipt, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.chars().any(is_unsafe_identity_char) {
        return Err(ste_err(
            "Invalid receipt file path",
            "The path is empty or contains forbidden control or BiDi characters",
            "Pass a clean path to a JSON ApprovalReceipt file",
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ste_err(
            "Invalid receipt file path",
            "Parent directory traversal ('..') is not allowed",
            "Pass a canonical --receipt-file path without '..'",
        ));
    }
    let pre = fs::symlink_metadata(path).map_err(|e| {
        ste_err(
            "Cannot inspect receipt file",
            &format!("Metadata lookup failed with {e}"),
            "Verify the --receipt-file path exists",
        )
    })?;
    if pre.file_type().is_symlink() || !pre.is_file() {
        return Err(ste_err(
            "Unsafe receipt file",
            "The receipt file must be a regular non-symlink file",
            "Store the ApprovalReceipt JSON in a regular file",
        ));
    }
    if pre.len() as usize > MAX_RECEIPT_FILE_BYTES {
        return Err(ste_err(
            "Receipt file too large",
            "ApprovalReceipt JSON exceeds 16 KiB",
            "Pass a valid ApprovalReceipt JSON file under 16 KiB",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    let file = opts.open(path).map_err(|e| {
        ste_err(
            "Cannot open receipt file",
            &format!("Open failed with {e}"),
            "Check file permissions on --receipt-file",
        )
    })?;
    let post = file.metadata().map_err(|e| {
        ste_err(
            "Cannot inspect receipt file",
            &format!("Metadata check failed with {e}"),
            "Check file permissions on --receipt-file",
        )
    })?;
    if !post.is_file() {
        return Err(ste_err(
            "Unsafe receipt file",
            "The opened receipt file is not a regular file",
            "Store the ApprovalReceipt JSON in a regular file",
        ));
    }
    if post.len() as usize > MAX_RECEIPT_FILE_BYTES {
        return Err(ste_err(
            "Receipt file too large",
            "ApprovalReceipt JSON exceeds 16 KiB",
            "Pass a valid ApprovalReceipt JSON file under 16 KiB",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(ste_err(
                "Unsafe receipt file",
                "The receipt file changed during open",
                "Retry when no other process modifies --receipt-file",
            ));
        }
    }
    let mut buf = Vec::with_capacity(post.len() as usize);
    file.take((MAX_RECEIPT_FILE_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            ste_err(
                "Cannot read receipt file",
                &format!("Read failed with {e}"),
                "Check file permissions on --receipt-file",
            )
        })?;
    if buf.len() > MAX_RECEIPT_FILE_BYTES {
        return Err(ste_err(
            "Receipt file too large",
            "ApprovalReceipt JSON exceeds 16 KiB",
            "Pass a valid ApprovalReceipt JSON file under 16 KiB",
        ));
    }
    serde_json::from_slice(&buf).map_err(|e| {
        ste_err(
            "Invalid ApprovalReceipt JSON",
            &e.to_string(),
            "Verify the file matches the srx_proto::ApprovalReceipt schema",
        )
    })
}

fn ste_err(what: &str, why: &str, fix: &str) -> String {
    format!("What happened: {what}. Why: {why}. Fix: {fix}.")
}

fn now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    let raw = hex.as_bytes();
    if raw.len() != 64 {
        return Err(ste_err(
            "Invalid node ID length",
            "A node ID requires 64 lowercase hexadecimal characters",
            "Pass a 64-character hex --node-id value",
        ));
    }
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match raw[idx * 2] {
            b'0'..=b'9' => raw[idx * 2] - b'0',
            b'a'..=b'f' => raw[idx * 2] - b'a' + 10,
            _ => {
                return Err(ste_err(
                    "Invalid node ID character",
                    "Only lowercase hexadecimal digits are accepted",
                    "Convert --node-id to lowercase hex and retry",
                ));
            }
        };
        let lo = match raw[idx * 2 + 1] {
            b'0'..=b'9' => raw[idx * 2 + 1] - b'0',
            b'a'..=b'f' => raw[idx * 2 + 1] - b'a' + 10,
            _ => {
                return Err(ste_err(
                    "Invalid node ID character",
                    "Only lowercase hexadecimal digits are accepted",
                    "Convert --node-id to lowercase hex and retry",
                ));
            }
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn parse_surface(raw: &str) -> Result<SurfaceKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cli" => Ok(SurfaceKind::Cli),
        "tui" => Ok(SurfaceKind::Tui),
        "desktop" | "desktopgui" | "laptop" => Ok(SurfaceKind::DesktopGui),
        "web" => Ok(SurfaceKind::Web),
        "mobile" => Ok(SurfaceKind::Mobile),
        "tablet" => Ok(SurfaceKind::Tablet),
        "tv" | "tvkiosk" => Ok(SurfaceKind::TvKiosk),
        _ => Err(ste_err(
            "Unknown surface kind",
            "The surface name does not match a valid Sharbh surface",
            "Use cli, tui, desktop, web, mobile, tablet, or tv",
        )),
    }
}

fn identity_db(state_dir: &Path) -> PathBuf {
    state_dir.join("srx-identity.db")
}

fn admin_seed_path(state_dir: &Path) -> PathBuf {
    state_dir.join(".identity-admin.seed")
}

fn fill_random_32() -> Result<Zeroizing<[u8; 32]>, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| {
        ste_err(
            "Key generation failed",
            &format!("OS entropy returned error {e}"),
            "Check OS random source and run the command again",
        )
    })?;
    Ok(seed)
}

fn load_or_create_admin_key(state_dir: &Path) -> Result<SigningKey, String> {
    validate_id_state_dir(state_dir)?;
    let path = admin_seed_path(state_dir);
    match fs::symlink_metadata(&path) {
        Ok(pre) => {
            if pre.file_type().is_symlink() || !pre.is_file() {
                return Err(ste_err(
                    "Unsafe admin key",
                    ".identity-admin.seed must be a regular non-symlink file",
                    "Run srx id unlink and initialize a new SrxId",
                ));
            }
            if pre.len() != 32 {
                return Err(ste_err(
                    "Admin key corrupt",
                    "The stored seed length is not 32 bytes",
                    "Run srx id unlink and initialize a new SrxId",
                ));
            }
            let mut opts = OpenOptions::new();
            opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(
                    crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock(),
                );
            }
            let file = opts.open(&path).map_err(|e| {
                ste_err(
                    "Cannot read admin key",
                    &format!("Open failed with {e}"),
                    "Check file permissions on state directory",
                )
            })?;
            let post = file.metadata().map_err(|e| {
                ste_err(
                    "Cannot read admin key",
                    &format!("Metadata check failed with {e}"),
                    "Check file permissions on state directory",
                )
            })?;
            if !post.is_file() || post.len() != 32 {
                return Err(ste_err(
                    "Admin key corrupt",
                    "The stored seed metadata is invalid",
                    "Run srx id unlink and initialize a new SrxId",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if pre.dev() != post.dev() || pre.ino() != post.ino() {
                    return Err(ste_err(
                        "Unsafe admin key",
                        "The admin seed changed during open",
                        "Retry when no other process modifies the state directory",
                    ));
                }
                if post.nlink() != 1 {
                    return Err(ste_err(
                        "Unsafe admin key",
                        "The admin seed has multiple hard links",
                        "Remove extra hard links or run srx id unlink",
                    ));
                }
                if (post.mode() & 0o077) != 0 {
                    return Err(ste_err(
                        "Unsafe admin key permissions",
                        "The admin seed is readable or writable by group or others",
                        "Set file permissions to 0600 on .identity-admin.seed",
                    ));
                }
            }
            let mut bytes = Zeroizing::new(Vec::with_capacity(32));
            file.take(33).read_to_end(&mut bytes).map_err(|e| {
                ste_err(
                    "Cannot read admin key",
                    &format!("Read failed with {e}"),
                    "Check file permissions on state directory",
                )
            })?;
            if bytes.len() != 32 {
                return Err(ste_err(
                    "Admin key corrupt",
                    "The stored seed length is not 32 bytes",
                    "Run srx id unlink and initialize a new SrxId",
                ));
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&bytes);
            Ok(SigningKey::from_bytes(&arr))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let seed = fill_random_32()?;
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(
                    crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock(),
                );
            }
            let mut file = opts.open(&path).map_err(|e| {
                ste_err(
                    "Cannot write admin key",
                    &format!("File create failed with {e}"),
                    "Verify write permission inside state directory",
                )
            })?;
            let meta = file.metadata().map_err(|e| {
                let _ = fs::remove_file(&path);
                ste_err(
                    "Cannot write admin key",
                    &format!("Metadata check failed with {e}"),
                    "Verify write permission inside state directory",
                )
            })?;
            if !meta.is_file() {
                let _ = fs::remove_file(&path);
                return Err(ste_err(
                    "Unsafe admin key",
                    "Created target is not a regular file",
                    "Remove the conflicting path inside state directory",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
                    let _ = fs::remove_file(&path);
                    return Err(ste_err(
                        "Cannot protect admin key",
                        &format!("Permission update failed with {e}"),
                        "Check filesystem permissions inside state directory",
                    ));
                }
            }
            if let Err(e) = file.write_all(&seed[..]) {
                let _ = fs::remove_file(&path);
                return Err(ste_err(
                    "Cannot write admin key",
                    &format!("Write failed with {e}"),
                    "Free disk space and retry",
                ));
            }
            if let Err(e) = file.sync_all() {
                let _ = fs::remove_file(&path);
                return Err(ste_err(
                    "Cannot sync admin key",
                    &format!("Sync failed with {e}"),
                    "Check disk health and retry",
                ));
            }
            Ok(SigningKey::from_bytes(&seed))
        }
        Err(e) => Err(ste_err(
            "Cannot inspect admin key",
            &format!("Metadata lookup failed with {e}"),
            "Check permissions on state directory",
        )),
    }
}

fn init_from_seed(
    state_dir: &Path,
    label: &str,
    master_seed: &[u8; 32],
    json: bool,
    emit_kit: bool,
) -> Result<(), String> {
    validate_id_state_dir(state_dir)?;
    let clean_label = validate_label(label)?;
    fs::create_dir_all(state_dir).map_err(|e| {
        ste_err(
            "Cannot create state directory",
            &format!("Directory create failed with {e}"),
            "Pass a writable --state-dir path",
        )
    })?;
    let db_path = identity_db(state_dir);
    let _ = ensure_identity_db_safe(&db_path)?;
    let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
    let root_seed = derive_root_ed25519_seed(master_seed);
    let root_sk = SigningKey::from_bytes(&root_seed);
    let rec_x25519 = derive_recovery_x25519_keypair(master_seed);
    let admin_sk = load_or_create_admin_key(state_dir)?;
    let node_id = admin_sk.verifying_key().to_bytes();
    let composite_pk = root_sk.verifying_key().to_bytes();
    let srx_id = derive_srx_id(&composite_pk);
    let bind = sign_bind_intent(srx_id, &admin_sk);
    verify_bind_intent(&bind).map_err(|e| e.to_string())?;

    let ts = now_ns();
    store
        .init_root(&IdentityRootRow {
            srx_id,
            genesis_pk: composite_pk.to_vec(),
            pk_rec_x25519: rec_x25519.public_key(),
            min_envelope_ver: 1,
            created_ns: ts,
        })
        .map_err(|e| e.to_string())?;

    let genesis = sign_id_log_entry(
        &root_sk,
        Vec::new(),
        IdLogKind::Genesis,
        SignerRole::OfflineRoot,
        serde_json::json!({ "srx_id": format_srx_id(&srx_id), "version": 1 }).to_string(),
    )
    .map_err(|e| e.to_string())?;
    let host_add = sign_id_log_entry(
        &root_sk,
        vec![genesis.entry_hash],
        IdLogKind::DeviceAdd,
        SignerRole::OfflineRoot,
        serde_json::to_string(&DeviceAddPayload {
            node_id_hex: encode_hex(&node_id),
            device_label: clean_label,
            surface_kind: SurfaceKind::DesktopGui,
            vault_mask: VAULT_MASK_ALL_V020,
            role: SignerRole::DeviceAdmin,
        })
        .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    store.append_id_log(&genesis).map_err(|e| e.to_string())?;
    store.append_id_log(&host_add).map_err(|e| e.to_string())?;
    for v in [VaultId::AppearanceWallboard, VaultId::Workspace] {
        if store.vault_epoch(v).map_err(|e| e.to_string())?.is_none() {
            store
                .rotate_vault_epoch(v, 1, 1, host_add.entry_hash, ts, &[])
                .map_err(|e| e.to_string())?;
        }
    }

    let srx_id_text = format_srx_id(&srx_id);
    let kit_opt = if emit_kit {
        Some((*encode_recovery_kit(master_seed)).clone())
    } else {
        None
    };
    if json {
        let doc = serde_json::json!({
            "srx_id": srx_id_text,
            "node_id": encode_hex(&node_id),
            "recovery_kit": kit_opt,
            "vault_0_epoch": 1,
            "vault_1_epoch": 1,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
        );
    } else {
        println!("srx_id:        {srx_id_text}");
        println!("node_id:       {}", encode_hex(&node_id));
        if let Some(kit) = kit_opt {
            println!("recovery_kit:  {kit}");
            println!("Store this SRX-RK1- kit offline. Lost kits cannot be recovered.");
        }
    }
    Ok(())
}

fn daemon_is_live(state_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        let sock = state_dir.join("client.sock");
        sock.exists()
            && crate::client::rpc_call_empty::<serde_json::Value>(
                state_dir,
                SocketPlane::Client,
                CMD_PING,
            )
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = state_dir;
        false
    }
}

fn should_use_daemon(state_dir: &Path, via_daemon: bool, offline: bool) -> Result<bool, String> {
    if offline {
        return Ok(false);
    }
    if via_daemon {
        if daemon_is_live(state_dir) {
            return Ok(true);
        }
        return Err(ste_err(
            "Daemon IPC is unreachable",
            "srxd did not respond on client.sock in the state directory",
            "Start srxd or remove --via-daemon to use offline mode",
        ));
    }
    Ok(daemon_is_live(state_dir))
}

fn map_daemon_err(err: String) -> String {
    ste_err(
        "Daemon identity RPC failed",
        &err,
        "Check srxd status and retry the command",
    )
}

/// Dispatches `srx id <subcommand>` over live `srxd` UDS IPC or local `srx-identity.db`.
pub fn cmd_id(action: IdAction, default_dir: PathBuf) -> Result<(), String> {
    match action {
        IdAction::Init {
            label,
            state_dir,
            via_daemon,
            offline,
            json,
        } => {
            let dir = state_dir.unwrap_or(default_dir);
            validate_id_state_dir(&dir)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let req = IdInitReq {
                    device_label: label,
                    export_recovery_kit: true,
                    source_trust_rank: 4,
                };
                let resp: IdInitResp =
                    crate::client::rpc_call(&dir, SocketPlane::Client, CMD_ID_INIT, &req)
                        .map_err(map_daemon_err)?;
                if json {
                    let doc = serde_json::json!({
                        "srx_id": resp.srx_id,
                        "node_id": resp.node_id_hex,
                        "recovery_kit": resp.recovery_kit,
                        "vault_0_epoch": 1,
                        "vault_1_epoch": 1,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("srx_id:        {}", resp.srx_id);
                    println!("node_id:       {}", resp.node_id_hex);
                    if let Some(kit) = resp.recovery_kit {
                        println!("recovery_kit:  {kit}");
                        println!("Store this SRX-RK1- kit offline. Lost kits cannot be recovered.");
                    }
                }
                return Ok(());
            }
            let master_seed = fill_random_32()?;
            init_from_seed(&dir, &label, &master_seed, json, true)
        }
        IdAction::Status {
            state_dir,
            via_daemon,
            offline,
            json,
        } => {
            let dir = state_dir.unwrap_or(default_dir);
            validate_id_state_dir(&dir)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let resp: IdStatusResp =
                    crate::client::rpc_call_empty(&dir, SocketPlane::Client, CMD_ID_STATUS)
                        .map_err(map_daemon_err)?;
                let v0 = resp
                    .vault_epochs
                    .iter()
                    .find(|v| v.vault_id == VaultId::AppearanceWallboard)
                    .map(|v| v.current_epoch);
                let v1 = resp
                    .vault_epochs
                    .iter()
                    .find(|v| v.vault_id == VaultId::Workspace)
                    .map(|v| v.current_epoch);
                if json {
                    let doc = serde_json::json!({
                        "active": resp.active,
                        "srx_id": resp.srx_id,
                        "devices": resp.device_count,
                        "revoked": resp.revoked_count,
                        "vault_0_epoch": v0,
                        "vault_1_epoch": v1,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "identity: {}",
                        resp.srx_id.unwrap_or_else(|| "inactive".to_owned())
                    );
                    println!(
                        "devices:  {} (revoked: {})",
                        resp.device_count, resp.revoked_count
                    );
                    println!("vaults:   v0={v0:?} v1={v1:?}");
                }
                return Ok(());
            }
            let db_path = identity_db(&dir);
            if !ensure_identity_db_safe(&db_path)? {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({ "active": false, "srx_id": null, "devices": 0, "revoked": 0 })
                    );
                } else {
                    println!("identity: inactive (AirgapLocal standalone mode)");
                }
                return Ok(());
            }
            let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
            let root = store.root().map_err(|e| e.to_string())?;
            let entries = store.list_id_log().map_err(|e| e.to_string())?;
            let dag = merge_id_log_dag(&entries).map_err(|e| e.to_string())?;
            let v0 = store
                .vault_epoch(VaultId::AppearanceWallboard)
                .map_err(|e| e.to_string())?
                .map(|r| r.current_epoch);
            let v1 = store
                .vault_epoch(VaultId::Workspace)
                .map_err(|e| e.to_string())?
                .map(|r| r.current_epoch);
            let srx_id = root.map(|r| format_srx_id(&r.srx_id));
            if json {
                let doc = serde_json::json!({
                    "active": srx_id.is_some(),
                    "srx_id": srx_id,
                    "devices": dag.devices.len(),
                    "revoked": dag.revoked_nodes.len(),
                    "vault_0_epoch": v0,
                    "vault_1_epoch": v1,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "identity: {}",
                    srx_id.unwrap_or_else(|| "inactive".to_owned())
                );
                println!(
                    "devices:  {} (revoked: {})",
                    dag.devices.len(),
                    dag.revoked_nodes.len()
                );
                println!("vaults:   v0={v0:?} v1={v1:?}");
            }
            Ok(())
        }
        IdAction::Unlink {
            state_dir,
            via_daemon,
            offline,
            json,
        } => {
            let dir = state_dir.unwrap_or(default_dir);
            validate_id_state_dir(&dir)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let resp: IdUnlinkResp =
                    crate::client::rpc_call_empty(&dir, SocketPlane::Client, CMD_ID_UNLINK)
                        .map_err(map_daemon_err)?;
                if json {
                    println!("{}", serde_json::json!({ "unlinked": resp.unlinked }));
                } else {
                    println!("unlinked: {}", resp.unlinked);
                }
                return Ok(());
            }
            let db_path = identity_db(&dir);
            let had_db = ensure_identity_db_safe(&db_path)?;
            if had_db {
                IdentityStore::clear_unlink(&db_path).map_err(|e| e.to_string())?;
            }
            remove_regular_file_if_present(&admin_seed_path(&dir));
            if json {
                println!("{}", serde_json::json!({ "unlinked": had_db }));
            } else {
                println!("unlinked: {had_db}");
            }
            Ok(())
        }
        IdAction::Device { action } => match action {
            IdDeviceAction::List {
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let devices: Vec<serde_json::Value> =
                    if should_use_daemon(&dir, via_daemon, offline)? {
                        let resp: IdDeviceListResp = crate::client::rpc_call_empty(
                            &dir,
                            SocketPlane::Client,
                            CMD_ID_DEVICE_LIST,
                        )
                        .map_err(map_daemon_err)?;
                        resp.devices
                            .into_iter()
                            .map(|d| {
                                serde_json::json!({
                                    "node_id": d.node_id_hex,
                                    "label": d.device_label,
                                    "surface": format!("{:?}", d.surface_kind),
                                    "vault_mask": d.vault_mask,
                                    "revoked": d.revoked,
                                })
                            })
                            .collect()
                    } else {
                        let db_path = identity_db(&dir);
                        if ensure_identity_db_safe(&db_path)? {
                            let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                            let entries = store.list_id_log().map_err(|e| e.to_string())?;
                            let dag = merge_id_log_dag(&entries).map_err(|e| e.to_string())?;
                            dag.devices
                                .into_values()
                                .map(|d| {
                                    serde_json::json!({
                                        "node_id": encode_hex(&d.node_id),
                                        "label": d.device_label,
                                        "surface": format!("{:?}", d.surface_kind),
                                        "vault_mask": d.vault_mask,
                                        "revoked": d.revoked,
                                    })
                                })
                                .collect()
                        } else {
                            Vec::new()
                        }
                    };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&devices).map_err(|e| e.to_string())?
                    );
                } else {
                    for d in &devices {
                        println!(
                            "{} {} surface={} mask={} revoked={}",
                            d["node_id"], d["label"], d["surface"], d["vault_mask"], d["revoked"]
                        );
                    }
                }
                Ok(())
            }
            IdDeviceAction::Add {
                label,
                surface,
                node_id,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                let surface_kind = parse_surface(&surface)?;
                let node_bytes = decode_hex_32(&node_id)?;
                validate_id_state_dir(&dir)?;
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let req = IdDeviceAddReq {
                        node_id_hex: encode_hex(&node_bytes),
                        device_label: label,
                        surface_kind,
                        vault_mask: None,
                    };
                    let resp: IdDeviceAddResp =
                        crate::client::rpc_call(&dir, SocketPlane::Client, CMD_ID_DEVICE_ADD, &req)
                            .map_err(map_daemon_err)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "entry_hash": resp.entry_hash_hex,
                                "node_id": resp.device.node_id_hex,
                                "label": resp.device.device_label,
                                "surface": format!("{:?}", resp.device.surface_kind),
                                "vault_mask": resp.device.vault_mask,
                                "read_only": resp.device.surface_kind == SurfaceKind::TvKiosk,
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "added device {} ({:?}, vault_mask={})",
                            resp.device.device_label,
                            resp.device.surface_kind,
                            resp.device.vault_mask
                        );
                    }
                    return Ok(());
                }
                add_device(&dir, &label, surface_kind, node_bytes, json)
            }
            IdDeviceAction::Revoke {
                node_id,
                reason,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                let node_bytes = decode_hex_32(&node_id)?;
                validate_id_state_dir(&dir)?;
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let req = IdDeviceRevokeReq {
                        node_id_hex: encode_hex(&node_bytes),
                        reason,
                    };
                    let resp: IdDeviceRevokeResp = crate::client::rpc_call(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_DEVICE_REVOKE,
                        &req,
                    )
                    .map_err(map_daemon_err)?;
                    let rotated: Vec<(u8, u64)> = resp
                        .rotated_vaults
                        .iter()
                        .map(|v| (v.vault_id as u8, v.current_epoch))
                        .collect();
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "revoked_node_id": resp.revoked_node_id_hex,
                                "entry_hash": resp.entry_hash_hex,
                                "rotated_epochs": rotated,
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "revoked {} (rotated {} vaults)",
                            resp.revoked_node_id_hex,
                            rotated.len()
                        );
                    }
                    return Ok(());
                }
                revoke_device(&dir, node_bytes, reason, json)
            }
        },
        IdAction::LinkTv {
            code,
            label,
            state_dir,
            via_daemon,
            offline,
            json,
        } => {
            let trimmed = code.trim();
            let parts: Vec<&str> = trimmed.split('-').collect();
            if parts.len() != 2
                || parts[0].len() != 4
                || parts[1].len() != 4
                || !parts[0].bytes().all(|b| b.is_ascii_alphanumeric())
                || !parts[1].bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(ste_err(
                    "Invalid TV pairing code",
                    "The code does not match XXXX-XXXX format",
                    "Enter the 8-character code displayed on the TV screen",
                ));
            }
            let dir = state_dir.unwrap_or(default_dir);
            validate_id_state_dir(&dir)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let req = IdLinkTvReq {
                    pairing_code: trimmed.to_owned(),
                    device_label: label.clone(),
                    tv_node_id_hex: None,
                };
                let resp: IdLinkTvResp =
                    crate::client::rpc_call(&dir, SocketPlane::Client, CMD_ID_LINK_TV, &req)
                        .map_err(map_daemon_err)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "entry_hash": resp.entry_hash_hex,
                            "node_id": resp.tv_node_id_hex,
                            "label": label.trim(),
                            "surface": "TvKiosk",
                            "vault_mask": resp.vault_mask,
                            "read_only": resp.read_only,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "added device {} (TvKiosk, vault_mask={})",
                        label.trim(),
                        resp.vault_mask
                    );
                }
                return Ok(());
            }
            let tv_node = *blake3::hash(trimmed.as_bytes()).as_bytes();
            add_device(&dir, &label, SurfaceKind::TvKiosk, tv_node, json)
        }
        IdAction::Recovery { action } => match action {
            IdRecoveryAction::Export {
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let resp: IdRecoveryExportResp = crate::client::rpc_call_empty(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_RECOVERY_EXPORT,
                    )
                    .map_err(map_daemon_err)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "srx_id": resp.srx_id,
                                "key_prefix": resp.key_prefix,
                                "pk_rec_x25519": resp.pk_rec_x25519_hex,
                                "warning": resp.warning,
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        println!("srx_id:        {}", resp.srx_id);
                        println!("key_prefix:    {}", resp.key_prefix);
                        println!("pk_rec_x25519: {}", resp.pk_rec_x25519_hex);
                        println!("warning:       {}", resp.warning);
                    }
                    return Ok(());
                }
                let db_path = identity_db(&dir);
                let _ = ensure_identity_db_safe(&db_path)?;
                let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                let root = store.root().map_err(|e| e.to_string())?.ok_or_else(|| {
                    ste_err(
                        "No local identity found",
                        "srx-identity.db has no root record",
                        "Run srx id init before exporting recovery metadata",
                    )
                })?;
                let srx_id = format_srx_id(&root.srx_id);
                let warning = "Store your SRX-RK1- Recovery Kit offline. If you lose all devices and the kit, vault data stays unreadable.";
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "srx_id": srx_id,
                            "key_prefix": RECOVERY_KIT_PREFIX,
                            "pk_rec_x25519": encode_hex(&root.pk_rec_x25519),
                            "warning": warning,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("srx_id:        {srx_id}");
                    println!("key_prefix:    {RECOVERY_KIT_PREFIX}");
                    println!("pk_rec_x25519: {}", encode_hex(&root.pk_rec_x25519));
                    println!("warning:       {warning}");
                }
                Ok(())
            }
            IdRecoveryAction::Import {
                kit,
                state_dir,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                let seed = decode_recovery_kit(&kit).map_err(|e| {
                    ste_err(
                        "Recovery kit rejected",
                        &e.to_string(),
                        "Check the SRX-RK1- characters and CRC checksum",
                    )
                })?;
                init_from_seed(&dir, "Recovered Host", &seed, json, false)
            }
            IdRecoveryAction::Rotate {
                pk_rec_hex,
                generate_kit,
                min_envelope_ver,
                pqc,
                providers,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                if pqc && matches!(min_envelope_ver, Some(v) if v < IDENTITY_ENVELOPE_VER_V2_XWING)
                {
                    return Err(ste_err(
                        "Conflicting PQC version flag",
                        "--pqc requires envelope_ver >= 2 but a lower --min-envelope-ver was passed",
                        "Remove --min-envelope-ver or pass --min-envelope-ver 2",
                    ));
                }
                let min_envelope_ver = min_envelope_ver.unwrap_or(if pqc {
                    IDENTITY_ENVELOPE_VER_V2_XWING
                } else {
                    1
                });
                if min_envelope_ver == 0 {
                    return Err(ste_err(
                        "Invalid min_envelope_ver",
                        "min_envelope_ver must be greater than zero",
                        "Pass --min-envelope-ver with a positive integer",
                    ));
                }
                let pqc_xwing_required = min_envelope_ver >= IDENTITY_ENVELOPE_VER_V2_XWING;
                validate_rotation_providers(&providers)?;
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let (new_pk, generated_kit): ([u8; 32], Option<zeroize::Zeroizing<String>>) =
                    if generate_kit {
                        let seed = zeroize::Zeroizing::new(fill_random_32()?);
                        let kit = encode_recovery_kit(&seed);
                        let pk = derive_recovery_x25519_keypair(&seed).public_key();
                        (pk, Some(kit))
                    } else if let Some(hex) = pk_rec_hex {
                        let pk = decode_hex_32(&hex)?;
                        if pk == [0u8; 32] {
                            return Err(ste_err(
                                "Invalid recovery public key",
                                "pk_rec_x25519 must not be all-zero",
                                "Pass a non-zero 64-character hex --pk-rec-hex value",
                            ));
                        }
                        (pk, None)
                    } else {
                        return Err(ste_err(
                            "Missing recovery key input",
                            "Neither --pk-rec-hex nor --generate-kit was supplied",
                            "Pass --pk-rec-hex <64-hex> or --generate-kit",
                        ));
                    };
                let new_pk_hex = encode_hex(&new_pk);
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let req = IdRecoveryRotateReq {
                        new_pk_rec_x25519_hex: new_pk_hex,
                        min_envelope_ver,
                        active_secret_providers: providers,
                    };
                    let resp: IdRecoveryRotateResp = crate::client::rpc_call(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_RECOVERY_ROTATE,
                        &req,
                    )
                    .map_err(map_daemon_err)?;
                    if json {
                        let mut doc = serde_json::json!({
                            "entry_hash_hex": resp.entry_hash_hex,
                            "new_pk_rec_x25519_hex": resp.new_pk_rec_x25519_hex,
                            "min_envelope_ver": resp.min_envelope_ver,
                            "pqc_xwing_required": resp.min_envelope_ver >= IDENTITY_ENVELOPE_VER_V2_XWING,
                            "rotation_checklist": resp.rotation_checklist,
                        });
                        if let Some(kit) = generated_kit {
                            doc["recovery_kit"] =
                                serde_json::Value::String(kit.as_str().to_owned());
                        }
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!("pk_rec_x25519:    {}", resp.new_pk_rec_x25519_hex);
                        println!("min_envelope_ver: {}", resp.min_envelope_ver);
                        if resp.min_envelope_ver >= IDENTITY_ENVELOPE_VER_V2_XWING {
                            println!("pqc_xwing:        required (envelope_ver >= 2)");
                        }
                        if let Some(kit) = generated_kit {
                            println!("recovery_kit:     {}", kit.as_str());
                        }
                        for item in &resp.rotation_checklist {
                            println!("checklist:        {item}");
                        }
                    }
                    return Ok(());
                }
                let db_path = identity_db(&dir);
                let _ = ensure_identity_db_safe(&db_path)?;
                let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                let root = store.root().map_err(|e| e.to_string())?.ok_or_else(|| {
                    ste_err(
                        "No local identity found",
                        "srx-identity.db has no root record",
                        "Run srx id init before rotating the recovery key",
                    )
                })?;
                store
                    .update_recovery_key(new_pk, min_envelope_ver)
                    .map_err(|e| {
                        ste_err(
                            "Recovery key rotation rejected",
                            &e.to_string(),
                            "Pass a non-zero key and min_envelope_ver >= current value",
                        )
                    })?;
                let ts = now_ns();
                let mut hasher = blake3::Hasher::new();
                hasher.update(b"srx:id:recovery-rotate:v1\0");
                hasher.update(&root.srx_id);
                hasher.update(&new_pk);
                hasher.update(&min_envelope_ver.to_le_bytes());
                hasher.update(&ts.to_le_bytes());
                let entry_hash_hex = encode_hex(hasher.finalize().as_bytes());
                let checklist = build_recovery_rotation_checklist(&providers);
                if json {
                    let mut doc = serde_json::json!({
                        "entry_hash_hex": entry_hash_hex,
                        "new_pk_rec_x25519_hex": new_pk_hex,
                        "min_envelope_ver": min_envelope_ver,
                        "pqc_xwing_required": pqc_xwing_required,
                        "rotation_checklist": checklist,
                    });
                    if let Some(kit) = generated_kit {
                        doc["recovery_kit"] = serde_json::Value::String(kit.as_str().to_owned());
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("pk_rec_x25519:    {new_pk_hex}");
                    println!("min_envelope_ver: {min_envelope_ver}");
                    if pqc_xwing_required {
                        println!("pqc_xwing:        required (envelope_ver >= 2)");
                    }
                    if let Some(kit) = generated_kit {
                        println!("recovery_kit:     {}", kit.as_str());
                    }
                    for item in &checklist {
                        println!("checklist:        {item}");
                    }
                }
                Ok(())
            }
        },
        IdAction::Vault { action } => match action {
            IdVaultAction::Purge {
                epoch,
                chunk_hash,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                if epoch == 0 {
                    return Err(ste_err(
                        "Invalid vault epoch",
                        "vault_epoch must be greater than zero",
                        "Pass --epoch with a positive integer",
                    ));
                }
                let hash_bytes = decode_hex_32(&chunk_hash)?;
                if hash_bytes == [0u8; 32] {
                    return Err(ste_err(
                        "Invalid chunk hash",
                        "chunk_hash must not be all-zero",
                        "Pass a non-zero 64-character hex --chunk-hash value",
                    ));
                }
                let chunk_hex = encode_hex(&hash_bytes);
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let req = IdVaultPurgeChunkReq {
                        vault_epoch: epoch,
                        chunk_hash_hex: chunk_hex,
                    };
                    let resp: IdVaultPurgeChunkResp = crate::client::rpc_call(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_VAULT_PURGE_CHUNK,
                        &req,
                    )
                    .map_err(map_daemon_err)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                        );
                    } else {
                        println!(
                            "purged: {} (epoch={})",
                            resp.chunk_hash_hex, resp.vault_epoch
                        );
                    }
                    return Ok(());
                }
                let db_path = identity_db(&dir);
                let _ = ensure_identity_db_safe(&db_path)?;
                let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                if store.root().map_err(|e| e.to_string())?.is_none() {
                    return Err(ste_err(
                        "No local identity found",
                        "srx-identity.db has no root record",
                        "Run srx id init before purging vault chunks",
                    ));
                }
                let ts = now_ns();
                store
                    .record_purge_tombstone(hash_bytes, epoch, ts)
                    .map_err(|e| e.to_string())?;
                let resp = IdVaultPurgeChunkResp {
                    purged: true,
                    chunk_hash_hex: chunk_hex,
                    vault_epoch: epoch,
                    purged_ns: ts,
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "purged: {} (epoch={})",
                        resp.chunk_hash_hex, resp.vault_epoch
                    );
                }
                Ok(())
            }
        },
        IdAction::Policy { action } => match action {
            IdPolicyAction::Apply {
                epoch,
                policy_digest,
                receipt_file,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                if epoch == 0 {
                    return Err(ste_err(
                        "Invalid vault epoch",
                        "vault_epoch must be greater than zero",
                        "Pass --epoch with a positive integer",
                    ));
                }
                let expected_digest = decode_hex_32(&policy_digest)?;
                if expected_digest == [0u8; 32] {
                    return Err(ste_err(
                        "Invalid policy digest",
                        "policy_digest must not be all-zero",
                        "Pass a non-zero 64-character hex --policy-digest value",
                    ));
                }
                let digest_hex = encode_hex(&expected_digest);
                let approval_receipt = match receipt_file.as_deref() {
                    Some(path) => Some(load_approval_receipt_file(path)?),
                    None => None,
                };
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let req = PolicyVaultApplyReq {
                    vault_epoch: epoch,
                    policy_digest_hex: digest_hex,
                    approval_receipt,
                };
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let resp: PolicyVaultApplyResp = crate::client::rpc_call(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_POLICY_APPLY,
                        &req,
                    )
                    .map_err(map_daemon_err)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                        );
                    } else if resp.applied {
                        println!("policy apply: ok (epoch={})", resp.vault_epoch);
                    } else {
                        let code = resp
                            .failure_code
                            .map_or("ID_APPROVAL_RECEIPT_REQUIRED", |c| c.as_code());
                        println!("policy apply: rejected ({code})");
                    }
                    return Ok(());
                }
                let db_path = identity_db(&dir);
                let _ = ensure_identity_db_safe(&db_path)?;
                let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                if store.root().map_err(|e| e.to_string())?.is_none() {
                    return Err(ste_err(
                        "No local identity found",
                        "srx-identity.db has no root record",
                        "Run srx id init before applying security policy updates",
                    ));
                }
                let approver_pk = load_or_create_admin_key(&dir)?.verifying_key().to_bytes();
                let resp =
                    match verify_policy_vault_apply(&req, &expected_digest, &approver_pk, now_ns())
                    {
                        Ok(()) => PolicyVaultApplyResp {
                            applied: true,
                            vault_epoch: epoch,
                            failure_code: None,
                        },
                        Err(_) => PolicyVaultApplyResp {
                            applied: false,
                            vault_epoch: epoch,
                            failure_code: Some(IdentityFailureCode::ApprovalReceiptRequired),
                        },
                    };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else if resp.applied {
                    println!("policy apply: ok (epoch={})", resp.vault_epoch);
                } else {
                    let code = resp
                        .failure_code
                        .map_or("ID_APPROVAL_RECEIPT_REQUIRED", |c| c.as_code());
                    println!("policy apply: rejected ({code})");
                }
                Ok(())
            }
        },
        IdAction::Federation { action } => match action {
            IdFederationAction::Bind {
                jwt_file,
                jwks_file,
                issuer,
                audience,
                did_web,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let jwt = load_safe_utf8_file(&jwt_file, MAX_FED_FILE_BYTES, "JWT file")?;
                let jwks_json = load_safe_utf8_file(&jwks_file, MAX_FED_FILE_BYTES, "JWKS file")?;
                let req = IdFederationBindReq {
                    jwt: jwt.trim().to_owned(),
                    jwks_json,
                    expected_issuer: issuer,
                    expected_audience: audience,
                    expected_did_web: did_web,
                    actor_surface: Some(SurfaceKind::Cli),
                    source_trust_rank: 4,
                };
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let resp: IdFederationBindResp = crate::client::rpc_call(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_FEDERATION_BIND,
                        &req,
                    )
                    .map_err(map_daemon_err)?;
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                        );
                    } else if resp.bound {
                        println!("federation bind: ok");
                    } else {
                        let code = resp
                            .failure_code
                            .map_or("ID_FEDERATION_TOKEN_INVALID", |c| c.as_code());
                        println!("federation bind: rejected ({code})");
                    }
                    return Ok(());
                }
                let db_path = identity_db(&dir);
                let _ = ensure_identity_db_safe(&db_path)?;
                let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                if store.root().map_err(|e| e.to_string())?.is_none() {
                    return Err(ste_err(
                        "No local identity found",
                        "srx-identity.db has no root record",
                        "Run srx id init before binding a federation attestation",
                    ));
                }
                let resp = match verify_oidc_jwt_with_jwks(
                    &req.jwt,
                    &req.jwks_json,
                    &req.expected_issuer,
                    &req.expected_audience,
                    req.expected_did_web.as_deref(),
                    now_ns() / 1_000_000_000,
                ) {
                    Ok(rec) => {
                        let att_id = decode_hex_32(&rec.attestation_id_hex)?;
                        store
                            .record_federated_binding(&FederatedBindingRow {
                                attestation_id: att_id,
                                kind: rec.kind,
                                issuer: rec.issuer.clone(),
                                subject: rec.subject.clone(),
                                audience: rec.audience.clone(),
                                jwks_kid: rec.jwks_kid.clone(),
                                did_web: rec.did_web.clone(),
                                issued_ns: rec.issued_ns,
                                expires_ns: rec.expires_ns,
                                revoked: false,
                            })
                            .map_err(|e| e.to_string())?;
                        IdFederationBindResp {
                            bound: true,
                            record: Some(rec),
                            failure_code: None,
                        }
                    }
                    Err(_) => IdFederationBindResp {
                        bound: false,
                        record: None,
                        failure_code: Some(IdentityFailureCode::FederationTokenInvalid),
                    },
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else if resp.bound {
                    println!("federation bind: ok");
                } else {
                    let code = resp
                        .failure_code
                        .map_or("ID_FEDERATION_TOKEN_INVALID", |c| c.as_code());
                    println!("federation bind: rejected ({code})");
                }
                Ok(())
            }
            IdFederationAction::List {
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let resp = if should_use_daemon(&dir, via_daemon, offline)? {
                    crate::client::rpc_call_empty::<IdFederationListResp>(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_FEDERATION_LIST,
                    )
                    .map_err(map_daemon_err)?
                } else {
                    let db_path = identity_db(&dir);
                    if ensure_identity_db_safe(&db_path)? {
                        let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                        let rows = store.list_federated_bindings().map_err(|e| e.to_string())?;
                        let bindings = rows
                            .into_iter()
                            .map(|r| FederatedAttestationRecord {
                                attestation_id_hex: encode_hex(&r.attestation_id),
                                kind: r.kind,
                                issuer: r.issuer,
                                subject: r.subject,
                                audience: r.audience,
                                jwks_kid: r.jwks_kid,
                                did_web: r.did_web,
                                issued_ns: r.issued_ns,
                                expires_ns: r.expires_ns,
                                revoked: r.revoked,
                            })
                            .collect();
                        IdFederationListResp { bindings }
                    } else {
                        IdFederationListResp {
                            bindings: Vec::new(),
                        }
                    }
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    for b in &resp.bindings {
                        println!(
                            "{} {} sub={} revoked={}",
                            b.attestation_id_hex, b.issuer, b.subject, b.revoked
                        );
                    }
                }
                Ok(())
            }
            IdFederationAction::Revoke {
                attestation_id,
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let id_bytes = decode_hex_32(&attestation_id)?;
                if id_bytes == [0u8; 32] {
                    return Err(ste_err(
                        "Invalid attestation ID",
                        "attestation_id must not be all-zero",
                        "Pass a non-zero 64-character hex --attestation-id value",
                    ));
                }
                let id_hex = encode_hex(&id_bytes);
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let resp = if should_use_daemon(&dir, via_daemon, offline)? {
                    crate::client::rpc_call::<_, IdFederationRevokeResp>(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_FEDERATION_REVOKE,
                        &IdFederationRevokeReq {
                            attestation_id_hex: id_hex,
                        },
                    )
                    .map_err(map_daemon_err)?
                } else {
                    let db_path = identity_db(&dir);
                    let _ = ensure_identity_db_safe(&db_path)?;
                    let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
                    let revoked = store
                        .revoke_federated_binding(id_bytes)
                        .map_err(|e| e.to_string())?;
                    IdFederationRevokeResp {
                        revoked,
                        attestation_id_hex: id_hex,
                    }
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("revoked: {} ({})", resp.attestation_id_hex, resp.revoked);
                }
                Ok(())
            }
        },
        IdAction::Profile { action } => match action {
            IdProfileAction::List {
                state_dir,
                via_daemon,
                offline,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let resp = if should_use_daemon(&dir, via_daemon, offline)? {
                    crate::client::rpc_call_empty::<IdProfileListResp>(
                        &dir,
                        SocketPlane::Client,
                        CMD_ID_PROFILE_LIST,
                    )
                    .map_err(map_daemon_err)?
                } else {
                    let mut profiles = vec![IdentityProfileSummary {
                        slug: "default".to_owned(),
                        active: ensure_identity_db_safe(&identity_db(&dir)).unwrap_or(false),
                        is_default: true,
                    }];
                    let root = dir.join("profiles");
                    if let Ok(meta) = fs::symlink_metadata(&root)
                        && !meta.file_type().is_symlink()
                        && meta.is_dir()
                        && let Ok(entries) = fs::read_dir(&root)
                    {
                        let mut named = Vec::new();
                        for entry in entries.flatten() {
                            let Ok(name) = entry.file_name().into_string() else {
                                continue;
                            };
                            let Ok(clean) = validate_profile_slug(&name) else {
                                continue;
                            };
                            let p = entry.path();
                            let Ok(emeta) = fs::symlink_metadata(&p) else {
                                continue;
                            };
                            if emeta.file_type().is_symlink() || !emeta.is_dir() {
                                continue;
                            }
                            named.push(IdentityProfileSummary {
                                active: ensure_identity_db_safe(&identity_db(&p)).unwrap_or(false),
                                slug: clean,
                                is_default: false,
                            });
                        }
                        named.sort_by(|a, b| a.slug.cmp(&b.slug));
                        profiles.extend(named);
                    }
                    IdProfileListResp { profiles }
                };
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    for p in &resp.profiles {
                        println!("{} active={} default={}", p.slug, p.active, p.is_default);
                    }
                }
                Ok(())
            }
            IdProfileAction::Init {
                slug,
                label,
                state_dir,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                validate_id_state_dir(&dir)?;
                let profile_dir = resolve_profile_state_dir(&dir, &slug).map_err(|e| {
                    ste_err(
                        "Invalid profile slug or directory",
                        &e.to_string(),
                        "Use lowercase [a-z0-9][a-z0-9_-]{0,31} without symlinks",
                    )
                })?;
                let seed = fill_random_32()?;
                init_from_seed(&profile_dir, &label, &seed, json, true)
            }
        },
        IdAction::Sync {
            vault,
            pqc,
            min_envelope_ver,
            relay,
            token,
            state_dir,
            via_daemon,
            offline,
            json,
        } => {
            if let Some(v) = vault
                && VaultId::from_wire(v).is_none()
            {
                return Err(ste_err(
                    "Unsupported vault ID",
                    "Valid Vault IDs are 0 through 4",
                    "Pass --vault 0, 1, 2, 3, or 4",
                ));
            }
            if min_envelope_ver == Some(0) {
                return Err(ste_err(
                    "Invalid min_envelope_ver",
                    "min_envelope_ver must be greater than zero",
                    "Pass --min-envelope-ver with a positive integer",
                ));
            }
            if pqc && matches!(min_envelope_ver, Some(v) if v < IDENTITY_ENVELOPE_VER_V2_XWING) {
                return Err(ste_err(
                    "Conflicting PQC version flag",
                    "--pqc requires envelope_ver >= 2 but a lower --min-envelope-ver was passed",
                    "Remove --min-envelope-ver or pass --min-envelope-ver 2",
                ));
            }
            let validated_relay = match relay.as_deref() {
                Some(raw) => Some(parse_loopback_relay_url(raw)?),
                None => None,
            };
            let dir = state_dir.unwrap_or(default_dir);
            validate_id_state_dir(&dir)?;
            if offline && validated_relay.is_some() {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": false,
                            "code": "ID_AIRGAP_BLOCKED",
                            "note": "Offline AirgapLocal blocks network relay sync."
                        })
                    );
                } else {
                    println!("sync: blocked under AirgapLocal (ID_AIRGAP_BLOCKED)");
                }
                return Ok(());
            }
            if should_use_daemon(&dir, via_daemon, offline)? {
                let policy_min = crate::client::rpc_call::<_, IdRecoveryExportResp>(
                    &dir,
                    SocketPlane::Client,
                    CMD_ID_RECOVERY_EXPORT,
                    &serde_json::json!({}),
                )
                .map(|r| r.min_envelope_ver)
                .unwrap_or(1);
                let required_min_ver = policy_min.max(min_envelope_ver.unwrap_or(1));
                if !pqc && required_min_ver >= IDENTITY_ENVELOPE_VER_V2_XWING {
                    return emit_envelope_downgrade_rejected(json, required_min_ver);
                }
                let vault_id = vault.and_then(VaultId::from_wire);
                let req = IdVaultSyncReq {
                    vault_id,
                    actor_surface: Some(SurfaceKind::Cli),
                    write_intent: false,
                };
                let resp: IdVaultSyncResp =
                    crate::client::rpc_call(&dir, SocketPlane::Client, CMD_ID_VAULT_SYNC, &req)
                        .map_err(map_daemon_err)?;
                if !resp.ok {
                    let code = resp
                        .failure_code
                        .map_or("ID_AIRGAP_BLOCKED", |c| c.as_code());
                    if json {
                        println!("{}", serde_json::json!({ "ok": false, "code": code }));
                    } else {
                        println!("sync: blocked ({code})");
                    }
                    return Ok(());
                }
                let pqc_result = if pqc {
                    require_pqc_xwing_available()?;
                    let target_vault = vault_id.unwrap_or(VaultId::Workspace);
                    Some(seal_and_verify_xwing_v2_envelope(
                        &dir,
                        target_vault,
                        1,
                        required_min_ver.max(IDENTITY_ENVELOPE_VER_V2_XWING),
                    )?)
                } else {
                    None
                };
                let (relay_status, deposit_info) = if let Some((host, port)) = validated_relay {
                    let raw_bearer = token
                        .or_else(|| std::env::var("SRX_RELAY_TOKEN").ok())
                        .ok_or_else(|| {
                            ste_err(
                                "Relay token missing",
                                "BlindMailbox routes require a Bearer token",
                                "Pass --token <value> or set SRX_RELAY_TOKEN",
                            )
                        })?;
                    let bearer = validate_relay_token(&raw_bearer)?;
                    let status = fetch_relay_mailbox_status(&host, port, &bearer)?;
                    let deposited = if let Some(ref sealed) = pqc_result {
                        let padded = pad_mailbox_ciphertext_bucket(&sealed.bytes)?;
                        let env_id = fill_random_16()?;
                        let dep_resp = post_relay_mailbox_deposit(
                            &host,
                            port,
                            &bearer,
                            &env_id,
                            &sealed.recipient_id,
                            &sealed.sender_id,
                            &padded,
                        )?;
                        Some((encode_hex(&env_id), padded.len(), dep_resp))
                    } else {
                        None
                    };
                    (Some(status), deposited)
                } else {
                    (None, None)
                };
                if json {
                    let mut payload = serde_json::json!({
                        "ok": true,
                        "synced_vaults": resp.synced_vaults,
                    });
                    if pqc {
                        payload["envelope_ver"] = serde_json::json!(IDENTITY_ENVELOPE_VER_V2_XWING);
                        payload["pqc_xwing"] = serde_json::json!(true);
                    }
                    if let Some(status) = relay_status {
                        payload["relay"] = status;
                    }
                    if let Some((env_id_hex, padded_bytes, _)) = deposit_info {
                        payload["deposited_envelope_id_hex"] = serde_json::json!(env_id_hex);
                        payload["padded_bytes"] = serde_json::json!(padded_bytes);
                    }
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())?
                    );
                } else {
                    let pqc_suffix = if pqc { " envelope_ver=2 xwing" } else { "" };
                    if let Some(status) = relay_status {
                        let pending = status
                            .get("pending_envelopes")
                            .and_then(serde_json::Value::as_u64)
                            .unwrap_or(0);
                        if let Some((env_id_hex, padded_bytes, _)) = deposit_info {
                            println!(
                                "sync: ok ({} vaults, relay pending={pending}{pqc_suffix}, deposited={env_id_hex} padded={padded_bytes})",
                                resp.synced_vaults.len()
                            );
                        } else {
                            println!(
                                "sync: ok ({} vaults, relay pending={pending}{pqc_suffix})",
                                resp.synced_vaults.len()
                            );
                        }
                    } else {
                        println!("sync: ok ({} vaults{pqc_suffix})", resp.synced_vaults.len());
                    }
                }
                return Ok(());
            }
            let db_path = identity_db(&dir);
            if !ensure_identity_db_safe(&db_path)? {
                return Err(ste_err(
                    "Identity not initialized",
                    "srx-identity.db does not exist",
                    "Run srx id init first",
                ));
            }
            let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
            let policy_min = store
                .root()
                .map_err(|e| e.to_string())?
                .map_or(1, |r| r.min_envelope_ver);
            let required_min_ver = policy_min.max(min_envelope_ver.unwrap_or(1));
            if !pqc && required_min_ver >= IDENTITY_ENVELOPE_VER_V2_XWING {
                return emit_envelope_downgrade_rejected(json, required_min_ver);
            }
            if pqc {
                require_pqc_xwing_available()?;
                let target_vault = vault
                    .and_then(VaultId::from_wire)
                    .unwrap_or(VaultId::Workspace);
                let _ = seal_and_verify_xwing_v2_envelope(
                    &dir,
                    target_vault,
                    1,
                    required_min_ver.max(IDENTITY_ENVELOPE_VER_V2_XWING),
                )?;
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "ok": true,
                            "envelope_ver": IDENTITY_ENVELOPE_VER_V2_XWING,
                            "pqc_xwing": true,
                            "note": "Offline X-Wing v2 envelope sealed and verified locally."
                        })
                    );
                } else {
                    println!("sync: ok (offline envelope_ver=2 xwing verified)");
                }
                return Ok(());
            }
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "ok": false, "code": "ID_AIRGAP_BLOCKED", "note": "Offline AirgapLocal blocks network relay sync." })
                );
            } else {
                println!("sync: blocked under AirgapLocal (ID_AIRGAP_BLOCKED)");
            }
            Ok(())
        }
    }
}

const MAX_RELAY_URL_BYTES: usize = 256;
const MAX_RELAY_TOKEN_BYTES: usize = 4_096;
const MAX_RELAY_STATUS_RESP_BYTES: usize = 64 * 1024;

fn validate_relay_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RELAY_TOKEN_BYTES {
        return Err(ste_err(
            "Invalid relay token",
            "Bearer token must be between 1 and 4096 printable ASCII bytes",
            "Pass --token <value> or set SRX_RELAY_TOKEN",
        ));
    }
    if !trimmed.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(ste_err(
            "Invalid relay token",
            "Bearer token must contain printable non-whitespace ASCII only",
            "Remove spaces, controls, or non-ASCII characters from the token",
        ));
    }
    Ok(trimmed.to_owned())
}

fn parse_loopback_relay_url(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_RELAY_URL_BYTES
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || is_unsafe_identity_char(c))
    {
        return Err(ste_err(
            "Invalid relay URL",
            "Relay URL is empty, oversized, or contains unsafe characters",
            "Pass http://127.0.0.1:<port> or http://localhost:<port>",
        ));
    }
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return Err(ste_err(
            "Unsupported relay URL scheme",
            "srx id sync --relay only accepts loopback http:// endpoints",
            "Pass http://127.0.0.1:<port> or http://localhost:<port>",
        ));
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return Err(ste_err(
            "Invalid relay URL",
            "Relay URL must not contain path, query, fragment, or userinfo components",
            "Pass http://127.0.0.1:<port> or http://localhost:<port>",
        ));
    }
    let Some((host, port_str)) = rest.rsplit_once(':') else {
        return Err(ste_err(
            "Relay port missing",
            "Loopback relay URL requires an explicit port number",
            "Pass http://127.0.0.1:<port> or http://localhost:<port>",
        ));
    };
    if host != "127.0.0.1" && host != "localhost" && host != "[::1]" {
        return Err(ste_err(
            "Non-loopback relay refused",
            "Plain HTTP relay URLs are restricted to loopback addresses",
            "Use 127.0.0.1, localhost, or [::1]",
        ));
    }
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ste_err(
            "Invalid relay port",
            "Port must be canonical ASCII digits between 1 and 65535",
            "Pass a valid TCP port",
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        ste_err(
            "Invalid relay port",
            "Port must be an integer between 1 and 65535",
            "Pass a valid TCP port",
        )
    })?;
    if port == 0 {
        return Err(ste_err(
            "Invalid relay port",
            "Port must be between 1 and 65535",
            "Pass a valid TCP port",
        ));
    }
    Ok((host.to_owned(), port))
}

fn sanitize_relay_status_line(raw: &str) -> String {
    raw.chars()
        .filter(|&c| !c.is_control() && !is_unsafe_identity_char(c))
        .take(128)
        .collect()
}

fn fetch_relay_mailbox_status(
    host: &str,
    port: u16,
    token: &str,
) -> Result<serde_json::Value, String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let clean_token = validate_relay_token(token)?;
    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let addrs: Vec<SocketAddr> = (connect_host, port)
        .to_socket_addrs()
        .map_err(|e| {
            ste_err(
                "Relay lookup failed",
                &e.to_string(),
                "Check the loopback relay host and port",
            )
        })?
        .collect();
    if addrs.is_empty() {
        return Err(ste_err(
            "Relay lookup failed",
            "Loopback address resolved to no sockets",
            "Use http://127.0.0.1:<port>",
        ));
    }
    if addrs.iter().any(|addr| !addr.ip().is_loopback()) {
        return Err(ste_err(
            "Non-loopback relay refused",
            "Relay hostname resolved to a non-loopback address",
            "Use http://127.0.0.1:<port> or http://[::1]:<port>",
        ));
    }
    let timeout = Duration::from_secs(10);
    let mut connected: Option<TcpStream> = None;
    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = connected.ok_or_else(|| {
        let detail = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no loopback endpoint accepted connection".to_owned());
        ste_err(
            "Relay connection failed",
            &detail,
            "Verify srx-relay gateway is running",
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let req = format!(
        "GET /api/v1/identity/mailbox/status HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {clean_token}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        ste_err(
            "Relay write failed",
            &e.to_string(),
            "Retry after checking the relay process",
        )
    })?;
    let mut buf = Vec::new();
    stream
        .take((MAX_RELAY_STATUS_RESP_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            ste_err(
                "Relay read failed",
                &e.to_string(),
                "Retry after checking the relay process",
            )
        })?;
    if buf.len() > MAX_RELAY_STATUS_RESP_BYTES {
        return Err(ste_err(
            "Relay response too large",
            "Relay response exceeds 64 KiB cap",
            "Verify the URL points to srx-relay gateway",
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        ste_err(
            "Invalid relay response",
            "Response was not valid UTF-8",
            "Verify the URL points to srx-relay gateway",
        )
    })?;
    let (head, body) = text.split_once("\r\n\r\n").ok_or_else(|| {
        ste_err(
            "Invalid relay response",
            "Missing HTTP header delimiter",
            "Verify the URL points to srx-relay gateway",
        )
    })?;
    let status_line = head.lines().next().unwrap_or("unknown status");
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if (version != "HTTP/1.1" && version != "HTTP/1.0") || code != "200" {
        let safe_status = sanitize_relay_status_line(status_line);
        return Err(ste_err(
            "Relay status request rejected",
            &safe_status,
            "Check the Bearer token and relay gateway logs",
        ));
    }
    let val: serde_json::Value = serde_json::from_str(body).map_err(|e| {
        ste_err(
            "Invalid relay JSON",
            &e.to_string(),
            "Verify the URL points to srx-relay gateway",
        )
    })?;
    if !val.is_object() {
        return Err(ste_err(
            "Invalid relay JSON",
            "Expected a JSON object from mailbox status endpoint",
            "Verify the URL points to srx-relay gateway",
        ));
    }
    Ok(val)
}

const MAILBOX_PAD_SMALL_BYTES: usize = 4_096;
const MAILBOX_PAD_LARGE_BYTES: usize = 65_536;

fn fill_random_16() -> Result<[u8; 16], String> {
    let mut out = [0u8; 16];
    getrandom::fill(&mut out).map_err(|e| {
        ste_err(
            "CSPRNG failure",
            &e.to_string(),
            "Retry after verifying host entropy",
        )
    })?;
    if out == [0u8; 16] {
        out[0] = 1;
    }
    Ok(out)
}

fn pad_mailbox_ciphertext_bucket(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.is_empty() {
        return Err(ste_err(
            "Empty mailbox payload",
            "Encrypted vault envelope must not be empty",
            "Retry sealing the envelope before upload",
        ));
    }
    let total = raw.len().checked_add(4).ok_or_else(|| {
        ste_err(
            "Mailbox payload too large",
            "Payload length overflowed usize",
            "Reduce vault snapshot size before sync",
        )
    })?;
    let bucket = if total <= MAILBOX_PAD_SMALL_BYTES {
        MAILBOX_PAD_SMALL_BYTES
    } else if total <= MAILBOX_PAD_LARGE_BYTES {
        MAILBOX_PAD_LARGE_BYTES
    } else {
        return Err(ste_err(
            "Mailbox payload too large",
            "Envelope exceeds the 64 KiB BlindMailbox bucket",
            "Compact vault state before relay deposit",
        ));
    };
    let mut padded = vec![0u8; bucket];
    padded[..4].copy_from_slice(&(raw.len() as u32).to_le_bytes());
    padded[4..4 + raw.len()].copy_from_slice(raw);
    Ok(padded)
}

fn post_relay_mailbox_deposit(
    host: &str,
    port: u16,
    token: &str,
    envelope_id: &[u8; 16],
    recipient_node_id: &[u8; 32],
    sender_node_id: &[u8; 32],
    padded_ciphertext: &[u8],
) -> Result<serde_json::Value, String> {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let clean_token = validate_relay_token(token)?;
    let connect_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let addrs: Vec<SocketAddr> = (connect_host, port)
        .to_socket_addrs()
        .map_err(|e| {
            ste_err(
                "Relay lookup failed",
                &e.to_string(),
                "Check the loopback relay host and port",
            )
        })?
        .collect();
    if addrs.is_empty() || addrs.iter().any(|addr| !addr.ip().is_loopback()) {
        return Err(ste_err(
            "Non-loopback relay refused",
            "Relay hostname must resolve to loopback addresses only",
            "Use http://127.0.0.1:<port> or http://[::1]:<port>",
        ));
    }
    let timeout = Duration::from_secs(10);
    let mut connected: Option<TcpStream> = None;
    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                connected = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut stream = connected.ok_or_else(|| {
        let detail = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no loopback endpoint accepted connection".to_owned());
        ste_err(
            "Relay connection failed",
            &detail,
            "Verify srx-relay gateway is running",
        )
    })?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let body = serde_json::json!({
        "envelope_id_hex": encode_hex(envelope_id),
        "recipient_node_id_hex": encode_hex(recipient_node_id),
        "sender_node_id_hex": encode_hex(sender_node_id),
        "ttl_secs": 300,
        "ciphertext_hex": encode_hex(padded_ciphertext),
    })
    .to_string();
    let req = format!(
        "POST /api/v1/identity/mailbox/deposit HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {clean_token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).map_err(|e| {
        ste_err(
            "Relay write failed",
            &e.to_string(),
            "Retry after checking the relay process",
        )
    })?;
    let mut buf = Vec::new();
    stream
        .take((MAX_RELAY_STATUS_RESP_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| {
            ste_err(
                "Relay read failed",
                &e.to_string(),
                "Retry after checking the relay process",
            )
        })?;
    if buf.len() > MAX_RELAY_STATUS_RESP_BYTES {
        return Err(ste_err(
            "Relay response too large",
            "Relay deposit response exceeds 64 KiB cap",
            "Verify the URL points to srx-relay gateway",
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        ste_err(
            "Invalid relay response",
            "Response was not valid UTF-8",
            "Verify the URL points to srx-relay gateway",
        )
    })?;
    let (head, resp_body) = text.split_once("\r\n\r\n").ok_or_else(|| {
        ste_err(
            "Invalid relay response",
            "Missing HTTP header delimiter",
            "Verify the URL points to srx-relay gateway",
        )
    })?;
    let status_line = head.lines().next().unwrap_or("unknown status");
    let mut parts = status_line.split_ascii_whitespace();
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if (version != "HTTP/1.1" && version != "HTTP/1.0") || code != "200" {
        let safe_status = sanitize_relay_status_line(status_line);
        return Err(ste_err(
            "Relay deposit rejected",
            &safe_status,
            "Check the Bearer token, envelope padding, and relay gateway logs",
        ));
    }
    let val: serde_json::Value = serde_json::from_str(resp_body).map_err(|e| {
        ste_err(
            "Invalid relay JSON",
            &e.to_string(),
            "Verify the URL points to srx-relay gateway",
        )
    })?;
    if !val.is_object() {
        return Err(ste_err(
            "Invalid relay JSON",
            "Expected a JSON object from mailbox deposit endpoint",
            "Verify the URL points to srx-relay gateway",
        ));
    }
    Ok(val)
}

fn emit_envelope_downgrade_rejected(json: bool, required_min_ver: u16) -> Result<(), String> {
    let code = IdentityFailureCode::EnvelopeDowngradeRejected.as_code();
    if json {
        println!(
            "{}",
            serde_json::json!({
                "ok": false,
                "code": code,
                "required_min_envelope_ver": required_min_ver,
            })
        );
    } else {
        println!("sync: blocked ({code})");
    }
    Err(ste_err(
        "Envelope downgrade rejected",
        &format!("Stored policy requires envelope_ver >= {required_min_ver}"),
        "Re-run srx id sync with --pqc using an identity-pqc build",
    ))
}

fn require_pqc_xwing_available() -> Result<(), String> {
    if cfg!(feature = "identity-pqc") && srx_sandbox_sys::pqc::is_pqc_archive_linked() {
        return Ok(());
    }
    Err(ste_err(
        "X-Wing PQC unavailable",
        "envelope_ver = 2 requires srx built with --features identity-pqc and linked libsrx_pqc_sys.a",
        "Rebuild with --features identity-pqc and SRX_PQC_SYS_LIB_DIR=<dir>",
    ))
}

struct SealedXWingEnvelope {
    bytes: Vec<u8>,
    sender_id: [u8; 32],
    recipient_id: [u8; 32],
}

#[cfg(feature = "identity-pqc")]
fn seal_and_verify_xwing_v2_envelope(
    dir: &Path,
    vault_id: VaultId,
    vault_epoch: u64,
    required_min_ver: u16,
) -> Result<SealedXWingEnvelope, String> {
    let db_path = identity_db(dir);
    let _ = ensure_identity_db_safe(&db_path)?;
    let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
    let root = store.root().map_err(|e| e.to_string())?.ok_or_else(|| {
        ste_err(
            "No local identity found",
            "srx-identity.db has no root record",
            "Run srx id init before syncing",
        )
    })?;
    let admin_sk = load_or_create_admin_key(dir)?;
    let node_id = admin_sk.verifying_key().to_bytes();
    let seed = Zeroizing::new(fill_random_32()?);
    let kp = srx_collab::derive_recovery_xwing_keypair(&seed).map_err(|e| {
        ste_err(
            "X-Wing key derivation failed",
            &e.to_string(),
            "Verify SRX_PQC_SYS_LIB_DIR points to a valid libsrx_pqc_sys.a",
        )
    })?;
    let issued_entry_hash = store
        .list_id_log()
        .map_err(|e| e.to_string())?
        .first()
        .map(|entry| entry.entry_hash)
        .unwrap_or_else(|| *blake3::hash(&root.genesis_pk).as_bytes());
    let cert = srx_proto::DeviceCert {
        srx_id: root.srx_id,
        node_id,
        device_label: "srx-cli".to_owned(),
        surface_kind: SurfaceKind::Cli,
        vault_mask: srx_proto::VAULT_MASK_ALL_V030,
        role: SignerRole::DeviceAdmin,
        issued_entry_hash,
    };
    let payload = serde_json::json!({
        "srx_id": format_srx_id(&root.srx_id),
        "vault_id": vault_id as u8,
        "vault_epoch": vault_epoch,
        "envelope_ver": IDENTITY_ENVELOPE_VER_V2_XWING,
        "ts_ns": now_ns(),
    })
    .to_string();
    let env = srx_collab::seal_vault_snapshot_v2_xwing(
        root.srx_id,
        vault_id,
        vault_epoch,
        &cert,
        &admin_sk,
        &[(node_id, kp.public_key_bytes())],
        payload.as_bytes(),
    )
    .map_err(|e| {
        ste_err(
            "X-Wing envelope sealing failed",
            &e.to_string(),
            "Verify libsrx_pqc_sys.a linkage and retry",
        )
    })?;
    let opened = srx_collab::open_vault_snapshot_v2_xwing(
        &env,
        &cert,
        node_id,
        &kp,
        vault_epoch,
        required_min_ver,
    )
    .map_err(|e| {
        ste_err(
            "X-Wing envelope verification failed",
            &e.to_string(),
            "Do not downgrade min_envelope_ver; verify PQC archive integrity",
        )
    })?;
    if opened != payload.as_bytes() {
        return Err(ste_err(
            "X-Wing roundtrip mismatch",
            "Decrypted snapshot did not match sealed plaintext",
            "Abort sync and inspect local PQC archive build",
        ));
    }
    let bytes = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
    Ok(SealedXWingEnvelope {
        bytes,
        sender_id: node_id,
        recipient_id: node_id,
    })
}

#[cfg(not(feature = "identity-pqc"))]
fn seal_and_verify_xwing_v2_envelope(
    _dir: &Path,
    _vault_id: VaultId,
    _vault_epoch: u64,
    _required_min_ver: u16,
) -> Result<SealedXWingEnvelope, String> {
    Err(ste_err(
        "X-Wing PQC unavailable",
        "srx was built without --features identity-pqc",
        "Rebuild with --features identity-pqc and SRX_PQC_SYS_LIB_DIR=<dir>",
    ))
}

fn add_device(
    state_dir: &Path,
    label: &str,
    surface_kind: SurfaceKind,
    node_id: [u8; 32],
    json: bool,
) -> Result<(), String> {
    validate_id_state_dir(state_dir)?;
    let clean_label = validate_label(label)?;
    let db_path = identity_db(state_dir);
    let _ = ensure_identity_db_safe(&db_path)?;
    let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
    let entries = store.list_id_log().map_err(|e| e.to_string())?;
    let dag = merge_id_log_dag(&entries).map_err(|e| e.to_string())?;
    let admin_sk = load_or_create_admin_key(state_dir)?;
    let vault_mask = if surface_kind == SurfaceKind::TvKiosk {
        VAULT_MASK_DISPLAY
    } else {
        VAULT_MASK_ALL_V020
    };
    let payload = DeviceAddPayload {
        node_id_hex: encode_hex(&node_id),
        device_label: clean_label,
        surface_kind,
        vault_mask,
        role: SignerRole::Operational,
    };
    let entry = sign_id_log_entry(
        &admin_sk,
        dag.head_hashes,
        IdLogKind::DeviceAdd,
        SignerRole::DeviceAdmin,
        serde_json::to_string(&payload).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    store.append_id_log(&entry).map_err(|e| e.to_string())?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "entry_hash": encode_hex(&entry.entry_hash),
                "node_id": payload.node_id_hex,
                "label": payload.device_label,
                "surface": format!("{:?}", surface_kind),
                "vault_mask": vault_mask,
                "read_only": surface_kind == SurfaceKind::TvKiosk,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "added device {} ({:?}, vault_mask={})",
            payload.device_label, surface_kind, vault_mask
        );
    }
    Ok(())
}

fn revoke_device(
    state_dir: &Path,
    node_id: [u8; 32],
    reason: Option<String>,
    json: bool,
) -> Result<(), String> {
    validate_id_state_dir(state_dir)?;
    let clean_reason = validate_reason(reason)?;
    let db_path = identity_db(state_dir);
    let _ = ensure_identity_db_safe(&db_path)?;
    let store = IdentityStore::open(&db_path).map_err(|e| e.to_string())?;
    let entries = store.list_id_log().map_err(|e| e.to_string())?;
    let dag = merge_id_log_dag(&entries).map_err(|e| e.to_string())?;
    let admin_sk = load_or_create_admin_key(state_dir)?;
    let payload = DeviceRevokePayload {
        node_id_hex: encode_hex(&node_id),
        reason: clean_reason,
    };
    let entry = sign_id_log_entry(
        &admin_sk,
        dag.head_hashes,
        IdLogKind::DeviceRevoke,
        SignerRole::DeviceAdmin,
        serde_json::to_string(&payload).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    store.append_id_log(&entry).map_err(|e| e.to_string())?;
    let ts = now_ns();
    let mut rotated = Vec::new();
    for v in [VaultId::AppearanceWallboard, VaultId::Workspace] {
        let prev = store
            .vault_epoch(v)
            .map_err(|e| e.to_string())?
            .map_or(0, |r| r.current_epoch);
        let next = prev.saturating_add(1);
        store
            .rotate_vault_epoch(v, next, 1, entry.entry_hash, ts, &[])
            .map_err(|e| e.to_string())?;
        rotated.push((v as u8, next));
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "revoked_node_id": payload.node_id_hex,
                "entry_hash": encode_hex(&entry.entry_hash),
                "rotated_epochs": rotated,
            }))
            .map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "revoked {} (rotated {} vaults)",
            payload.node_id_hex,
            rotated.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn serve_one_raw_response(raw_response: Vec<u8>) -> (u16, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0")
            .unwrap_or_else(|e| panic!("bind mock relay failed: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local_addr failed: {e}"))
            .port();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut req_buf = [0u8; 4096];
                let _ = stream.read(&mut req_buf);
                let _ = stream.write_all(&raw_response);
            }
        });
        (port, handle)
    }

    #[test]
    fn parse_loopback_relay_url_enforces_strict_loopback_and_port() {
        assert_eq!(
            parse_loopback_relay_url("http://127.0.0.1:8080").ok(),
            Some(("127.0.0.1".to_owned(), 8080))
        );
        assert_eq!(
            parse_loopback_relay_url("http://localhost:9001").ok(),
            Some(("localhost".to_owned(), 9001))
        );
        assert_eq!(
            parse_loopback_relay_url("http://[::1]:7070").ok(),
            Some(("[::1]".to_owned(), 7070))
        );
        let too_long = format!("http://127.0.0.1:{}", "1".repeat(MAX_RELAY_URL_BYTES));
        for bad in [
            "http://127.0.0.1:+8080",
            "http://127.0.0.1:08080",
            "http://127.0.0.1:0",
            "http://127.0.0.1: 8080",
            "http://10.0.0.1:8080",
            "http://127.0.0.1:8080/status",
            "http://127.0.0.1:8080?x=1",
            "http://user@127.0.0.1:8080",
            too_long.as_str(),
        ] {
            assert!(
                parse_loopback_relay_url(bad).is_err(),
                "expected invalid relay URL to be rejected: {bad}"
            );
        }
    }

    #[test]
    fn validate_relay_token_rejects_whitespace_controls_non_ascii_and_oversize() {
        assert_eq!(
            validate_relay_token("tok_abc-123").ok(),
            Some("tok_abc-123".to_owned())
        );
        let oversized = "a".repeat(MAX_RELAY_TOKEN_BYTES + 1);
        for bad in [
            "",
            "   ",
            "tok with space",
            "tok\r\nX-Injected: 1",
            "tok\u{00e9}",
            oversized.as_str(),
        ] {
            assert!(
                validate_relay_token(bad).is_err(),
                "expected invalid relay token to be rejected"
            );
        }
    }

    #[test]
    fn fetch_relay_mailbox_status_validates_status_size_json_and_sanitizes_errors() {
        // Reject HTTP/1.1 2000 Evil
        let (port, h) =
            serve_one_raw_response(b"HTTP/1.1 2000 Evil\r\nContent-Length: 2\r\n\r\n{}".to_vec());
        assert!(fetch_relay_mailbox_status("127.0.0.1", port, "tok-test").is_err());
        let _ = h.join();

        // Reject oversized >64 KiB response
        let big = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
            MAX_RELAY_STATUS_RESP_BYTES + 10,
            "a".repeat(MAX_RELAY_STATUS_RESP_BYTES + 10)
        );
        let (port, h) = serve_one_raw_response(big.into_bytes());
        let err = fetch_relay_mailbox_status("127.0.0.1", port, "tok-test")
            .err()
            .unwrap_or_default();
        assert!(err.contains("64 KiB"), "unexpected error: {err}");
        let _ = h.join();

        // Reject non-object JSON
        let (port, h) =
            serve_one_raw_response(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n[1,2,3]".to_vec());
        assert!(fetch_relay_mailbox_status("127.0.0.1", port, "tok-test").is_err());
        let _ = h.join();

        // Strip ANSI controls from non-200 status line
        let (port, h) = serve_one_raw_response(
            b"HTTP/1.1 403 \x1b[31mDenied\x07\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        );
        let err = fetch_relay_mailbox_status("127.0.0.1", port, "tok-test")
            .err()
            .unwrap_or_default();
        assert!(
            !err.contains('\x1b') && !err.contains('\x07'),
            "unstripped control: {err:?}"
        );
        let _ = h.join();
    }

    #[test]
    fn load_approval_receipt_file_rejects_bad_paths_oversized_and_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-id-receipt-test-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;

        // Empty, traversal, and BiDi/control paths rejected.
        assert!(load_approval_receipt_file(Path::new("")).is_err());
        assert!(load_approval_receipt_file(Path::new("../receipt.json")).is_err());
        assert!(load_approval_receipt_file(Path::new("bad\u{202e}receipt.json")).is_err());
        assert!(load_approval_receipt_file(Path::new("bad\nreceipt.json")).is_err());

        // Oversized (>16 KiB) rejected.
        let big = dir.join("big.json");
        fs::write(&big, vec![b' '; MAX_RECEIPT_FILE_BYTES + 1])?;
        assert!(load_approval_receipt_file(&big).is_err());

        // Symlink rejected on unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.join("real.json");
            fs::write(&real, b"{}")?;
            let link = dir.join("link.json");
            symlink(&real, &link)?;
            assert!(load_approval_receipt_file(&link).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn validate_rotation_providers_rejects_oversize_whitespace_ansi_bidi_and_tags() {
        assert!(validate_rotation_providers(&["openai".to_owned(), "gemini".to_owned()]).is_ok());
        let too_many: Vec<String> = (0..33).map(|i| format!("p{i}")).collect();
        assert!(validate_rotation_providers(&too_many).is_err());
        for bad in [
            "",
            "open ai",
            "bad\x1b[31m",
            "bad\u{202E}name",
            "bad\u{E0061}tag",
        ] {
            assert!(
                validate_rotation_providers(&[bad.to_owned()]).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
