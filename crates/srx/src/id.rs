//! `srx id` CLI subcommands for local `SrxId`, devices, TV link, Recovery Kit, and vault sync.
//!
//! Uses 3-part ASD-STE100 error messages (`What happened`, `Why`, `Fix`).

use clap::Subcommand;
use ed25519_dalek::SigningKey;
use srx_collab::{
    DeviceAddPayload, DeviceRevokePayload, RECOVERY_KIT_PREFIX, decode_recovery_kit,
    derive_recovery_x25519_keypair, derive_root_ed25519_seed, derive_srx_id, encode_recovery_kit,
    format_srx_id, merge_id_log_dag, sign_bind_intent, sign_id_log_entry, verify_bind_intent,
};
#[cfg(unix)]
use srx_proto::CMD_PING;
use srx_proto::{
    CMD_ID_DEVICE_ADD, CMD_ID_DEVICE_LIST, CMD_ID_DEVICE_REVOKE, CMD_ID_INIT, CMD_ID_LINK_TV,
    CMD_ID_RECOVERY_EXPORT, CMD_ID_STATUS, CMD_ID_UNLINK, CMD_ID_VAULT_SYNC, IdDeviceAddReq,
    IdDeviceAddResp, IdDeviceListResp, IdDeviceRevokeReq, IdDeviceRevokeResp, IdInitReq,
    IdInitResp, IdLinkTvReq, IdLinkTvResp, IdLogKind, IdRecoveryExportResp, IdStatusResp,
    IdUnlinkResp, IdVaultSyncReq, IdVaultSyncResp, SignerRole, SocketPlane, SurfaceKind,
    VAULT_MASK_ALL_V020, VAULT_MASK_DISPLAY, VaultId,
};
use srx_store::{IdentityRootRow, IdentityStore};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

const MAX_DEVICE_LABEL_BYTES: usize = 128;
const MAX_REVOKE_REASON_BYTES: usize = 256;

fn is_unsafe_identity_char(c: char) -> bool {
    crate::audit::is_unsafe_path_char(c)
        || matches!(c, '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E007F}')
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
    /// Check or trigger encrypted vault sync status.
    Sync {
        #[arg(long)]
        vault: Option<u8>,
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
    if out == [0u8; 32] {
        return Err(ste_err(
            "Invalid node ID",
            "An all-zero node ID is not a valid Ed25519 device key",
            "Pass a non-zero 64-character hex --node-id value",
        ));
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
    let mut dir_builder = fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder.create(state_dir).map_err(|e| {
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
            let clean_label = validate_label(&label)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let req = IdInitReq {
                    device_label: clean_label,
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
            init_from_seed(&dir, &clean_label, &master_seed, json, true)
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
                let clean_label = validate_label(&label)?;
                let surface_kind = parse_surface(&surface)?;
                let node_bytes = decode_hex_32(&node_id)?;
                validate_id_state_dir(&dir)?;
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let req = IdDeviceAddReq {
                        node_id_hex: encode_hex(&node_bytes),
                        device_label: clean_label,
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
                add_device(&dir, &clean_label, surface_kind, node_bytes, json)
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
                let clean_reason = validate_reason(reason)?;
                let node_bytes = decode_hex_32(&node_id)?;
                validate_id_state_dir(&dir)?;
                if should_use_daemon(&dir, via_daemon, offline)? {
                    let req = IdDeviceRevokeReq {
                        node_id_hex: encode_hex(&node_bytes),
                        reason: clean_reason,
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
                revoke_device(&dir, node_bytes, clean_reason, json)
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
            let clean_label = validate_label(&label)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let req = IdLinkTvReq {
                    pairing_code: trimmed.to_owned(),
                    device_label: clean_label.clone(),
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
            add_device(&dir, &clean_label, SurfaceKind::TvKiosk, tv_node, json)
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
        },
        IdAction::Sync {
            vault,
            state_dir,
            via_daemon,
            offline,
            json,
        } => {
            if let Some(v) = vault
                && v > 1
            {
                return Err(ste_err(
                    "Unsupported vault ID",
                    "Only Vault 0 and Vault 1 exist in v0.2.0",
                    "Pass --vault 0 or --vault 1",
                ));
            }
            let dir = state_dir.unwrap_or(default_dir);
            validate_id_state_dir(&dir)?;
            if should_use_daemon(&dir, via_daemon, offline)? {
                let vault_id = vault.and_then(VaultId::from_wire);
                let req = IdVaultSyncReq {
                    vault_id,
                    actor_surface: Some(SurfaceKind::Cli),
                    write_intent: false,
                };
                let resp: IdVaultSyncResp =
                    crate::client::rpc_call(&dir, SocketPlane::Client, CMD_ID_VAULT_SYNC, &req)
                        .map_err(map_daemon_err)?;
                if json {
                    if resp.ok {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": true,
                                "synced_vaults": resp.synced_vaults,
                            }))
                            .map_err(|e| e.to_string())?
                        );
                    } else {
                        let code = resp
                            .failure_code
                            .map_or("ID_AIRGAP_BLOCKED", |c| c.as_code());
                        println!("{}", serde_json::json!({ "ok": false, "code": code }));
                    }
                } else if resp.ok {
                    println!("sync: ok ({} vaults)", resp.synced_vaults.len());
                } else {
                    let code = resp
                        .failure_code
                        .map_or("ID_AIRGAP_BLOCKED", |c| c.as_code());
                    println!("sync: blocked ({code})");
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
mod id_cli_tests {
    use super::*;

    #[test]
    fn decode_hex_32_rejects_all_zero_and_accepts_valid_node_id() {
        assert!(decode_hex_32(&"0".repeat(64)).is_err());
        let valid = "1".repeat(64);
        let decoded = decode_hex_32(&valid);
        assert_eq!(decoded.ok(), Some([0x11u8; 32]));
    }

    #[test]
    fn validate_label_and_reason_reject_invisible_and_tag_chars() {
        assert!(validate_label("Host\u{E0001}").is_err());
        assert!(validate_label("Host\u{200B}").is_err());
        assert!(validate_reason(Some("lost\u{202E}key".to_owned())).is_err());
        assert_eq!(
            validate_label("  Workstation  ").ok().as_deref(),
            Some("Workstation")
        );
    }
}
