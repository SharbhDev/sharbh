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
use srx_proto::{
    IdLogKind, SignerRole, SurfaceKind, VAULT_MASK_ALL_V020, VAULT_MASK_DISPLAY, VaultId,
};
use srx_store::{IdentityRootRow, IdentityStore};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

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
        json: bool,
    },
    /// Show local SrxId status, device count, and vault epochs.
    Status {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Detach the host from the local SrxId without deleting kernel or audit databases.
    Unlink {
        #[arg(long)]
        state_dir: Option<PathBuf>,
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
    let dir_meta = fs::symlink_metadata(state_dir).map_err(|e| {
        ste_err(
            "Cannot inspect state directory",
            &format!("Metadata lookup failed with {e}"),
            "Pass a valid --state-dir path",
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(ste_err(
            "Invalid state directory",
            "The state directory must be a non-symlink directory",
            "Pass a non-symlink --state-dir path",
        ));
    }

    let path = admin_seed_path(state_dir);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(ste_err(
                    "Cannot read admin key",
                    "The admin seed path must be a regular non-symlink file",
                    "Remove the invalid file and run srx id init again",
                ));
            }
            let bytes = Zeroizing::new(
                srx_sys::read_regular_file_capped(&path, 32, "identity admin seed").map_err(
                    |e| {
                        ste_err(
                            "Cannot read admin key",
                            &format!("Read failed with {e}"),
                            "Check file permissions on state directory",
                        )
                    },
                )?,
            );
            if bytes.len() != 32 {
                return Err(ste_err(
                    "Admin key corrupt",
                    "The stored seed length is not 32 bytes",
                    "Run srx id unlink and initialize a new SrxId",
                ));
            }
            let mut arr = Zeroizing::new([0u8; 32]);
            arr.copy_from_slice(&bytes);
            return Ok(SigningKey::from_bytes(&arr));
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(ste_err(
                "Cannot inspect admin key",
                &format!("Metadata lookup failed with {err}"),
                "Check file permissions on state directory",
            ));
        }
    }

    let seed = fill_random_32()?;
    let mut file = srx_sys::open_new_private_file(&path, "identity admin seed").map_err(|e| {
        ste_err(
            "Cannot write admin key",
            &format!("File create failed with {e}"),
            "Verify write permission inside state directory",
        )
    })?;
    file.write_all(&seed[..]).map_err(|e| {
        ste_err(
            "Cannot write admin key",
            &format!("Write failed with {e}"),
            "Free disk space and retry",
        )
    })?;
    file.sync_all().map_err(|e| {
        ste_err(
            "Cannot sync admin key",
            &format!("Disk sync failed with {e}"),
            "Verify disk health and retry",
        )
    })?;
    Ok(SigningKey::from_bytes(&seed))
}

fn init_from_seed(
    state_dir: &Path,
    label: &str,
    master_seed: &[u8; 32],
    json: bool,
    emit_kit: bool,
) -> Result<(), String> {
    fs::create_dir_all(state_dir).map_err(|e| {
        ste_err(
            "Cannot create state directory",
            &format!("Directory create failed with {e}"),
            "Pass a writable --state-dir path",
        )
    })?;
    let store = IdentityStore::open(&identity_db(state_dir)).map_err(|e| e.to_string())?;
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
            device_label: label.trim().to_owned(),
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

/// Dispatches `srx id <subcommand>` using local `srx-identity.db` state.
pub fn cmd_id(action: IdAction, default_dir: PathBuf) -> Result<(), String> {
    match action {
        IdAction::Init {
            label,
            state_dir,
            json,
        } => {
            let dir = state_dir.unwrap_or(default_dir);
            let master_seed = fill_random_32()?;
            init_from_seed(&dir, &label, &master_seed, json, true)
        }
        IdAction::Status { state_dir, json } => {
            let dir = state_dir.unwrap_or(default_dir);
            let db_path = identity_db(&dir);
            if !db_path.is_file() {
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
        IdAction::Unlink { state_dir, json } => {
            let dir = state_dir.unwrap_or(default_dir);
            let db_path = identity_db(&dir);
            let had_db = db_path.is_file();
            IdentityStore::clear_unlink(&db_path).map_err(|e| e.to_string())?;
            if json {
                println!("{}", serde_json::json!({ "unlinked": had_db }));
            } else {
                println!("unlinked: {had_db}");
            }
            Ok(())
        }
        IdAction::Device { action } => match action {
            IdDeviceAction::List { state_dir, json } => {
                let dir = state_dir.unwrap_or(default_dir);
                let db_path = identity_db(&dir);
                let devices: Vec<serde_json::Value> = if db_path.is_file() {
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
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                let surface_kind = parse_surface(&surface)?;
                let node_bytes = decode_hex_32(&node_id)?;
                add_device(&dir, &label, surface_kind, node_bytes, json)
            }
            IdDeviceAction::Revoke {
                node_id,
                reason,
                state_dir,
                json,
            } => {
                let dir = state_dir.unwrap_or(default_dir);
                let node_bytes = decode_hex_32(&node_id)?;
                revoke_device(&dir, node_bytes, reason, json)
            }
        },
        IdAction::LinkTv {
            code,
            label,
            state_dir,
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
            let tv_node = *blake3::hash(trimmed.as_bytes()).as_bytes();
            add_device(&dir, &label, SurfaceKind::TvKiosk, tv_node, json)
        }
        IdAction::Recovery { action } => match action {
            IdRecoveryAction::Export { state_dir, json } => {
                let dir = state_dir.unwrap_or(default_dir);
                let store = IdentityStore::open(&identity_db(&dir)).map_err(|e| e.to_string())?;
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
            let db_path = identity_db(&dir);
            if !db_path.is_file() {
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
    let store = IdentityStore::open(&identity_db(state_dir)).map_err(|e| e.to_string())?;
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
        device_label: label.trim().to_owned(),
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
    let store = IdentityStore::open(&identity_db(state_dir)).map_err(|e| e.to_string())?;
    let entries = store.list_id_log().map_err(|e| e.to_string())?;
    let dag = merge_id_log_dag(&entries).map_err(|e| e.to_string())?;
    let admin_sk = load_or_create_admin_key(state_dir)?;
    let payload = DeviceRevokePayload {
        node_id_hex: encode_hex(&node_id),
        reason,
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

    #[test]
    fn load_or_create_admin_key_roundtrips_and_rejects_oversize_and_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-id-admin-seed-test-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let first =
            load_or_create_admin_key(&dir).unwrap_or_else(|e| panic!("create admin key: {e}"));
        let second =
            load_or_create_admin_key(&dir).unwrap_or_else(|e| panic!("reload admin key: {e}"));
        assert_eq!(first.verifying_key(), second.verifying_key());

        let seed_path = admin_seed_path(&dir);
        fs::write(&seed_path, [0xABu8; 64]).unwrap_or_else(|e| panic!("write oversize: {e}"));
        assert!(load_or_create_admin_key(&dir).is_err());

        #[cfg(unix)]
        {
            let outside = dir.join("outside.seed");
            fs::write(&outside, [0x42u8; 32]).unwrap_or_else(|e| panic!("write outside: {e}"));
            let _ = fs::remove_file(&seed_path);
            std::os::unix::fs::symlink(&outside, &seed_path)
                .unwrap_or_else(|e| panic!("symlink seed: {e}"));
            assert!(load_or_create_admin_key(&dir).is_err());

            let link_dir = std::env::temp_dir().join(format!(
                "srx-id-admin-seed-link-{}-{nanos}",
                std::process::id()
            ));
            let _ = fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&dir, &link_dir)
                .unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(load_or_create_admin_key(&link_dir).is_err());
            let _ = fs::remove_file(&link_dir);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
