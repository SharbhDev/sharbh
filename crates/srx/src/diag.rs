//! Strict-allowlist air-gap diagnostic bundle generator (`srx diag bundle`).

use crate::audit::{
    baseline_policy_bundle_sha256, check_optional_state_dir, is_unsafe_path_char,
    probe_advisory_db_sha256, validate_state_dir,
};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use srx_kernel::{ConfigResolver, DefaultConfigResolver, FsMdmPolicyLoader, MdmPolicyLoader};
use srx_policy::sha256_hex_lower;
use srx_proto::{AutonomyMode, EgressTier, SandboxTier};
use srx_sandbox::{EgressEnforcement, run_doctor_probes};
use srx_store::{AuditStore, AuditTable};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

/// Current schema version for [`DiagBundleV1`].
pub const DIAG_BUNDLE_SCHEMA_VERSION: u32 = 1;

/// Subcommands under `srx diag`.
#[derive(Debug, Subcommand)]
pub enum DiagAction {
    /// Emit a strict-allowlist diagnostic bundle without paths, prompts, or secrets.
    Bundle {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        inspect: bool,
        /// Query the live srxd daemon over IPC instead of reading files directly.
        #[arg(long)]
        via_daemon: bool,
    },
}

/// Strict-allowlist diagnostic payload safe for operator review before air-gap transfer.
///
/// Contains only version strings, fixed platform/backend identifiers, enum values, booleans,
/// numeric counters, and SHA-256 hex digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagBundleV1 {
    pub schema_version: u32,
    pub srx_version: String,
    pub os: String,
    pub arch: String,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub org_mdm_active: bool,
    pub org_mdm_sha256: Option<String>,
    pub policy_bundle_sha256: String,
    pub advisory_db_sha256: Option<String>,
    pub audit_db_present: bool,
    pub audit_chain_ok: bool,
    pub audit_table_counts: BTreeMap<AuditTable, u64>,
    pub audit_head_hashes: BTreeMap<AuditTable, String>,
    pub sandbox_backend: String,
    pub recommended_tier: SandboxTier,
    pub egress_enforcement: EgressEnforcement,
    pub can_enforce_airgap_alone: bool,
    pub same_uid_ptrace_isolated: bool,
    pub has_kvm: bool,
    pub landlock_abi: Option<u32>,
    pub has_bwrap: bool,
    pub has_seatbelt: bool,
    pub has_apple_container: bool,
    pub windows_job_objects: bool,
    pub cedar_schema_valid: bool,
    pub kdf_min_memory_kib: u32,
}

/// Non-secret diagnostic summary printed by `srx doctor --identity`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorIdentitySummary {
    pub active: bool,
    pub srx_id_present: bool,
    pub id_log_entries: usize,
    pub vault_0_epoch: Option<u64>,
    pub vault_1_epoch: Option<u64>,
    #[serde(default)]
    pub vault_2_epoch: Option<u64>,
    #[serde(default)]
    pub vault_3_epoch: Option<u64>,
    #[serde(default)]
    pub vault_4_epoch: Option<u64>,
    #[serde(default)]
    pub max_envelope_ver: u16,
    #[serde(default)]
    pub pqc_xwing_active: bool,
    #[serde(default)]
    pub federation_active: usize,
    #[serde(default)]
    pub federation_revoked: usize,
    #[serde(default)]
    pub profile_count: usize,
    pub revoked_devices: usize,
    pub db_mode_0600: Option<bool>,
}

fn is_extra_invisible_path_char(c: char) -> bool {
    matches!(
        c,
        '\u{034F}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{2028}'..='\u{2029}'
            | '\u{2060}'..='\u{2065}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn is_windows_reserved_filename(name: &str) -> bool {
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

fn empty_identity_doctor_summary(
    db_mode_0600: Option<bool>,
    profile_count: usize,
) -> DoctorIdentitySummary {
    DoctorIdentitySummary {
        active: false,
        srx_id_present: false,
        id_log_entries: 0,
        vault_0_epoch: None,
        vault_1_epoch: None,
        vault_2_epoch: None,
        vault_3_epoch: None,
        vault_4_epoch: None,
        max_envelope_ver: 0,
        pqc_xwing_active: false,
        federation_active: 0,
        federation_revoked: 0,
        profile_count,
        revoked_devices: 0,
        db_mode_0600,
    }
}

fn count_valid_isolated_profiles(state_dir: &Path, has_default_root: bool) -> usize {
    let mut count = usize::from(has_default_root);
    let profiles_dir = state_dir.join("profiles");
    let Ok(dir_meta) = fs::symlink_metadata(&profiles_dir) else {
        return count;
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return count;
    }
    let Ok(entries) = fs::read_dir(&profiles_dir) else {
        return count;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name != "default" && srx_store::validate_profile_slug(&name).is_ok() {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Collects secret-free Sharbh Identity health metadata for `srx doctor --identity`.
pub fn collect_identity_doctor_summary(state_dir: &Path) -> DoctorIdentitySummary {
    let Ok(dir_meta) = fs::symlink_metadata(state_dir) else {
        return empty_identity_doctor_summary(None, 0);
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return empty_identity_doctor_summary(None, 0);
    }
    let db_path = state_dir.join("srx-identity.db");
    let Ok(db_meta) = fs::symlink_metadata(&db_path) else {
        return empty_identity_doctor_summary(
            None,
            count_valid_isolated_profiles(state_dir, false),
        );
    };
    if db_meta.file_type().is_symlink() || !db_meta.file_type().is_file() {
        return empty_identity_doctor_summary(
            Some(false),
            count_valid_isolated_profiles(state_dir, false),
        );
    }
    #[cfg(unix)]
    let db_mode_0600 = {
        use std::os::unix::fs::PermissionsExt;
        Some((db_meta.permissions().mode() & 0o777) == 0o600)
    };
    #[cfg(not(unix))]
    let db_mode_0600 = None;
    let Ok(store) = srx_store::IdentityStore::open(&db_path) else {
        return empty_identity_doctor_summary(
            db_mode_0600,
            count_valid_isolated_profiles(state_dir, false),
        );
    };
    let srx_id_present = store.root().ok().flatten().is_some();
    let profile_count = count_valid_isolated_profiles(state_dir, srx_id_present);
    let Ok(entries) = store.list_id_log() else {
        return empty_identity_doctor_summary(db_mode_0600, profile_count);
    };
    let Ok(dag) = srx_kernel::collab::merge_id_log_dag(&entries) else {
        return DoctorIdentitySummary {
            active: false,
            srx_id_present,
            id_log_entries: entries.len(),
            vault_0_epoch: None,
            vault_1_epoch: None,
            vault_2_epoch: None,
            vault_3_epoch: None,
            vault_4_epoch: None,
            max_envelope_ver: 0,
            pqc_xwing_active: false,
            federation_active: 0,
            federation_revoked: 0,
            profile_count,
            revoked_devices: 0,
            db_mode_0600,
        };
    };
    let revoked_devices = dag.revoked_nodes.len();
    let mut max_envelope_ver: u16 = 0;
    let mut read_vault = |vault: srx_proto::VaultId| -> Option<u64> {
        let row = store.vault_epoch(vault).ok().flatten()?;
        max_envelope_ver = max_envelope_ver.max(row.envelope_ver);
        Some(row.current_epoch)
    };
    let vault_0_epoch = read_vault(srx_proto::VaultId::AppearanceWallboard);
    let vault_1_epoch = read_vault(srx_proto::VaultId::Workspace);
    let vault_2_epoch = read_vault(srx_proto::VaultId::SecurityPolicy);
    let vault_3_epoch = read_vault(srx_proto::VaultId::Secrets);
    let vault_4_epoch = read_vault(srx_proto::VaultId::HistoryMemory);
    let pqc_xwing_active =
        srx_id_present && max_envelope_ver >= srx_proto::IDENTITY_ENVELOPE_VER_V2_XWING;
    let bindings = store.list_federated_bindings().unwrap_or_default();
    let federation_active = bindings.iter().filter(|b| !b.revoked).count();
    let federation_revoked = bindings.iter().filter(|b| b.revoked).count();
    DoctorIdentitySummary {
        active: srx_id_present,
        srx_id_present,
        id_log_entries: entries.len(),
        vault_0_epoch,
        vault_1_epoch,
        vault_2_epoch,
        vault_3_epoch,
        vault_4_epoch,
        max_envelope_ver,
        pqc_xwing_active,
        federation_active,
        federation_revoked,
        profile_count,
        revoked_devices,
        db_mode_0600,
    }
}

pub(crate) fn validate_out_path(path: &Path) -> Result<(), String> {
    let text = path
        .to_str()
        .ok_or_else(|| "output path must be valid UTF-8".to_owned())?;
    if text.is_empty()
        || text.ends_with('/')
        || text.ends_with('\\')
        || text
            .chars()
            .any(|c| is_unsafe_path_char(c) || is_extra_invisible_path_char(c))
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(
            "output path is empty, contains control or BiDi characters, or traverses '..'"
                .to_owned(),
        );
    }
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return Err("output path must name a regular file".to_owned());
    };
    if file_name.is_empty()
        || file_name.ends_with('.')
        || file_name.ends_with(' ')
        || is_windows_reserved_filename(file_name)
    {
        return Err("output path filename is invalid or reserved".to_owned());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let pmeta = fs::symlink_metadata(parent)
            .map_err(|e| format!("output parent directory unavailable: {e}"))?;
        if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
            return Err(
                "output parent directory must be a regular non-symlink directory".to_owned(),
            );
        }
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err("output path must not be a symlink or non-regular file".to_owned());
    }
    Ok(())
}

pub(crate) fn preflight_out_path(path: &Path, force: bool, label: &str) -> Result<(), String> {
    validate_out_path(path)?;
    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{label} already exists (pass --force to overwrite): {}",
            path.display()
        ));
    }
    Ok(())
}

fn write_file_nofollow(
    path: &Path,
    content: &[u8],
    force: bool,
    unix_mode: u32,
    label: &str,
) -> Result<(), String> {
    validate_out_path(path)?;
    let mut opts = OpenOptions::new();
    if force {
        opts.write(true).create(true).truncate(true);
    } else {
        opts.write(true).create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(unix_mode)
            .custom_flags(crate::audit::unix_o_nofollow() | crate::audit::unix_o_nonblock());
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    let mut file = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            format!(
                "{label} already exists (pass --force to overwrite): {}",
                path.display()
            )
        } else {
            format!("failed to open {label}: {e}")
        }
    })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed to stat {label}: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(unix_mode))
            .map_err(|e| format!("failed to set permissions on {label}: {e}"))?;
    }
    file.write_all(content)
        .map_err(|e| format!("failed to write {label}: {e}"))?;
    file.flush()
        .map_err(|e| format!("failed to flush {label}: {e}"))?;
    file.sync_all()
        .map_err(|e| format!("failed to sync {label}: {e}"))?;
    Ok(())
}

pub(crate) fn write_bundle_nofollow(path: &Path, content: &[u8]) -> Result<(), String> {
    write_file_nofollow(path, content, true, 0o600, "diagnostic bundle")
}

pub(crate) fn write_secret_nofollow(
    path: &Path,
    content: &[u8],
    force: bool,
) -> Result<(), String> {
    write_file_nofollow(path, content, force, 0o600, "output key file")
}

pub(crate) fn write_public_nofollow(
    path: &Path,
    content: &[u8],
    force: bool,
) -> Result<(), String> {
    write_file_nofollow(path, content, force, 0o644, "output verifying key file")
}

/// Executes `srx diag bundle`.
pub fn cmd_diag(action: DiagAction) -> Result<(), String> {
    match action {
        DiagAction::Bundle {
            state_dir,
            out,
            inspect,
            via_daemon,
        } => {
            let dir = validate_state_dir(state_dir)?;
            let serialized = if via_daemon {
                let dto: srx_proto::DiagBundleDto = crate::client::rpc_call_empty(
                    &dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::CMD_DIAG_BUNDLE,
                )?;
                serde_json::to_string_pretty(&dto).map_err(|e| e.to_string())?
            } else {
                let doctor = run_doctor_probes();
                let mdm_jcs = FsMdmPolicyLoader::os_default()
                    .load_org_policy()
                    .map_err(|e| e.to_string())?;
                let org_mdm_active = mdm_jcs.is_some();
                let org_mdm_sha256 = mdm_jcs.as_deref().map(|s| sha256_hex_lower(s.as_bytes()));
                let axes = DefaultConfigResolver
                    .resolve(mdm_jcs.as_deref(), None, None, None, false)
                    .map_err(|e| e.to_string())?;
                let policy_bundle_sha256 = baseline_policy_bundle_sha256();
                let dir_present = check_optional_state_dir(&dir)?;
                let advisory_db_sha256 = if dir_present {
                    probe_advisory_db_sha256(&dir)?
                } else {
                    None
                };

                let mut audit_table_counts = BTreeMap::new();
                let mut audit_head_hashes = BTreeMap::new();
                let audit_db_path = dir.join("srx-audit.db");
                let (audit_db_present, audit_chain_ok) = match fs::symlink_metadata(&audit_db_path)
                {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                        let store = AuditStore::open_read_only(&audit_db_path)
                            .map_err(|e| e.to_string())?;
                        match store.verify_all_chains() {
                            Ok(chains) => {
                                for s in chains {
                                    audit_table_counts.insert(s.table, s.row_count);
                                    audit_head_hashes.insert(s.table, s.head_hash_hex);
                                }
                                (true, true)
                            }
                            Err(_) => (true, false),
                        }
                    }
                    Ok(_) => {
                        return Err("srx-audit.db must be a regular non-symlink file".to_owned());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => (false, false),
                    Err(err) => return Err(format!("audit database check failed: {err}")),
                };

                let bundle = DiagBundleV1 {
                    schema_version: DIAG_BUNDLE_SCHEMA_VERSION,
                    srx_version: env!("CARGO_PKG_VERSION").to_owned(),
                    os: std::env::consts::OS.to_owned(),
                    arch: std::env::consts::ARCH.to_owned(),
                    autonomy_mode: axes.autonomy,
                    sandbox_tier: axes.sandbox,
                    egress_tier: axes.egress,
                    org_mdm_active,
                    org_mdm_sha256,
                    policy_bundle_sha256,
                    advisory_db_sha256,
                    audit_db_present,
                    audit_chain_ok,
                    audit_table_counts,
                    audit_head_hashes,
                    sandbox_backend: doctor.backend_id,
                    recommended_tier: doctor.recommended_tier,
                    egress_enforcement: doctor.egress_enforcement,
                    can_enforce_airgap_alone: doctor.can_enforce_airgap_alone,
                    same_uid_ptrace_isolated: doctor.same_uid_ptrace_isolated,
                    has_kvm: doctor.has_kvm,
                    landlock_abi: doctor.landlock_abi,
                    has_bwrap: doctor.has_bwrap,
                    has_seatbelt: doctor.has_seatbelt,
                    has_apple_container: doctor.has_apple_container,
                    windows_job_objects: doctor.windows_job_objects,
                    cedar_schema_valid: doctor.cedar_schema_valid,
                    kdf_min_memory_kib: doctor.kdf_min_memory_kib,
                };
                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
            };
            if let Some(ref out_path) = out {
                write_bundle_nofollow(out_path, serialized.as_bytes())?;
                if inspect {
                    println!("{serialized}");
                }
            } else {
                println!("{serialized}");
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod diag_hardening_tests {
    use super::*;

    #[test]
    fn validate_out_path_rejects_trailing_sep_reserved_names_and_unicode_tags() {
        assert!(validate_out_path(Path::new("/tmp/out/")).is_err());
        assert!(validate_out_path(Path::new("/tmp/CON.json")).is_err());
        assert!(validate_out_path(Path::new("/tmp/NUL")).is_err());
        assert!(validate_out_path(Path::new("/tmp/out.")).is_err());
        assert!(validate_out_path(Path::new("/tmp/out ")).is_err());
        assert!(validate_out_path(Path::new("/tmp/a\u{E0001}b.json")).is_err());
        assert!(validate_out_path(Path::new("/tmp/a\u{2060}b.json")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn collect_identity_doctor_summary_refuses_symlinked_dir_and_db() {
        let base = std::env::temp_dir().join(format!("srx_diag_id_sym_{}", std::process::id()));
        let real_dir = base.join("real");
        let sym_dir = base.join("sym_dir");
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&real_dir);
        let target_file = real_dir.join("target.db");
        let _ = fs::write(&target_file, b"not-a-db");
        let _ = std::os::unix::fs::symlink(&real_dir, &sym_dir);
        let _ = std::os::unix::fs::symlink(&target_file, real_dir.join("srx-identity.db"));

        let sym_dir_res = collect_identity_doctor_summary(&sym_dir);
        assert!(!sym_dir_res.active);
        assert!(!sym_dir_res.srx_id_present);

        let sym_db_res = collect_identity_doctor_summary(&real_dir);
        assert!(!sym_db_res.active);
        assert_eq!(sym_db_res.db_mode_0600, Some(false));

        let _ = fs::remove_dir_all(&base);
    }
}
