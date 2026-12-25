//! Operator CLI commands for `SEAM-03` quorum policy, sticky freeze, and `SEAM-01` advisory CAS import.

use clap::{Subcommand, ValueEnum};
use ed25519_dalek::SigningKey;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{
    MAX_ORG_MDM_V2_CEDAR_BYTES, OrgLeaseState, OrgQuorumTrustRoot, evaluate_org_lease,
    inspect_cedar_policies, sign_org_freeze_clear_v1, sign_org_freeze_v1, sign_org_mdm_v2,
    sign_org_quorum_rotate_v1, validate_org_quorum_trust_root, verify_org_freeze_clear_v1,
    verify_org_freeze_v1, verify_org_mdm_v2, verify_org_quorum_rotate_v1,
};
use srx_proto::{
    EmergencyFreezeFrameV1, OrgFreezeClearReq, OrgFreezeStatusResp, OrgMdmEnvelopeV2,
    OrgQuorumRotateReq,
};
use srx_store::{KernelStore, OrgPolicyStateRow};
use srx_sys::{ConfinedDir, NativeFs};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Maximum accepted JSON envelope file size for `srx org` RPC commands (`512 KiB`).
const MAX_ORG_ENVELOPE_BYTES: u64 = 512 * 1024;
/// Maximum accepted advisory database size for streaming CAS import (`512 MiB`).
const MAX_ADVISORY_DB_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum accepted `org-quorum-roots.json` file size (`64 KiB`).
const MAX_ORG_ROOTS_BYTES: u64 = 64 * 1024;
/// Maximum accepted Ed25519 hex seed file size (`128` bytes).
const MAX_SEED_FILE_BYTES: u64 = 128;
/// Streaming copy chunk size (`64 KiB`).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Default clock-skew budget for lease evaluation (`60 s`).
const LEASE_SKEW_BUDGET_NS: i64 = 60_000_000_000;

/// Envelope kind verified by `srx org verify`.
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum OrgEnvelopeKind {
    Reload,
    Freeze,
    Thaw,
    Rotate,
}

/// Subcommands under `srx org`.
#[derive(Debug, Subcommand)]
pub enum OrgAction {
    /// Submit a signed 2-of-3 OrgMdm v2 overlay to srxd over admin.sock.
    Reload {
        /// Path to a JSON file that holds OrgMdmEnvelopeV2.
        #[arg(long)]
        file: PathBuf,
        /// Optional srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Submit a signed 1-of-3 emergency freeze frame to srxd over admin.sock.
    Freeze {
        /// Path to a JSON file that holds EmergencyFreezeFrameV1.
        #[arg(long)]
        file: PathBuf,
        /// Optional srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Submit a signed 2-of-3 freeze-clear request to srxd over admin.sock.
    Thaw {
        /// Path to a JSON file that holds OrgFreezeClearReq.
        #[arg(long)]
        file: PathBuf,
        /// Optional srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Submit a signed quorum rotation request to srxd over admin.sock.
    Rotate {
        /// Path to a JSON file that holds OrgQuorumRotateReq.
        #[arg(long)]
        file: PathBuf,
        /// Optional srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Read persisted org policy and lease status from srx-kernel.db.
    Status {
        /// Filter output to one organization scope.
        #[arg(long)]
        org_scope: Option<String>,
        /// Optional srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Stream an advisory database into advisory-cas and swap srx-advisory.db atomically.
    AdvisoryImport {
        /// Path to the source srx-advisory.db file.
        #[arg(long)]
        file: PathBuf,
        /// Optional srxd state directory.
        #[arg(long)]
        state_dir: Option<PathBuf>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Create and sign a 2-of-3 forbid-only OrgMdmEnvelopeV2 JSON file offline.
    SignReload {
        /// Organization scope identifier.
        #[arg(long)]
        org_scope: String,
        /// Active signer-set epoch.
        #[arg(long)]
        signer_set_epoch: u64,
        /// Monotonic policy epoch.
        #[arg(long)]
        policy_epoch: u64,
        /// Wall-clock UTC expiry timestamp in nanoseconds.
        #[arg(long)]
        not_after_ns: i64,
        /// Monotonic elapsed-time lease ceiling in nanoseconds.
        #[arg(long)]
        max_wall_ns: u64,
        /// Path to a forbid-only Cedar policy file.
        #[arg(long)]
        cedar_file: PathBuf,
        /// Repeatable signer spec formatted as key_id=seed_path.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        /// Output JSON file path (mode 0600 on Unix).
        #[arg(long)]
        out: PathBuf,
        /// Emit JSON status summary.
        #[arg(long)]
        json: bool,
    },
    /// Create and sign a 1-of-3 EmergencyFreezeFrameV1 JSON file offline.
    SignFreeze {
        /// Organization scope identifier.
        #[arg(long)]
        org_scope: String,
        /// Active signer-set epoch.
        #[arg(long)]
        signer_set_epoch: u64,
        /// Monotonic policy epoch.
        #[arg(long)]
        policy_epoch: u64,
        /// Freeze selector scope (global, enclave, team, principal, repo).
        #[arg(long, default_value = "global")]
        selector_scope: String,
        /// Optional selector target value.
        #[arg(long, default_value = "")]
        selector_value: String,
        /// Numeric reason code.
        #[arg(long)]
        reason_code: u16,
        /// Optional issued timestamp in nanoseconds (defaults to current wall time).
        #[arg(long)]
        issued_ns: Option<i64>,
        /// Expiry timestamp in nanoseconds.
        #[arg(long)]
        expires_ns: i64,
        /// Signer spec formatted as key_id=seed_path.
        #[arg(long = "key")]
        key: String,
        /// Output JSON file path (mode 0600 on Unix).
        #[arg(long)]
        out: PathBuf,
        /// Emit JSON status summary.
        #[arg(long)]
        json: bool,
    },
    /// Create and sign a 2-of-3 OrgFreezeClearReq JSON file offline.
    SignThaw {
        /// Organization scope identifier.
        #[arg(long)]
        org_scope: String,
        /// Active signer-set epoch.
        #[arg(long)]
        signer_set_epoch: u64,
        /// Freeze epoch to clear.
        #[arg(long)]
        clear_epoch: u64,
        /// Optional issued timestamp in nanoseconds (defaults to current wall time).
        #[arg(long)]
        issued_ns: Option<i64>,
        /// Repeatable signer spec formatted as key_id=seed_path.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        /// Output JSON file path (mode 0600 on Unix).
        #[arg(long)]
        out: PathBuf,
        /// Emit JSON status summary.
        #[arg(long)]
        json: bool,
    },
    /// Create and sign an OrgQuorumRotateReq JSON file offline.
    SignRotate {
        /// Organization scope identifier.
        #[arg(long)]
        org_scope: String,
        /// Target monotonic signer-set epoch.
        #[arg(long)]
        signer_set_epoch: u64,
        /// Existing key ID to remove.
        #[arg(long)]
        remove_key_id: String,
        /// Replacement key ID to add.
        #[arg(long)]
        add_key_id: String,
        /// Replacement 64-character lowercase hex Ed25519 verifying key.
        #[arg(long)]
        add_verifying_key_hex: String,
        /// Earliest activation timestamp in nanoseconds.
        #[arg(long)]
        effective_after_ns: i64,
        /// Repeatable signer spec formatted as key_id=seed_path.
        #[arg(long = "key", required = true)]
        keys: Vec<String>,
        /// Output JSON file path (mode 0600 on Unix).
        #[arg(long)]
        out: PathBuf,
        /// Emit JSON status summary.
        #[arg(long)]
        json: bool,
    },
    /// Verify a signed SEAM-03 org envelope offline against org-quorum-roots.json.
    Verify {
        /// Envelope kind to verify.
        #[arg(long, value_enum)]
        kind: OrgEnvelopeKind,
        /// Path to the signed envelope JSON file.
        #[arg(long)]
        file: PathBuf,
        /// Path to org-quorum-roots.json.
        #[arg(long)]
        roots: PathBuf,
        /// Minimum accepted policy or freeze epoch.
        #[arg(long, default_value_t = 0)]
        min_epoch: u64,
        /// Optional evaluation timestamp in nanoseconds (defaults to current wall time).
        #[arg(long)]
        now_ns: Option<i64>,
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct OrgStatusEntry {
    org_scope: String,
    signer_set_epoch: u64,
    policy_epoch: u64,
    not_after_ns: i64,
    max_wall_ns: u64,
    elapsed_wall_ns: u64,
    remaining_wall_ns: u64,
    freeze_active: bool,
    freeze_epoch: u64,
    updated_ns: i64,
    grace_mode: String,
}

#[derive(Debug, Serialize)]
struct OrgStatusReport {
    states: Vec<OrgStatusEntry>,
}

#[derive(Debug, Serialize)]
struct AdvisoryImportReport {
    cas_path: String,
    active_path: String,
    sha256: String,
    bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgQuorumRootsFile {
    schema_ver: u32,
    roots: BTreeMap<String, OrgQuorumRootDisk>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgQuorumRootDisk {
    signer_set_epoch: u64,
    keys: BTreeMap<String, String>,
}

#[derive(Debug, Serialize)]
struct OrgSignReport {
    kind: &'static str,
    out: String,
    signatures: usize,
}

#[derive(Debug, Serialize)]
struct OrgVerifyReport {
    ok: bool,
    kind: &'static str,
    org_scope: String,
    signer_set_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    immediate: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    effective_after_ns: Option<i64>,
}

fn is_bidi_or_control(c: char) -> bool {
    c == '\0'
        || c.is_control()
        || matches!(
            c,
            '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        )
}

fn validate_path_clean(path: &Path, label: &str) -> Result<(), String> {
    if path.as_os_str().is_empty() || path.to_string_lossy().chars().any(is_bidi_or_control) {
        return Err(format!(
            "{label} '{}' is empty or contains control/BiDi characters",
            path.display()
        ));
    }
    Ok(())
}

fn resolve_state_dir(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    let dir = explicit.unwrap_or_else(crate::default_state_dir);
    validate_path_clean(&dir, "state_dir")?;
    if dir
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "state_dir '{}' must not contain '..'",
            dir.display()
        ));
    }
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => Err(format!(
            "state_dir '{}' must be a regular non-symlink directory",
            dir.display()
        )),
        Ok(_) => Ok(dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(dir),
        Err(e) => Err(format!("cannot stat state_dir '{}': {e}", dir.display())),
    }
}

fn open_regular_nofollow(
    path: &Path,
    label: &str,
    max_bytes: u64,
) -> Result<(fs::File, u64), String> {
    validate_path_clean(path, label)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat {label} '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{label} '{}' must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{label} '{}' exceeds {max_bytes} byte limit",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        format!(
            "{label} '{}' must have a valid UTF-8 file name",
            path.display()
        )
    })?;
    let confined = ConfinedDir::open(parent)
        .map_err(|e| format!("cannot open parent of {label} '{}': {e}", path.display()))?;
    let file = NativeFs
        .open_read_nofollow_under(&confined, file_name)
        .map_err(|e| format!("cannot open {label} '{}': {e}", path.display()))?;
    Ok((file, meta.len()))
}

fn read_envelope_json<T: DeserializeOwned>(path: &Path, label: &str) -> Result<T, String> {
    let (file, _) = open_regular_nofollow(path, label, MAX_ORG_ENVELOPE_BYTES)?;
    let mut raw = Vec::new();
    file.take(MAX_ORG_ENVELOPE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read {label} '{}': {e}", path.display()))?;
    if raw.len() as u64 > MAX_ORG_ENVELOPE_BYTES {
        return Err(format!(
            "{label} '{}' exceeds {MAX_ORG_ENVELOPE_BYTES} byte limit",
            path.display()
        ));
    }
    serde_json::from_slice(&raw)
        .map_err(|e| format!("invalid {label} JSON in '{}': {e}", path.display()))
}

fn now_wall_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn print_rpc_status(resp: &OrgFreezeStatusResp, json: bool) -> Result<(), String> {
    if json {
        let out = serde_json::to_string_pretty(resp)
            .map_err(|e| format!("serialize status JSON: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "frozen={} policy_epoch={} signer_set_epoch={} grace_mode={}",
            resp.frozen, resp.active_policy_epoch, resp.signer_set_epoch, resp.grace_mode
        );
    }
    Ok(())
}

#[cfg(unix)]
fn send_admin_org_rpc<Req: Serialize>(
    state_dir: &Path,
    kind: u16,
    req: &Req,
) -> Result<OrgFreezeStatusResp, String> {
    crate::client::rpc_call_structured(state_dir, srx_proto::SocketPlane::Admin, kind, req)
        .map_err(|e| format!("org admin RPC {kind:#06x} failed: {e}"))
}

#[cfg(not(unix))]
fn send_admin_org_rpc<Req: Serialize>(
    _state_dir: &Path,
    _kind: u16,
    _req: &Req,
) -> Result<OrgFreezeStatusResp, String> {
    Err("srx org admin RPC commands require Unix domain sockets (admin.sock)".to_owned())
}

fn row_to_status_entry(row: &OrgPolicyStateRow, now_ns: i64) -> OrgStatusEntry {
    let grace = evaluate_org_lease(
        &OrgLeaseState {
            not_after_ns: row.not_after_ns,
            max_wall_ns: row.max_wall_ns,
            elapsed_wall_ns: row.elapsed_wall_ns,
            freeze_active: row.freeze_active,
        },
        now_ns,
        row.updated_ns,
        LEASE_SKEW_BUDGET_NS,
    );
    OrgStatusEntry {
        org_scope: row.org_scope.clone(),
        signer_set_epoch: row.signer_set_epoch,
        policy_epoch: row.policy_epoch,
        not_after_ns: row.not_after_ns,
        max_wall_ns: row.max_wall_ns,
        elapsed_wall_ns: row.elapsed_wall_ns,
        remaining_wall_ns: row.max_wall_ns.saturating_sub(row.elapsed_wall_ns),
        freeze_active: row.freeze_active,
        freeze_epoch: row.freeze_epoch,
        updated_ns: row.updated_ns,
        grace_mode: grace.as_str().to_owned(),
    }
}

fn cmd_org_status(org_scope: Option<String>, state_dir: &Path, json: bool) -> Result<(), String> {
    let db_path = state_dir.join("srx-kernel.db");
    let rows = match fs::symlink_metadata(&db_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("cannot stat '{}': {e}", db_path.display())),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "kernel DB '{}' must be a regular non-symlink file",
                db_path.display()
            ));
        }
        Ok(_) => {
            let store = KernelStore::open(&db_path)
                .map_err(|e| format!("open '{}': {e}", db_path.display()))?;
            match org_scope {
                Some(scope) => store
                    .get_org_policy_state(&scope)
                    .map_err(|e| format!("read org_policy_state: {e}"))?
                    .into_iter()
                    .collect(),
                None => store
                    .list_org_policy_states()
                    .map_err(|e| format!("list org_policy_state: {e}"))?,
            }
        }
    };

    let now_ns = now_wall_ns();
    let report = OrgStatusReport {
        states: rows
            .iter()
            .map(|r| row_to_status_entry(r, now_ns))
            .collect(),
    };
    if json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serialize status report: {e}"))?;
        println!("{out}");
    } else if report.states.is_empty() {
        println!("no org_policy_state entries");
    } else {
        for entry in &report.states {
            println!(
                "org_scope={} frozen={} policy_epoch={} signer_set_epoch={} grace_mode={}",
                entry.org_scope,
                entry.freeze_active,
                entry.policy_epoch,
                entry.signer_set_epoch,
                entry.grace_mode
            );
        }
    }
    Ok(())
}

fn cmd_advisory_import(src: &Path, state_dir: &Path, json: bool) -> Result<(), String> {
    let (mut src_file, _) = open_regular_nofollow(src, "advisory file", MAX_ADVISORY_DB_BYTES)?;

    fs::create_dir_all(state_dir)
        .map_err(|e| format!("cannot create state_dir '{}': {e}", state_dir.display()))?;
    let cas_dir = state_dir.join("advisory-cas");
    fs::create_dir_all(&cas_dir)
        .map_err(|e| format!("cannot create advisory-cas '{}': {e}", cas_dir.display()))?;

    let active_path = state_dir.join("srx-advisory.db");
    match fs::symlink_metadata(&active_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "active advisory path '{}' must not be a symlink or non-file",
                active_path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat '{}': {e}", active_path.display())),
    }

    let nonce = Uuid::now_v7();
    let cas_tmp = cas_dir.join(format!(".tmp-{nonce}"));
    let stream_res = (|| -> Result<(String, u64), String> {
        let mut out = srx_sys::open_new_private_file(&cas_tmp, "temp CAS file")
            .map_err(|e| format!("create temp CAS file '{}': {e}", cas_tmp.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut total = 0u64;
        loop {
            let n = src_file
                .read(&mut buf)
                .map_err(|e| format!("read advisory source: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_ADVISORY_DB_BYTES {
                return Err(format!(
                    "advisory file exceeds {MAX_ADVISORY_DB_BYTES} byte limit"
                ));
            }
            hasher.update(&buf[..n]);
            out.write_all(&buf[..n])
                .map_err(|e| format!("write temp CAS file: {e}"))?;
        }
        out.sync_all()
            .map_err(|e| format!("sync temp CAS file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o400);
            out.set_permissions(perms)
                .map_err(|e| format!("chmod temp CAS file: {e}"))?;
        }
        Ok((hex_lower(&hasher.finalize()), total))
    })();

    let (sha256, bytes) = match stream_res {
        Ok(pair) => pair,
        Err(err) => {
            let _ = fs::remove_file(&cas_tmp);
            return Err(err);
        }
    };

    let cas_path = cas_dir.join(format!("{sha256}.db"));
    match fs::symlink_metadata(&cas_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            let _ = fs::remove_file(&cas_tmp);
            return Err(format!(
                "CAS file '{}' must be a regular non-symlink file",
                cas_path.display()
            ));
        }
        Ok(_) => {
            let _ = fs::remove_file(&cas_tmp);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Err(err) = fs::rename(&cas_tmp, &cas_path) {
                let _ = fs::remove_file(&cas_tmp);
                return Err(format!("commit CAS file '{}': {err}", cas_path.display()));
            }
        }
        Err(e) => {
            let _ = fs::remove_file(&cas_tmp);
            return Err(format!("stat CAS file '{}': {e}", cas_path.display()));
        }
    }

    // Stage an atomic copy in state_dir so rename replaces srx-advisory.db in one step.
    let active_tmp = state_dir.join(format!(".srx-advisory.{nonce}.tmp"));
    let swap_res = (|| -> Result<(), String> {
        let (mut reader, _) =
            open_regular_nofollow(&cas_path, "CAS advisory file", MAX_ADVISORY_DB_BYTES)?;
        let mut writer = srx_sys::open_new_private_file(&active_tmp, "active temp file")
            .map_err(|e| format!("create active temp file: {e}"))?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("read CAS file: {e}"))?;
            if n == 0 {
                break;
            }
            writer
                .write_all(&buf[..n])
                .map_err(|e| format!("write active temp file: {e}"))?;
        }
        writer
            .sync_all()
            .map_err(|e| format!("sync active temp file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o400);
            writer
                .set_permissions(perms)
                .map_err(|e| format!("chmod active temp file: {e}"))?;
        }
        drop(writer);
        fs::rename(&active_tmp, &active_path)
            .map_err(|e| format!("swap active advisory DB: {e}"))?;
        Ok(())
    })();
    if let Err(err) = swap_res {
        let _ = fs::remove_file(&active_tmp);
        return Err(err);
    }

    let report = AdvisoryImportReport {
        cas_path: cas_path.display().to_string(),
        active_path: active_path.display().to_string(),
        sha256,
        bytes,
    };
    if json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serialize advisory import report: {e}"))?;
        println!("{out}");
    } else {
        println!(
            "imported {} bytes sha256={} cas={}",
            report.bytes, report.sha256, report.cas_path
        );
    }
    Ok(())
}

fn decode_hex_lower_32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 {
        return Err(format!("{label} must be 64 lowercase hex characters"));
    }
    let src = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = match src[idx * 2] {
            b'0'..=b'9' => src[idx * 2] - b'0',
            b'a'..=b'f' => src[idx * 2] - b'a' + 10,
            _ => return Err(format!("{label} must contain lowercase hex digits")),
        };
        let lo = match src[idx * 2 + 1] {
            b'0'..=b'9' => src[idx * 2 + 1] - b'0',
            b'a'..=b'f' => src[idx * 2 + 1] - b'a' + 10,
            _ => return Err(format!("{label} must contain lowercase hex digits")),
        };
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn load_ed25519_seed_file(path: &Path) -> Result<SigningKey, String> {
    let (file, _) = open_regular_nofollow(path, "signing key file", MAX_SEED_FILE_BYTES)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file
            .metadata()
            .map_err(|e| format!("stat signing key '{}': {e}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "signing key '{}' must not allow group or other access (mode {mode:04o})",
                path.display()
            ));
        }
    }
    let mut raw = String::new();
    file.take(MAX_SEED_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read signing key '{}': {e}", path.display()))?;
    let trimmed = raw.trim();
    let seed = decode_hex_lower_32(trimmed, "signing key seed")?;
    Ok(SigningKey::from_bytes(&seed))
}

fn parse_key_specs(
    specs: &[String],
    min_count: usize,
) -> Result<Vec<(String, SigningKey)>, String> {
    if specs.len() < min_count {
        return Err(format!(
            "need at least {min_count} --key key_id=seed_path entries"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(specs.len());
    for spec in specs {
        let Some((key_id, seed_raw)) = spec.split_once('=') else {
            return Err(format!("invalid --key '{spec}'; expected key_id=seed_path"));
        };
        if key_id.is_empty() || seed_raw.is_empty() {
            return Err(format!(
                "invalid --key '{spec}'; key_id and seed_path must not be empty"
            ));
        }
        if !seen.insert(key_id.to_owned()) {
            return Err(format!("duplicate signer key_id '{key_id}'"));
        }
        let key = load_ed25519_seed_file(Path::new(seed_raw))?;
        out.push((key_id.to_owned(), key));
    }
    Ok(out)
}

fn write_json_atomic_0600<T: Serialize>(out: &Path, value: &T) -> Result<(), String> {
    validate_path_clean(out, "output file")?;
    match fs::symlink_metadata(out) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "output path '{}' must not be a symlink or non-file",
                out.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("cannot stat '{}': {e}", out.display())),
    }
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    match fs::symlink_metadata(parent) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
            return Err(format!(
                "output parent '{}' must be a non-symlink directory",
                parent.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .map_err(|err| format!("cannot create parent dir '{}': {err}", parent.display()))?;
            let post = fs::symlink_metadata(parent)
                .map_err(|err| format!("cannot stat parent dir '{}': {err}", parent.display()))?;
            if post.file_type().is_symlink() || !post.file_type().is_dir() {
                return Err(format!(
                    "output parent '{}' must be a non-symlink directory",
                    parent.display()
                ));
            }
        }
        Err(e) => {
            return Err(format!(
                "cannot stat parent dir '{}': {e}",
                parent.display()
            ));
        }
    }
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| format!("serialize output JSON: {e}"))?;
    let tmp = parent.join(format!(".org-{}.tmp", Uuid::now_v7()));
    let write_res = (|| -> Result<(), String> {
        let mut file = srx_sys::open_new_private_file(&tmp, "org output temp file")
            .map_err(|e| format!("create temp file '{}': {e}", tmp.display()))?;
        file.write_all(&bytes)
            .map_err(|e| format!("write temp file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp file: {e}"))?;
        drop(file);
        fs::rename(&tmp, out).map_err(|e| format!("rename temp file to '{}': {e}", out.display()))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn load_quorum_roots_file(path: &Path) -> Result<BTreeMap<String, OrgQuorumTrustRoot>, String> {
    let (file, _) = open_regular_nofollow(path, "quorum roots file", MAX_ORG_ROOTS_BYTES)?;
    let mut raw = Vec::new();
    file.take(MAX_ORG_ROOTS_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if raw.len() as u64 > MAX_ORG_ROOTS_BYTES {
        return Err(format!(
            "quorum roots file '{}' exceeds {MAX_ORG_ROOTS_BYTES} byte limit",
            path.display()
        ));
    }
    let disk: OrgQuorumRootsFile =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid quorum roots JSON: {e}"))?;
    if disk.schema_ver != 1 {
        return Err(format!(
            "unsupported org-quorum-roots schema_ver {}",
            disk.schema_ver
        ));
    }
    let mut out = BTreeMap::new();
    for (scope, entry) in disk.roots {
        let mut keys = BTreeMap::new();
        for (kid, hex_vk) in entry.keys {
            keys.insert(kid, decode_hex_lower_32(&hex_vk, "verifying key")?);
        }
        let root = OrgQuorumTrustRoot {
            signer_set_epoch: entry.signer_set_epoch,
            keys,
        };
        validate_org_quorum_trust_root(&root).map_err(|e| format!("invalid trust root: {e}"))?;
        out.insert(scope, root);
    }
    Ok(out)
}

fn print_sign_report(report: &OrgSignReport, json: bool) -> Result<(), String> {
    if json {
        let text = serde_json::to_string_pretty(report)
            .map_err(|e| format!("serialize sign report: {e}"))?;
        println!("{text}");
    } else {
        println!(
            "signed kind={} signatures={} out={}",
            report.kind, report.signatures, report.out
        );
    }
    Ok(())
}

fn print_verify_report(report: &OrgVerifyReport, json: bool) -> Result<(), String> {
    if json {
        let text = serde_json::to_string_pretty(report)
            .map_err(|e| format!("serialize verify report: {e}"))?;
        println!("{text}");
    } else {
        println!(
            "verified ok={} kind={} org_scope={} signer_set_epoch={}",
            report.ok, report.kind, report.org_scope, report.signer_set_epoch
        );
    }
    Ok(())
}

/// Dispatches `srx org` subcommands.
pub fn cmd_org(action: OrgAction) -> Result<(), String> {
    match action {
        OrgAction::Reload {
            file,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let req: OrgMdmEnvelopeV2 = read_envelope_json(&file, "OrgMdmEnvelopeV2")?;
            let resp = send_admin_org_rpc(&dir, srx_proto::CMD_ORG_MDM_RELOAD, &req)?;
            print_rpc_status(&resp, json)
        }
        OrgAction::Freeze {
            file,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let req: EmergencyFreezeFrameV1 = read_envelope_json(&file, "EmergencyFreezeFrameV1")?;
            let resp = send_admin_org_rpc(&dir, srx_proto::CMD_ORG_FREEZE, &req)?;
            print_rpc_status(&resp, json)
        }
        OrgAction::Thaw {
            file,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let req: OrgFreezeClearReq = read_envelope_json(&file, "OrgFreezeClearReq")?;
            let resp = send_admin_org_rpc(&dir, srx_proto::CMD_ORG_FREEZE_CLEAR, &req)?;
            print_rpc_status(&resp, json)
        }
        OrgAction::Rotate {
            file,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            let req: OrgQuorumRotateReq = read_envelope_json(&file, "OrgQuorumRotateReq")?;
            let resp = send_admin_org_rpc(&dir, srx_proto::CMD_ORG_QUORUM_ROTATE, &req)?;
            print_rpc_status(&resp, json)
        }
        OrgAction::Status {
            org_scope,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            cmd_org_status(org_scope, &dir, json)
        }
        OrgAction::AdvisoryImport {
            file,
            state_dir,
            json,
        } => {
            let dir = resolve_state_dir(state_dir)?;
            cmd_advisory_import(&file, &dir, json)
        }
        OrgAction::SignReload {
            org_scope,
            signer_set_epoch,
            policy_epoch,
            not_after_ns,
            max_wall_ns,
            cedar_file,
            keys,
            out,
            json,
        } => {
            let (file, _) = open_regular_nofollow(
                &cedar_file,
                "Cedar overlay file",
                MAX_ORG_MDM_V2_CEDAR_BYTES as u64,
            )?;
            let mut cedar_payload = String::new();
            file.take(MAX_ORG_MDM_V2_CEDAR_BYTES as u64 + 1)
                .read_to_string(&mut cedar_payload)
                .map_err(|e| format!("read Cedar overlay: {e}"))?;
            if cedar_payload.len() > MAX_ORG_MDM_V2_CEDAR_BYTES {
                return Err(format!(
                    "Cedar overlay exceeds {MAX_ORG_MDM_V2_CEDAR_BYTES} bytes"
                ));
            }
            let metas = inspect_cedar_policies(&cedar_payload)
                .map_err(|e| format!("invalid Cedar overlay: {e}"))?;
            if metas.is_empty() {
                return Err("Cedar overlay must contain at least one forbid statement".to_owned());
            }
            for meta in metas {
                if !meta.is_forbid {
                    return Err(format!(
                        "Cedar overlay rejects non-forbid statement '{}'",
                        meta.id
                    ));
                }
            }
            let signers = parse_key_specs(&keys, 2)?;
            let mut env = OrgMdmEnvelopeV2 {
                schema_ver: 2,
                org_scope,
                signer_set_epoch,
                policy_epoch,
                not_after_ns,
                max_wall_ns,
                cedar_payload,
                signatures: Vec::with_capacity(signers.len()),
            };
            for (kid, sk) in &signers {
                env.signatures.push(sign_org_mdm_v2(&env, kid, sk));
            }
            write_json_atomic_0600(&out, &env)?;
            print_sign_report(
                &OrgSignReport {
                    kind: "reload",
                    out: out.display().to_string(),
                    signatures: env.signatures.len(),
                },
                json,
            )
        }
        OrgAction::SignFreeze {
            org_scope,
            signer_set_epoch,
            policy_epoch,
            selector_scope,
            selector_value,
            reason_code,
            issued_ns,
            expires_ns,
            key,
            out,
            json,
        } => {
            let signers = parse_key_specs(&[key], 1)?;
            let mut frame = EmergencyFreezeFrameV1 {
                schema_ver: 1,
                org_scope,
                signer_set_epoch,
                policy_epoch,
                selector_scope,
                selector_value,
                reason_code,
                issued_ns: issued_ns.unwrap_or_else(now_wall_ns),
                expires_ns,
                signature: srx_proto::OrgKeySig {
                    key_id: String::new(),
                    signature_hex: String::new(),
                },
            };
            frame.signature = sign_org_freeze_v1(&frame, &signers[0].0, &signers[0].1);
            write_json_atomic_0600(&out, &frame)?;
            print_sign_report(
                &OrgSignReport {
                    kind: "freeze",
                    out: out.display().to_string(),
                    signatures: 1,
                },
                json,
            )
        }
        OrgAction::SignThaw {
            org_scope,
            signer_set_epoch,
            clear_epoch,
            issued_ns,
            keys,
            out,
            json,
        } => {
            let signers = parse_key_specs(&keys, 2)?;
            let mut req = OrgFreezeClearReq {
                schema_ver: 1,
                org_scope,
                signer_set_epoch,
                clear_epoch,
                issued_ns: issued_ns.unwrap_or_else(now_wall_ns),
                signatures: Vec::with_capacity(signers.len()),
            };
            for (kid, sk) in &signers {
                req.signatures.push(sign_org_freeze_clear_v1(&req, kid, sk));
            }
            write_json_atomic_0600(&out, &req)?;
            print_sign_report(
                &OrgSignReport {
                    kind: "thaw",
                    out: out.display().to_string(),
                    signatures: req.signatures.len(),
                },
                json,
            )
        }
        OrgAction::SignRotate {
            org_scope,
            signer_set_epoch,
            remove_key_id,
            add_key_id,
            add_verifying_key_hex,
            effective_after_ns,
            keys,
            out,
            json,
        } => {
            let signers = parse_key_specs(&keys, 2)?;
            let mut req = OrgQuorumRotateReq {
                schema_ver: 1,
                org_scope,
                signer_set_epoch,
                remove_key_id,
                add_key_id,
                add_verifying_key_hex,
                effective_after_ns,
                signatures: Vec::with_capacity(signers.len()),
            };
            for (kid, sk) in &signers {
                req.signatures
                    .push(sign_org_quorum_rotate_v1(&req, kid, sk));
            }
            write_json_atomic_0600(&out, &req)?;
            print_sign_report(
                &OrgSignReport {
                    kind: "rotate",
                    out: out.display().to_string(),
                    signatures: req.signatures.len(),
                },
                json,
            )
        }
        OrgAction::Verify {
            kind,
            file,
            roots,
            min_epoch,
            now_ns,
            json,
        } => {
            let root_map = load_quorum_roots_file(&roots)?;
            let eval_ns = now_ns.unwrap_or_else(now_wall_ns);
            match kind {
                OrgEnvelopeKind::Reload => {
                    let env: OrgMdmEnvelopeV2 = read_envelope_json(&file, "OrgMdmEnvelopeV2")?;
                    let root = root_map
                        .get(&env.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", env.org_scope))?;
                    verify_org_mdm_v2(&env, root, min_epoch)
                        .map_err(|e| format!("verify reload failed: {e}"))?;
                    print_verify_report(
                        &OrgVerifyReport {
                            ok: true,
                            kind: "reload",
                            org_scope: env.org_scope,
                            signer_set_epoch: env.signer_set_epoch,
                            policy_epoch: Some(env.policy_epoch),
                            immediate: None,
                            effective_after_ns: None,
                        },
                        json,
                    )
                }
                OrgEnvelopeKind::Freeze => {
                    let frame: EmergencyFreezeFrameV1 =
                        read_envelope_json(&file, "EmergencyFreezeFrameV1")?;
                    let root = root_map
                        .get(&frame.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", frame.org_scope))?;
                    verify_org_freeze_v1(&frame, root, min_epoch)
                        .map_err(|e| format!("verify freeze failed: {e}"))?;
                    print_verify_report(
                        &OrgVerifyReport {
                            ok: true,
                            kind: "freeze",
                            org_scope: frame.org_scope,
                            signer_set_epoch: frame.signer_set_epoch,
                            policy_epoch: Some(frame.policy_epoch),
                            immediate: None,
                            effective_after_ns: None,
                        },
                        json,
                    )
                }
                OrgEnvelopeKind::Thaw => {
                    let req: OrgFreezeClearReq = read_envelope_json(&file, "OrgFreezeClearReq")?;
                    let root = root_map
                        .get(&req.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", req.org_scope))?;
                    verify_org_freeze_clear_v1(&req, root, min_epoch)
                        .map_err(|e| format!("verify thaw failed: {e}"))?;
                    print_verify_report(
                        &OrgVerifyReport {
                            ok: true,
                            kind: "thaw",
                            org_scope: req.org_scope,
                            signer_set_epoch: req.signer_set_epoch,
                            policy_epoch: Some(req.clear_epoch),
                            immediate: None,
                            effective_after_ns: None,
                        },
                        json,
                    )
                }
                OrgEnvelopeKind::Rotate => {
                    let req: OrgQuorumRotateReq = read_envelope_json(&file, "OrgQuorumRotateReq")?;
                    let root = root_map
                        .get(&req.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", req.org_scope))?;
                    let outcome = verify_org_quorum_rotate_v1(&req, root, eval_ns)
                        .map_err(|e| format!("verify rotate failed: {e}"))?;
                    print_verify_report(
                        &OrgVerifyReport {
                            ok: true,
                            kind: "rotate",
                            org_scope: req.org_scope,
                            signer_set_epoch: outcome.next_root.signer_set_epoch,
                            policy_epoch: None,
                            immediate: Some(outcome.immediate),
                            effective_after_ns: Some(outcome.effective_after_ns),
                        },
                        json,
                    )
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_json_atomic_writes_private_file_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!(
            "srx-org-atomic-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let out = dir.join("out.json");
        let payload = serde_json::json!({ "ok": true });
        write_json_atomic_0600(&out, &payload).unwrap_or_else(|e| panic!("write json: {e}"));
        let raw = fs::read_to_string(&out).unwrap_or_else(|e| panic!("read json: {e}"));
        assert!(raw.contains("\"ok\": true"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::symlink_metadata(&out)
                .unwrap_or_else(|e| panic!("stat out: {e}"))
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);

            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&out, &link).unwrap_or_else(|e| panic!("symlink: {e}"));
            assert!(write_json_atomic_0600(&link, &payload).is_err());

            let link_dir = std::env::temp_dir().join(format!(
                "srx-org-atomic-linkdir-{}-{}",
                std::process::id(),
                Uuid::now_v7()
            ));
            let _ = fs::remove_file(&link_dir);
            std::os::unix::fs::symlink(&dir, &link_dir)
                .unwrap_or_else(|e| panic!("symlink dir: {e}"));
            assert!(write_json_atomic_0600(&link_dir.join("nested.json"), &payload).is_err());
            let _ = fs::remove_file(&link_dir);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
