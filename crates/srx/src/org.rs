//! Operator CLI commands for `SEAM-03` quorum policy, sticky freeze, and `SEAM-01` advisory CAS import.

use clap::{Subcommand, ValueEnum};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_kernel::{
    ConfigResolver, DefaultConfigResolver, MAX_ORG_MDM_POLICY_BYTES, MDM_SIGNATURE_DOMAIN,
};
use srx_policy::{
    CedarPolicyEngine, MAX_ORG_MDM_V2_CEDAR_BYTES, OrgLeaseState, OrgQuorumTrustRoot,
    evaluate_org_lease, inspect_cedar_policies, sign_org_freeze_clear_v1, sign_org_freeze_v1,
    sign_org_mdm_v2, sign_org_quorum_rotate_v1, sign_pricing_rate_card_v1, sign_spend_lease_v1,
    validate_org_quorum_trust_root, verify_org_freeze_clear_v1, verify_org_freeze_v1,
    verify_org_mdm_v2, verify_org_quorum_rotate_v1, verify_pricing_rate_card_v1,
    verify_spend_lease_v1,
};
use srx_proto::{
    EmergencyFreezeFrameV1, ModelPriceOverride, OrgFreezeClearReq, OrgFreezeStatusResp,
    OrgMdmEnvelopeV2, OrgQuorumRotateReq, PRICING_RATE_CARD_V1_SCHEMA_VER, PricingRateCardV1,
    SPEND_LEASE_V1_SCHEMA_VER, SpendLeaseV1,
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
    Lease,
    Pricing,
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
    /// Create and sign a per-agent SpendLeaseV1 JSON file offline.
    SignLease {
        /// Optional canonical lowercase UUID lease ID (defaults to UUIDv7).
        #[arg(long)]
        lease_id: Option<String>,
        /// Organization scope identifier.
        #[arg(long)]
        org_scope: String,
        /// Active signer-set epoch.
        #[arg(long)]
        signer_set_epoch: u64,
        /// Optional cost-center attribution identifier.
        #[arg(long)]
        cost_center: Option<String>,
        /// Principal scope bound to this spend lease.
        #[arg(long)]
        principal_scope: String,
        /// Total budget ceiling in micro-USD.
        #[arg(long)]
        budget_micro_usd: u64,
        /// Optional per-request ceiling in micro-USD.
        #[arg(long)]
        max_request_micro_usd: Option<u64>,
        /// Optional issued timestamp in nanoseconds (defaults to current wall time).
        #[arg(long)]
        issued_ns: Option<i64>,
        /// Expiry timestamp in nanoseconds (TTL <= 7 days).
        #[arg(long)]
        expires_ns: i64,
        /// Allow fallback to free local slots after a cap trip (never Verify).
        #[arg(long)]
        allow_local_fallback: bool,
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
    /// Create and sign a customer PricingRateCardV1 override JSON file offline.
    SignPricing {
        /// Organization scope identifier.
        #[arg(long)]
        org_scope: String,
        /// Active signer-set epoch.
        #[arg(long)]
        signer_set_epoch: u64,
        /// Monotonic rate-card revision epoch.
        #[arg(long)]
        revision_epoch: u64,
        /// Optional issued timestamp in nanoseconds (defaults to current wall time).
        #[arg(long)]
        issued_ns: Option<i64>,
        /// Expiry timestamp in nanoseconds (TTL <= 90 days).
        #[arg(long)]
        expires_ns: i64,
        /// Path to a JSON map of model_id -> { input_micro_usd_per_mtok, output_micro_usd_per_mtok }.
        #[arg(long)]
        overrides_file: PathBuf,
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
        /// Run SMT-LIB2 emission, live Cedar witnesses, and optional pinned cvc5 proof (reload only).
        #[arg(long)]
        check_smt: bool,
        /// Path to a SHA-256 pinned external cvc5 binary (requires --check-smt and --cvc5-sha256).
        #[arg(long)]
        cvc5_bin: Option<PathBuf>,
        /// Expected 64-character lowercase SHA-256 hex digest for --cvc5-bin.
        #[arg(long)]
        cvc5_sha256: Option<String>,
        /// Optional wall-clock timeout in milliseconds for cvc5 (requires --check-smt).
        #[arg(long)]
        cvc5_timeout_ms: Option<u64>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    smt2_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overlay_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    overlay_policy_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    witness_checks_passed: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    obligations_checked: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    obligations_unsat: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    solver_used: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    formal_disposition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pricing_rev_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    override_count: Option<usize>,
}

use srx_proto::is_invisible_or_control as is_bidi_or_control;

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

pub(crate) fn read_envelope_json<T: DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<T, String> {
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
            let store = KernelStore::open_read_only(&db_path)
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
    let state_meta = fs::symlink_metadata(state_dir)
        .map_err(|e| format!("cannot stat state_dir '{}': {e}", state_dir.display()))?;
    if state_meta.file_type().is_symlink() || !state_meta.file_type().is_dir() {
        return Err(format!(
            "state_dir '{}' must not be a symlink or non-directory",
            state_dir.display()
        ));
    }
    let cas_dir = state_dir.join("advisory-cas");
    fs::create_dir_all(&cas_dir)
        .map_err(|e| format!("cannot create advisory-cas '{}': {e}", cas_dir.display()))?;
    let cas_dir_meta = fs::symlink_metadata(&cas_dir)
        .map_err(|e| format!("cannot stat advisory-cas '{}': {e}", cas_dir.display()))?;
    if cas_dir_meta.file_type().is_symlink() || !cas_dir_meta.file_type().is_dir() {
        return Err(format!(
            "advisory-cas '{}' must not be a symlink or non-directory",
            cas_dir.display()
        ));
    }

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
        let mut out_opts = fs::OpenOptions::new();
        out_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            out_opts
                .mode(0o600)
                .custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK);
        }
        let mut out = out_opts
            .open(&cas_tmp)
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
                "CAS advisory path '{}' must not be a symlink or non-file",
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
            return Err(format!(
                "cannot stat CAS file '{}': {e}",
                cas_path.display()
            ));
        }
    }

    // Stage an atomic copy in state_dir so rename replaces srx-advisory.db in one step.
    let active_tmp = state_dir.join(format!(".srx-advisory.{nonce}.tmp"));
    let swap_res = (|| -> Result<(), String> {
        let (mut reader, _) =
            open_regular_nofollow(&cas_path, "CAS advisory file", MAX_ADVISORY_DB_BYTES)?;
        let mut writer_opts = fs::OpenOptions::new();
        writer_opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            writer_opts
                .mode(0o600)
                .custom_flags(srx_sys::UNIX_O_NOFOLLOW | srx_sys::UNIX_O_NONBLOCK);
        }
        let mut writer = writer_opts
            .open(&active_tmp)
            .map_err(|e| format!("create active temp file: {e}"))?;
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut copied = 0u64;
        loop {
            let n = reader
                .read(&mut buf)
                .map_err(|e| format!("read CAS file: {e}"))?;
            if n == 0 {
                break;
            }
            copied = copied.saturating_add(n as u64);
            if copied > MAX_ADVISORY_DB_BYTES {
                return Err(format!(
                    "CAS advisory file exceeds {MAX_ADVISORY_DB_BYTES} byte limit"
                ));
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
        match fs::symlink_metadata(&active_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(format!(
                    "active advisory path '{}' changed to symlink or non-file",
                    active_path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot stat '{}': {e}", active_path.display())),
        }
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

/// Maximum accepted byte length for `state_dir/org-overlays.json` (`1 MiB`).
const MAX_ORG_OVERLAYS_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum number of `org_scope` entries stored in `org-overlays.json`.
const MAX_ORG_QUORUM_ROOTS_ENTRIES: usize = 64;
/// Persisted verified `OrgMdm` v2 forbid-only overlays filename.
const ORG_OVERLAYS_FILE: &str = "org-overlays.json";

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrgOverlaysFile {
    schema_ver: u32,
    overlays: BTreeMap<String, String>,
}

/// Arguments for `srx policy import`.
#[derive(Debug)]
pub struct PolicyImportArgs {
    pub bundle: Option<PathBuf>,
    pub roots: Option<PathBuf>,
    pub min_epoch: u64,
    pub check_smt: bool,
    pub cvc5_bin: Option<PathBuf>,
    pub cvc5_sha256: Option<String>,
    pub cvc5_timeout_ms: Option<u64>,
    pub via_daemon: bool,
    pub org_mdm: Option<PathBuf>,
    pub org_mdm_sig: Option<PathBuf>,
    pub verifying_key_hex: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub json: bool,
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn ensure_non_symlink_dir(dir: &Path, label: &str) -> Result<(), String> {
    validate_path_clean(dir, label)?;
    if let Ok(meta) = fs::symlink_metadata(dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "{label} '{}' must be a regular non-symlink directory",
            dir.display()
        ));
    }
    fs::create_dir_all(dir)
        .map_err(|e| format!("cannot create {label} '{}': {e}", dir.display()))?;
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| format!("cannot stat {label} '{}': {e}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "{label} '{}' must be a regular non-symlink directory",
            dir.display()
        ));
    }
    Ok(())
}

fn write_bytes_atomic_0600(out: &Path, bytes: &[u8]) -> Result<(), String> {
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
    ensure_non_symlink_dir(parent, "parent dir")?;
    let tmp = parent.join(format!(".org-{}.tmp", Uuid::now_v7()));
    let write_res = (|| -> Result<(), String> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600)
                .custom_flags(unix_o_nofollow() | unix_o_nonblock());
        }
        let mut file = opts
            .open(&tmp)
            .map_err(|e| format!("create temp file '{}': {e}", tmp.display()))?;
        file.write_all(bytes)
            .map_err(|e| format!("write temp file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod temp file: {e}"))?;
        }
        drop(file);
        fs::rename(&tmp, out).map_err(|e| format!("rename temp file to '{}': {e}", out.display()))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

fn write_json_atomic_0600<T: Serialize>(out: &Path, value: &T) -> Result<(), String> {
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|e| format!("serialize output JSON: {e}"))?;
    write_bytes_atomic_0600(out, &bytes)
}

pub(crate) fn load_quorum_roots_file(
    path: &Path,
) -> Result<BTreeMap<String, OrgQuorumTrustRoot>, String> {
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
        OrgAction::SignLease {
            lease_id,
            org_scope,
            signer_set_epoch,
            cost_center,
            principal_scope,
            budget_micro_usd,
            max_request_micro_usd,
            issued_ns,
            expires_ns,
            allow_local_fallback,
            key,
            out,
            json,
        } => {
            let signers = parse_key_specs(&[key], 1)?;
            let issued = issued_ns.unwrap_or_else(now_wall_ns);
            let mut lease = SpendLeaseV1 {
                schema_ver: SPEND_LEASE_V1_SCHEMA_VER,
                lease_id: lease_id.unwrap_or_else(|| Uuid::now_v7().to_string()),
                org_scope,
                signer_set_epoch,
                cost_center,
                principal_scope,
                budget_micro_usd,
                max_request_micro_usd,
                issued_ns: issued,
                expires_ns,
                allow_local_fallback,
                signature: srx_proto::OrgKeySig {
                    key_id: String::new(),
                    signature_hex: String::new(),
                },
            };
            lease.signature = sign_spend_lease_v1(&lease, &signers[0].0, &signers[0].1);
            let mut self_keys = BTreeMap::new();
            self_keys.insert(
                signers[0].0.clone(),
                signers[0].1.verifying_key().to_bytes(),
            );
            let self_root = OrgQuorumTrustRoot {
                signer_set_epoch,
                keys: self_keys,
            };
            verify_spend_lease_v1(&lease, &self_root, issued)
                .map_err(|e| format!("invalid SpendLeaseV1 parameters: {e}"))?;
            write_json_atomic_0600(&out, &lease)?;
            print_sign_report(
                &OrgSignReport {
                    kind: "lease",
                    out: out.display().to_string(),
                    signatures: 1,
                },
                json,
            )
        }
        OrgAction::SignPricing {
            org_scope,
            signer_set_epoch,
            revision_epoch,
            issued_ns,
            expires_ns,
            overrides_file,
            key,
            out,
            json,
        } => {
            const MAX_OVERRIDES_BYTES: u64 = 256 * 1024;
            let (file, _) =
                open_regular_nofollow(&overrides_file, "overrides JSON", MAX_OVERRIDES_BYTES)?;
            let mut raw = Vec::new();
            file.take(MAX_OVERRIDES_BYTES + 1)
                .read_to_end(&mut raw)
                .map_err(|e| format!("read overrides JSON: {e}"))?;
            if raw.len() as u64 > MAX_OVERRIDES_BYTES {
                return Err(format!(
                    "overrides JSON exceeds {MAX_OVERRIDES_BYTES} byte limit"
                ));
            }
            let overrides: BTreeMap<String, ModelPriceOverride> =
                serde_json::from_slice(&raw).map_err(|e| format!("invalid overrides JSON: {e}"))?;
            let signers = parse_key_specs(&[key], 1)?;
            let issued = issued_ns.unwrap_or_else(now_wall_ns);
            let mut card = PricingRateCardV1 {
                schema_ver: PRICING_RATE_CARD_V1_SCHEMA_VER,
                org_scope,
                signer_set_epoch,
                revision_epoch,
                issued_ns: issued,
                expires_ns,
                zero_byok_markup: true,
                overrides,
                signature: srx_proto::OrgKeySig {
                    key_id: String::new(),
                    signature_hex: String::new(),
                },
            };
            card.signature = sign_pricing_rate_card_v1(&card, &signers[0].0, &signers[0].1);
            let mut self_keys = BTreeMap::new();
            self_keys.insert(
                signers[0].0.clone(),
                signers[0].1.verifying_key().to_bytes(),
            );
            let self_root = OrgQuorumTrustRoot {
                signer_set_epoch,
                keys: self_keys,
            };
            verify_pricing_rate_card_v1(&card, &self_root, revision_epoch, issued)
                .map_err(|e| format!("invalid PricingRateCardV1 parameters: {e}"))?;
            write_json_atomic_0600(&out, &card)?;
            print_sign_report(
                &OrgSignReport {
                    kind: "pricing",
                    out: out.display().to_string(),
                    signatures: 1,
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
            check_smt,
            cvc5_bin,
            cvc5_sha256,
            cvc5_timeout_ms,
            json,
        } => {
            if cvc5_bin.is_some() != cvc5_sha256.is_some() {
                return Err("pass both --cvc5-bin and --cvc5-sha256 together".to_owned());
            }
            if (cvc5_bin.is_some() || cvc5_timeout_ms.is_some()) && !check_smt {
                return Err("--cvc5-* flags require --check-smt".to_owned());
            }
            if check_smt && !matches!(kind, OrgEnvelopeKind::Reload) {
                return Err("--check-smt is supported only with --kind reload".to_owned());
            }
            if let Some(ts) = now_ns
                && ts <= 0
            {
                return Err("--now-ns must be positive".to_owned());
            }
            let root_map = load_quorum_roots_file(&roots)?;
            let eval_ns = now_ns.unwrap_or_else(now_wall_ns);
            match kind {
                OrgEnvelopeKind::Reload => {
                    let env: OrgMdmEnvelopeV2 = read_envelope_json(&file, "OrgMdmEnvelopeV2")?;
                    if let Some(now) = now_ns
                        && env.not_after_ns <= now
                    {
                        return Err(format!(
                            "verify reload failed: envelope expired (not_after_ns={} <= now_ns={now})",
                            env.not_after_ns
                        ));
                    }
                    let root = root_map
                        .get(&env.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", env.org_scope))?;
                    if check_smt {
                        let pin = match (cvc5_bin, cvc5_sha256) {
                            (Some(binary_path), Some(expected_sha256_hex)) => {
                                Some(srx_verify::Cvc5BinaryPin {
                                    binary_path,
                                    expected_sha256_hex,
                                })
                            }
                            _ => None,
                        };
                        let has_pin = pin.is_some();
                        let cfg = srx_verify::Cvc5RunnerConfig {
                            pin,
                            timeout_ms: cvc5_timeout_ms
                                .unwrap_or(srx_verify::DEFAULT_CVC5_TIMEOUT_MS),
                            extra_args: if has_pin {
                                Vec::new()
                            } else {
                                vec!["--lang".to_owned(), "smt2".to_owned()]
                            },
                        };
                        let outcome = srx_verify::verify_org_mdm_v2_overlay_formal(
                            &env,
                            root,
                            min_epoch,
                            &cfg,
                            srx_proto::ChangeId([0u8; 16]),
                            srx_proto::Oid {
                                algo: srx_proto::RepoHashAlgo::Sha1,
                                bytes: [0u8; 32],
                            },
                            srx_proto::Sha384Digest([0u8; 48]),
                            "2026-01-01T00:00:00Z",
                            eval_ns.max(1),
                        )
                        .map_err(|e| format!("verify reload SMT failed: {e}"))?;
                        let disp = outcome.formal.report.disposition;
                        if disp == srx_proto::Disposition::Block {
                            return Err(format!(
                                "verify reload SMT blocked: {}",
                                outcome.formal.report.envelope.summary
                            ));
                        }
                        if has_pin && disp != srx_proto::Disposition::ShipEligible {
                            return Err(format!(
                                "verify reload pinned cvc5 did not prove unsat ({disp:?}): {}",
                                outcome.formal.report.envelope.summary
                            ));
                        }
                        print_verify_report(
                            &OrgVerifyReport {
                                ok: true,
                                kind: "reload",
                                org_scope: env.org_scope,
                                signer_set_epoch: env.signer_set_epoch,
                                policy_epoch: Some(env.policy_epoch),
                                immediate: None,
                                effective_after_ns: None,
                                smt2_sha256: Some(hex_lower(&outcome.formal.smt2_sha256)),
                                overlay_sha256: Some(hex_lower(&outcome.overlay_sha256)),
                                overlay_policy_count: Some(outcome.overlay_policy_count),
                                witness_checks_passed: Some(outcome.formal.witness_checks_passed),
                                obligations_checked: Some(outcome.formal.obligations_checked),
                                obligations_unsat: Some(outcome.formal.obligations_unsat),
                                solver_used: Some(outcome.formal.solver_used),
                                formal_disposition: Some(format!("{disp:?}")),
                                pricing_rev_sha256: None,
                                override_count: None,
                            },
                            json,
                        )
                    } else {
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
                                smt2_sha256: None,
                                overlay_sha256: None,
                                overlay_policy_count: None,
                                witness_checks_passed: None,
                                obligations_checked: None,
                                obligations_unsat: None,
                                solver_used: None,
                                formal_disposition: None,
                                pricing_rev_sha256: None,
                                override_count: None,
                            },
                            json,
                        )
                    }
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
                            smt2_sha256: None,
                            overlay_sha256: None,
                            overlay_policy_count: None,
                            witness_checks_passed: None,
                            obligations_checked: None,
                            obligations_unsat: None,
                            solver_used: None,
                            formal_disposition: None,
                            pricing_rev_sha256: None,
                            override_count: None,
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
                            smt2_sha256: None,
                            overlay_sha256: None,
                            overlay_policy_count: None,
                            witness_checks_passed: None,
                            obligations_checked: None,
                            obligations_unsat: None,
                            solver_used: None,
                            formal_disposition: None,
                            pricing_rev_sha256: None,
                            override_count: None,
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
                            smt2_sha256: None,
                            overlay_sha256: None,
                            overlay_policy_count: None,
                            witness_checks_passed: None,
                            obligations_checked: None,
                            obligations_unsat: None,
                            solver_used: None,
                            formal_disposition: None,
                            pricing_rev_sha256: None,
                            override_count: None,
                        },
                        json,
                    )
                }
                OrgEnvelopeKind::Lease => {
                    let lease: SpendLeaseV1 = read_envelope_json(&file, "SpendLeaseV1")?;
                    let root = root_map
                        .get(&lease.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", lease.org_scope))?;
                    verify_spend_lease_v1(&lease, root, eval_ns)
                        .map_err(|e| format!("verify lease failed: {e}"))?;
                    print_verify_report(
                        &OrgVerifyReport {
                            ok: true,
                            kind: "lease",
                            org_scope: lease.org_scope,
                            signer_set_epoch: lease.signer_set_epoch,
                            policy_epoch: None,
                            immediate: None,
                            effective_after_ns: None,
                            smt2_sha256: None,
                            overlay_sha256: None,
                            overlay_policy_count: None,
                            witness_checks_passed: None,
                            obligations_checked: None,
                            obligations_unsat: None,
                            solver_used: None,
                            formal_disposition: None,
                            pricing_rev_sha256: None,
                            override_count: None,
                        },
                        json,
                    )
                }
                OrgEnvelopeKind::Pricing => {
                    let card: PricingRateCardV1 = read_envelope_json(&file, "PricingRateCardV1")?;
                    let root = root_map
                        .get(&card.org_scope)
                        .ok_or_else(|| format!("no pinned root for '{}'", card.org_scope))?;
                    let rev_sha = verify_pricing_rate_card_v1(&card, root, min_epoch, eval_ns)
                        .map_err(|e| format!("verify pricing failed: {e}"))?;
                    print_verify_report(
                        &OrgVerifyReport {
                            ok: true,
                            kind: "pricing",
                            org_scope: card.org_scope,
                            signer_set_epoch: card.signer_set_epoch,
                            policy_epoch: Some(card.revision_epoch),
                            immediate: None,
                            effective_after_ns: None,
                            smt2_sha256: None,
                            overlay_sha256: None,
                            overlay_policy_count: None,
                            witness_checks_passed: None,
                            obligations_checked: None,
                            obligations_unsat: None,
                            solver_used: None,
                            formal_disposition: None,
                            pricing_rev_sha256: Some(rev_sha),
                            override_count: Some(card.overrides.len()),
                        },
                        json,
                    )
                }
            }
        }
    }
}

fn validate_forbid_overlay(scope: &str, payload: &str) -> Result<usize, String> {
    if payload.trim().is_empty() {
        return Err(format!("org overlay for '{scope}' is empty"));
    }
    if payload.len() > MAX_ORG_MDM_V2_CEDAR_BYTES {
        return Err(format!(
            "org overlay for '{scope}' exceeds {MAX_ORG_MDM_V2_CEDAR_BYTES} byte limit"
        ));
    }
    let metas = inspect_cedar_policies(payload)
        .map_err(|e| format!("invalid Cedar overlay for '{scope}': {e}"))?;
    if metas.is_empty() {
        return Err(format!(
            "org overlay for '{scope}' contains zero Cedar statements"
        ));
    }
    for meta in &metas {
        if !meta.is_forbid {
            return Err(format!(
                "org overlay for '{scope}' rejects non-forbid statement '{}'",
                meta.id
            ));
        }
    }
    Ok(metas.len())
}

fn load_existing_overlays(state_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = state_dir.join(ORG_OVERLAYS_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "org-overlays.json '{}' must be a regular non-symlink file",
                path.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("cannot stat '{}': {e}", path.display())),
    }
    let (file, _) = open_regular_nofollow(&path, "org-overlays.json", MAX_ORG_OVERLAYS_FILE_BYTES)?;
    let mut raw = Vec::new();
    file.take(MAX_ORG_OVERLAYS_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
    if raw.len() as u64 > MAX_ORG_OVERLAYS_FILE_BYTES {
        return Err(format!(
            "org-overlays.json '{}' exceeds {MAX_ORG_OVERLAYS_FILE_BYTES} byte limit",
            path.display()
        ));
    }
    let disk: OrgOverlaysFile =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid org-overlays.json: {e}"))?;
    if disk.schema_ver != 1 {
        return Err(format!(
            "unsupported org-overlays schema_ver {}",
            disk.schema_ver
        ));
    }
    if disk.overlays.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
        return Err(format!(
            "org-overlays.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
        ));
    }
    for (scope, payload) in &disk.overlays {
        validate_forbid_overlay(scope, payload)?;
    }
    Ok(disk.overlays)
}

fn decode_sig_64_bytes(sig_raw: &[u8]) -> Result<[u8; 64], String> {
    if sig_raw.len() == 64 {
        return sig_raw
            .try_into()
            .map_err(|_| "invalid 64-byte signature buffer".to_owned());
    }
    let sig_text = std::str::from_utf8(sig_raw)
        .map_err(|_| "--org-mdm-sig must be 64 raw bytes or 128 hex chars".to_owned())?
        .trim();
    if sig_text.len() != 128 || !sig_text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--org-mdm-sig must be 64 raw bytes or 128 hex chars".to_owned());
    }
    let mut out = [0u8; 64];
    for (idx, byte) in out.iter_mut().enumerate() {
        let pair = &sig_text[idx * 2..idx * 2 + 2];
        *byte =
            u8::from_str_radix(pair, 16).map_err(|_| "invalid hex in --org-mdm-sig".to_owned())?;
    }
    Ok(out)
}

/// Executes `srx policy import` for signed `OrgMdm` v2 quorum bundles or signed `OrgMdm` v1 files.
pub fn cmd_policy_import(args: PolicyImportArgs) -> Result<(), String> {
    let has_v2 = args.bundle.is_some();
    let has_v1 = args.org_mdm.is_some();
    if has_v2 == has_v1 {
        return Err("Specify exactly one of --bundle <path> or --org-mdm <path>.".to_owned());
    }

    if let Some(bundle_path) = args.bundle {
        if args.org_mdm_sig.is_some() || args.verifying_key_hex.is_some() {
            return Err(
                "--org-mdm-sig and --verifying-key-hex are only valid with --org-mdm.".to_owned(),
            );
        }
        let roots_path = args
            .roots
            .ok_or_else(|| "--roots is required with --bundle.".to_owned())?;
        if !args.check_smt
            && (args.cvc5_bin.is_some()
                || args.cvc5_sha256.is_some()
                || args.cvc5_timeout_ms.is_some())
        {
            return Err(
                "--cvc5-bin, --cvc5-sha256, and --cvc5-timeout-ms require --check-smt.".to_owned(),
            );
        }
        if args.cvc5_bin.is_some() != args.cvc5_sha256.is_some() {
            return Err("Pass both --cvc5-bin and --cvc5-sha256 together.".to_owned());
        }
        if args.check_smt
            && let Some(ms) = args.cvc5_timeout_ms
            && !(srx_verify::MIN_CVC5_TIMEOUT_MS..=srx_verify::MAX_CVC5_TIMEOUT_MS).contains(&ms)
        {
            return Err(format!(
                "--cvc5-timeout-ms must be between {} and {}",
                srx_verify::MIN_CVC5_TIMEOUT_MS,
                srx_verify::MAX_CVC5_TIMEOUT_MS
            ));
        }

        let root_map = load_quorum_roots_file(&roots_path)?;
        let env: OrgMdmEnvelopeV2 = read_envelope_json(&bundle_path, "OrgMdmEnvelopeV2")?;
        let now_ns = now_wall_ns();
        if env.not_after_ns <= now_ns {
            return Err(format!(
                "import rejected: bundle expired (not_after_ns={} <= now_ns={now_ns})",
                env.not_after_ns
            ));
        }
        let root = root_map
            .get(&env.org_scope)
            .ok_or_else(|| format!("no pinned root for '{}'", env.org_scope))?;

        let (smt2_sha256, formal_disposition, policy_count) = if args.check_smt {
            let pin = match (args.cvc5_bin, args.cvc5_sha256) {
                (Some(binary_path), Some(expected_sha256_hex)) => Some(srx_verify::Cvc5BinaryPin {
                    binary_path,
                    expected_sha256_hex,
                }),
                _ => None,
            };
            let has_pin = pin.is_some();
            let cfg = srx_verify::Cvc5RunnerConfig {
                pin,
                timeout_ms: args
                    .cvc5_timeout_ms
                    .unwrap_or(srx_verify::DEFAULT_CVC5_TIMEOUT_MS),
                extra_args: if has_pin {
                    Vec::new()
                } else {
                    vec!["--lang".to_owned(), "smt2".to_owned()]
                },
            };
            let outcome = srx_verify::verify_org_mdm_v2_overlay_formal(
                &env,
                root,
                args.min_epoch,
                &cfg,
                srx_proto::ChangeId([0u8; 16]),
                srx_proto::Oid {
                    algo: srx_proto::RepoHashAlgo::Sha1,
                    bytes: [0u8; 32],
                },
                srx_proto::Sha384Digest([0u8; 48]),
                "2026-01-01T00:00:00Z",
                now_ns.max(1),
            )
            .map_err(|e| format!("formal overlay verification failed: {e}"))?;
            let disp = outcome.formal.report.disposition;
            if disp == srx_proto::Disposition::Block {
                return Err(format!(
                    "formal overlay verification blocked: {}",
                    outcome.formal.report.envelope.summary
                ));
            }
            if has_pin && disp != srx_proto::Disposition::ShipEligible {
                return Err(format!(
                    "formal overlay pinned cvc5 did not prove unsat ({disp:?}): {}",
                    outcome.formal.report.envelope.summary
                ));
            }
            (
                Some(hex_lower(&outcome.formal.smt2_sha256)),
                Some(format!("{disp:?}")),
                outcome.overlay_policy_count,
            )
        } else {
            verify_org_mdm_v2(&env, root, args.min_epoch)
                .map_err(|e| format!("verify OrgMdmEnvelopeV2 failed: {e}"))?;
            let count = validate_forbid_overlay(&env.org_scope, &env.cedar_payload)?;
            (None, None, count)
        };
        let overlay_sha256 = hex_lower(&Sha256::digest(env.cedar_payload.as_bytes()));
        let dir = resolve_state_dir(args.state_dir)?;

        if args.via_daemon {
            let resp = send_admin_org_rpc(&dir, srx_proto::CMD_ORG_MDM_RELOAD, &env)?;
            if args.json {
                let mut obj = serde_json::json!({
                    "ok": true,
                    "mode": "org-mdm-v2",
                    "applied": "daemon",
                    "org_scope": env.org_scope,
                    "signer_set_epoch": resp.signer_set_epoch,
                    "policy_epoch": resp.active_policy_epoch,
                    "frozen": resp.frozen,
                    "overlay_policy_count": policy_count,
                    "overlay_sha256": overlay_sha256,
                });
                if let Some(m) = obj.as_object_mut() {
                    if let Some(sha) = smt2_sha256 {
                        m.insert("smt2_sha256".to_owned(), serde_json::Value::String(sha));
                    }
                    if let Some(disp) = formal_disposition {
                        m.insert(
                            "formal_disposition".to_owned(),
                            serde_json::Value::String(disp),
                        );
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&obj)
                        .map_err(|e| format!("serialize import report: {e}"))?
                );
            } else {
                println!(
                    "imported mode=org-mdm-v2 applied=daemon org_scope={} policy_epoch={} signer_set_epoch={} frozen={} overlay_sha256={overlay_sha256}",
                    env.org_scope, resp.active_policy_epoch, resp.signer_set_epoch, resp.frozen
                );
            }
            return Ok(());
        }

        ensure_non_symlink_dir(&dir, "state_dir")?;
        let db_path = dir.join("srx-kernel.db");
        let store = KernelStore::open(&db_path)
            .map_err(|e| format!("open kernel_db '{}': {e}", db_path.display()))?;
        let existing = store
            .get_org_policy_state(&env.org_scope)
            .map_err(|e| format!("read org_policy_state: {e}"))?;
        let effective_min_epoch = args
            .min_epoch
            .max(existing.as_ref().map_or(0, |r| r.policy_epoch));
        if env.policy_epoch < effective_min_epoch {
            return Err(format!(
                "policy_epoch rollback rejected: {} < {effective_min_epoch}",
                env.policy_epoch
            ));
        }
        if let Some(ref cur) = existing
            && env.signer_set_epoch < cur.signer_set_epoch
        {
            return Err(format!(
                "signer_set_epoch rollback rejected: {} < {}",
                env.signer_set_epoch, cur.signer_set_epoch
            ));
        }

        let mut overlays = load_existing_overlays(&dir)?;
        overlays.insert(env.org_scope.clone(), env.cedar_payload.clone());
        if overlays.len() > MAX_ORG_QUORUM_ROOTS_ENTRIES {
            return Err(format!(
                "org-overlays.json exceeds {MAX_ORG_QUORUM_ROOTS_ENTRIES} entries"
            ));
        }
        let overlay_vec: Vec<String> = overlays.values().cloned().collect();
        CedarPolicyEngine::with_forbid_overlays([0u8; 32], &overlay_vec)
            .map_err(|e| format!("compiled forbid overlay rejected: {e}"))?;
        let overlays_file = OrgOverlaysFile {
            schema_ver: 1,
            overlays,
        };
        let overlays_bytes = serde_json::to_vec_pretty(&overlays_file)
            .map_err(|e| format!("serialize org-overlays.json: {e}"))?;
        if overlays_bytes.len() as u64 > MAX_ORG_OVERLAYS_FILE_BYTES {
            return Err(format!(
                "org-overlays.json exceeds {MAX_ORG_OVERLAYS_FILE_BYTES} byte limit"
            ));
        }
        let overlays_path = dir.join(ORG_OVERLAYS_FILE);
        write_bytes_atomic_0600(&overlays_path, &overlays_bytes)?;

        let next_row = OrgPolicyStateRow {
            org_scope: env.org_scope.clone(),
            signer_set_epoch: env.signer_set_epoch,
            policy_epoch: env.policy_epoch,
            not_after_ns: env.not_after_ns,
            max_wall_ns: env.max_wall_ns,
            elapsed_wall_ns: existing.as_ref().map_or(0, |r| r.elapsed_wall_ns),
            freeze_active: existing.as_ref().is_some_and(|r| r.freeze_active),
            freeze_epoch: existing.as_ref().map_or(0, |r| r.freeze_epoch),
            updated_ns: now_ns,
        };
        store
            .upsert_org_policy_state(&next_row)
            .map_err(|e| format!("persist org_policy_state: {e}"))?;

        if args.json {
            let mut obj = serde_json::json!({
                "ok": true,
                "mode": "org-mdm-v2",
                "applied": "offline",
                "org_scope": env.org_scope,
                "signer_set_epoch": env.signer_set_epoch,
                "policy_epoch": env.policy_epoch,
                "freeze_active": next_row.freeze_active,
                "freeze_epoch": next_row.freeze_epoch,
                "overlay_policy_count": policy_count,
                "overlay_sha256": overlay_sha256,
                "overlays_path": overlays_path.display().to_string(),
            });
            if let Some(m) = obj.as_object_mut() {
                if let Some(sha) = smt2_sha256 {
                    m.insert("smt2_sha256".to_owned(), serde_json::Value::String(sha));
                }
                if let Some(disp) = formal_disposition {
                    m.insert(
                        "formal_disposition".to_owned(),
                        serde_json::Value::String(disp),
                    );
                }
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&obj)
                    .map_err(|e| format!("serialize import report: {e}"))?
            );
        } else {
            println!(
                "imported mode=org-mdm-v2 applied=offline org_scope={} policy_epoch={} signer_set_epoch={} overlay_sha256={overlay_sha256} path={}",
                env.org_scope,
                env.policy_epoch,
                env.signer_set_epoch,
                overlays_path.display()
            );
        }
        return Ok(());
    }

    // Mode B: signed OrgMdm v1 policy.
    if args.roots.is_some()
        || args.min_epoch > 0
        || args.check_smt
        || args.cvc5_bin.is_some()
        || args.cvc5_sha256.is_some()
        || args.cvc5_timeout_ms.is_some()
        || args.via_daemon
    {
        return Err(
            "--roots, --min-epoch, --check-smt, --cvc5-*, and --via-daemon are only valid with --bundle."
                .to_owned(),
        );
    }
    let org_mdm_path = args
        .org_mdm
        .ok_or_else(|| "missing required --org-mdm".to_owned())?;
    let sig_path = args
        .org_mdm_sig
        .ok_or_else(|| "--org-mdm-sig is required with --org-mdm.".to_owned())?;
    let vk_hex = args
        .verifying_key_hex
        .ok_or_else(|| "--verifying-key-hex is required with --org-mdm.".to_owned())?;

    let raw = crate::audit::read_bounded_nofollow(
        &org_mdm_path,
        MAX_ORG_MDM_POLICY_BYTES as u64,
        false,
        "--org-mdm",
    )?;
    let src = std::str::from_utf8(&raw)
        .map_err(|e| format!("OrgMdm policy {} is not UTF-8: {e}", org_mdm_path.display()))?;
    let axes = DefaultConfigResolver
        .resolve(Some(src), None, None, None, false)
        .map_err(|e| format!("OrgMdm validation failed: {e}"))?;
    let sig_raw = crate::audit::read_bounded_nofollow(&sig_path, 256, false, "--org-mdm-sig")?;
    let sig_bytes = decode_sig_64_bytes(&sig_raw)?;
    let vk_bytes = decode_hex_lower_32(&vk_hex, "--verifying-key-hex")?;
    if vk_bytes.iter().all(|&b| b == 0) {
        return Err("--verifying-key-hex must not be all zeros".to_owned());
    }
    let vk = VerifyingKey::from_bytes(&vk_bytes)
        .map_err(|e| format!("invalid Ed25519 verifying key: {e}"))?;
    if vk.is_weak() {
        return Err("--verifying-key-hex must not be a weak small-order Ed25519 key".to_owned());
    }
    let sig = Signature::from_bytes(&sig_bytes);
    let mut msg = Vec::with_capacity(MDM_SIGNATURE_DOMAIN.len() + raw.len());
    msg.extend_from_slice(MDM_SIGNATURE_DOMAIN);
    msg.extend_from_slice(&raw);
    vk.verify_strict(&msg, &sig)
        .map_err(|e| format!("OrgMdm Ed25519 signature verification failed: {e}"))?;

    let sha256 = hex_lower(&Sha256::digest(&raw));
    let dir = resolve_state_dir(args.state_dir)?;
    ensure_non_symlink_dir(&dir, "state_dir")?;
    let dest_policy = dir.join("org-mdm.json");
    let dest_sig = dir.join("org-mdm.sig");
    write_bytes_atomic_0600(&dest_policy, &raw)?;
    write_bytes_atomic_0600(&dest_sig, &sig_raw)?;

    if args.json {
        let obj = serde_json::json!({
            "ok": true,
            "mode": "org-mdm-v1",
            "applied": "offline",
            "sha256": sha256,
            "signature_verified": true,
            "autonomy": format!("{:?}", axes.autonomy),
            "sandbox": format!("{:?}", axes.sandbox),
            "egress": format!("{:?}", axes.egress),
            "org_mdm_path": dest_policy.display().to_string(),
            "org_mdm_sig_path": dest_sig.display().to_string(),
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&obj)
                .map_err(|e| format!("serialize import report: {e}"))?
        );
    } else {
        println!(
            "imported mode=org-mdm-v1 applied=offline sha256={sha256} autonomy={:?} sandbox={:?} egress={:?} path={}",
            axes.autonomy,
            axes.sandbox,
            axes.egress,
            dest_policy.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        PolicyImportArgs, cmd_advisory_import, cmd_policy_import, ensure_non_symlink_dir,
        hex_lower, validate_path_clean, write_bytes_atomic_0600,
    };
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::path::PathBuf;
    use uuid::Uuid;

    #[test]
    fn org_import_atomic_0600_symlink_and_timeout_guards() {
        let base = std::env::temp_dir().join(format!("srx-org-harden-{}", Uuid::now_v7()));
        let _ = fs::remove_dir_all(&base);
        assert!(ensure_non_symlink_dir(&base, "base").is_ok());

        // Non-directory file rejected by ensure_non_symlink_dir.
        let file_path = base.join("regular.txt");
        assert!(write_bytes_atomic_0600(&file_path, b"secret").is_ok());
        assert!(ensure_non_symlink_dir(&file_path, "regular").is_err());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&file_path)
                .map(|m| m.permissions().mode() & 0o777)
                .unwrap_or(0);
            assert_eq!(mode, 0o600);

            let link_file = base.join("link.txt");
            assert!(std::os::unix::fs::symlink(&file_path, &link_file).is_ok());
            assert!(write_bytes_atomic_0600(&link_file, b"nope").is_err());

            let link_dir = base.join("link-dir");
            assert!(std::os::unix::fs::symlink(&base, &link_dir).is_ok());
            assert!(ensure_non_symlink_dir(&link_dir, "link-dir").is_err());
            assert!(write_bytes_atomic_0600(&link_dir.join("out.txt"), b"nope").is_err());
        }

        // Invalid --cvc5-timeout-ms rejected before reading --bundle/--roots.
        for bad_timeout in [0u64, 999_999u64] {
            let res = cmd_policy_import(PolicyImportArgs {
                bundle: Some(PathBuf::from("/nonexistent/bundle.json")),
                roots: Some(PathBuf::from("/nonexistent/roots.json")),
                min_epoch: 0,
                check_smt: true,
                cvc5_bin: None,
                cvc5_sha256: None,
                cvc5_timeout_ms: Some(bad_timeout),
                via_daemon: false,
                org_mdm: None,
                org_mdm_sig: None,
                verifying_key_hex: None,
                state_dir: None,
                json: false,
            });
            assert!(res.is_err(), "expected error for timeout={bad_timeout}");
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cmd_policy_import_rejects_weak_small_order_ed25519_key() {
        let base = std::env::temp_dir().join(format!("srx-org-weak-{}", Uuid::now_v7()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let pol = base.join("org-mdm.toml");
        let sig = base.join("org-mdm.sig");
        fs::write(&pol, b"").unwrap_or_else(|e| panic!("write pol: {e}"));
        fs::write(&sig, [0u8; 64]).unwrap_or_else(|e| panic!("write sig: {e}"));
        let weak_vk_hex = format!("01{}", "00".repeat(31));
        let err = cmd_policy_import(PolicyImportArgs {
            bundle: None,
            roots: None,
            min_epoch: 0,
            check_smt: false,
            cvc5_bin: None,
            cvc5_sha256: None,
            cvc5_timeout_ms: None,
            via_daemon: false,
            org_mdm: Some(pol),
            org_mdm_sig: Some(sig),
            verifying_key_hex: Some(weak_vk_hex),
            state_dir: Some(base.clone()),
            json: false,
        })
        .err()
        .unwrap_or_else(|| panic!("expected weak key error"));
        assert!(err.contains("weak"), "unexpected error: {err}");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_path_clean_rejects_canonical_invisible_format_scalars() {
        for ch in ['\u{00AD}', '\u{200B}', '\u{3164}', '\u{FFF9}', '\u{E0001}'] {
            let p = PathBuf::from(format!("/tmp/org{ch}pol.toml"));
            assert!(
                validate_path_clean(&p, "policy").is_err(),
                "expected path rejection for U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn hardening_cmd_advisory_import_enforces_0400_and_rejects_symlinks() -> Result<(), String> {
        let base = std::env::temp_dir().join(format!("srx-org-advisory-{}", Uuid::now_v7()));
        let state_dir = base.join("state");
        fs::create_dir_all(&base).map_err(|e| format!("mkdir base: {e}"))?;
        let src = base.join("advisory.db");
        let payload = b"srx-advisory-fixture-payload";
        fs::write(&src, payload).map_err(|e| format!("write src: {e}"))?;
        let digest = hex_lower(&Sha256::digest(payload));

        cmd_advisory_import(&src, &state_dir, false)?;
        let active_path = state_dir.join("srx-advisory.db");
        let cas_path = state_dir.join("advisory-cas").join(format!("{digest}.db"));
        assert_eq!(
            fs::read(&active_path).map_err(|e| format!("read active: {e}"))?,
            payload
        );
        assert_eq!(
            fs::read(&cas_path).map_err(|e| format!("read cas: {e}"))?,
            payload
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let active_mode = fs::symlink_metadata(&active_path)
                .map_err(|e| format!("stat active: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            let cas_mode = fs::symlink_metadata(&cas_path)
                .map_err(|e| format!("stat cas: {e}"))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(active_mode, 0o400);
            assert_eq!(cas_mode, 0o400);

            let sentinel = base.join("sentinel.txt");
            let sentinel_body = b"DO-NOT-TOUCH";
            fs::write(&sentinel, sentinel_body).map_err(|e| format!("write sentinel: {e}"))?;

            // Symlinked active advisory DB must be rejected without touching sentinel.
            let sym_active_state = base.join("state-sym-active");
            fs::create_dir_all(&sym_active_state)
                .map_err(|e| format!("mkdir sym_active_state: {e}"))?;
            std::os::unix::fs::symlink(&sentinel, sym_active_state.join("srx-advisory.db"))
                .map_err(|e| format!("symlink active: {e}"))?;
            assert!(cmd_advisory_import(&src, &sym_active_state, false).is_err());
            assert_eq!(
                fs::read(&sentinel).map_err(|e| format!("read sentinel: {e}"))?,
                sentinel_body
            );

            // Symlinked CAS advisory file must be rejected without touching sentinel.
            let sym_cas_state = base.join("state-sym-cas");
            let sym_cas_dir = sym_cas_state.join("advisory-cas");
            fs::create_dir_all(&sym_cas_dir).map_err(|e| format!("mkdir sym_cas_dir: {e}"))?;
            std::os::unix::fs::symlink(&sentinel, sym_cas_dir.join(format!("{digest}.db")))
                .map_err(|e| format!("symlink cas: {e}"))?;
            assert!(cmd_advisory_import(&src, &sym_cas_state, false).is_err());
            assert_eq!(
                fs::read(&sentinel).map_err(|e| format!("read sentinel: {e}"))?,
                sentinel_body
            );
        }

        let _ = fs::remove_dir_all(&base);
        Ok(())
    }
}
