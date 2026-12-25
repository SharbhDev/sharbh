//! Read-only CLI subcommands for verifying, exporting, and reporting `srx-audit.db` (`DEF-002`).

use crate::{default_state_dir, print_or_json};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_kernel::{
    AuditCategory, AuditLedger, ConfigResolver, DefaultConfigResolver, FinOpsBucket, FinOpsExtV1,
    FsMdmPolicyLoader, MAX_FINOPS_COST_CENTER_BYTES, MdmPolicyLoader, to_jcs,
};
use srx_policy::{
    CEDAR_BASELINE_POLICIES_SRC, CEDAR_SCHEMA_SRC, LinearSecretMatcher, SecretMatcher,
    sha256_hex_lower, sha256_hex_lower_reader, sign_dsse_envelope_from_seed,
    verify_single_dsse_ed25519,
};
use srx_proto::HubDsseEnvelope;
use srx_sandbox::run_doctor_probes;
use srx_store::{AuditExportQuery, AuditExportRow, AuditStore, AuditTable};
use srx_sys::{ConfinedDir, NativeFs};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const EXPECTED_AUDIT_TABLES: usize = 7;
const EXPECTED_AUDIT_TRIGGERS: usize = 14;
const MAX_ADVISORY_DB_BYTES: u64 = 512 * 1024 * 1024;
const MAX_REDACT_DEPTH: usize = 64;
const MAX_EXPORT_TABLES: usize = 16;
pub(crate) const MAX_SIGNING_KEY_BYTES: u64 = 256;
const MAX_BUNDLE_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DSSE_STATEMENT_BYTES: usize = 2 * 1024 * 1024;
const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
const IN_TOTO_DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const SHARBH_AUDIT_EXPORT_PREDICATE_V1: &str = "https://sharbh.dev/attestation/audit-export/v1";
const SHARBH_AUDIT_ROI_PREDICATE_V1: &str = "https://sharbh.dev/attestation/audit-roi/v1";
const SHARBH_AGENT_SESSION_PREDICATE_V1: &str = "https://sharbh.dev/attestation/agent-session/v1";
const MAX_MCP_SERVER_DIGESTS: usize = 64;
const MAX_RATE_CARD_BYTES: u64 = 64 * 1024;
const MAX_MICRO_USD_PER_1K: u64 = 1_000_000_000;
const ROI_DISCLOSURE: &str = "API-Only Avoided Spend; Excludes Local Hardware/Power";

/// Portable offline `in-toto` v1 + `DSSE v1 PAE Ed25519` audit export bundle (`V-INV-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditProofBundleV1 {
    pub schema_version: u32,
    pub offline_only: bool,
    pub key_id: String,
    pub verifying_key_hex: String,
    pub envelope: HubDsseEnvelope,
}

#[cfg(unix)]
pub(crate) const fn unix_o_nofollow() -> i32 {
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
pub(crate) const fn unix_o_nonblock() -> i32 {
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

pub(crate) fn is_unsafe_path_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{200B}'..='\u{200F}'
                | '\u{061C}'
                | '\u{00AD}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

pub(crate) fn check_optional_state_dir(dir: &Path) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(format!("state directory check failed: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!(
            "state directory '{}' must be a regular non-symlink directory",
            dir.display()
        ));
    }
    Ok(true)
}

/// Subcommands under `srx audit`.
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// Verify schema tables, abort triggers, and all seven hash chains.
    Verify {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        from_seq: u64,
        #[arg(long)]
        to_seq: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Print recent secret-scrubbed audit events in chronological order.
    Tail {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Verify hash chains and export redacted rows as JSONL, JSON, or DSSE bundle.
    Export {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long = "table")]
        tables: Vec<String>,
        #[arg(long, default_value_t = 1)]
        since_seq: u64,
        #[arg(long)]
        until_seq: Option<u64>,
        #[arg(long)]
        change_id: Option<String>,
        #[arg(long, default_value_t = 1000)]
        limit: usize,
        #[arg(long, default_value = "jsonl")]
        format: String,
        /// Query the live srxd daemon over IPC instead of reading SQLite directly.
        #[arg(long)]
        via_daemon: bool,
        /// Path to a 32-byte raw or 64-hex Ed25519 signing seed (`--format dsse-bundle`).
        #[arg(long)]
        signing_key: Option<PathBuf>,
        /// Key identifier embedded in the DSSE signature entry.
        #[arg(long, default_value = "org-audit-1")]
        key_id: String,
        /// Optional output path (mode 0600 on Unix).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify an offline in-toto v1 + DSSE Ed25519 audit proof bundle.
    VerifyBundle {
        /// Path to the JSON bundle file.
        path: PathBuf,
        /// Optional pinned lowercase hex Ed25519 verifying key.
        #[arg(long)]
        verifying_key_hex: Option<String>,
        #[arg(long)]
        json: bool,
        /// Print a sanitized GitHub-Flavored Markdown summary table (conflicts with --json).
        #[arg(long, conflicts_with = "json")]
        markdown: bool,
    },
    /// Print a read-only confinement and audit integrity summary report.
    Report {
        #[arg(long)]
        state_dir: Option<PathBuf>,
        #[arg(long)]
        json: bool,
        /// Query the running srxd daemon over client IPC instead of reading local files directly.
        #[arg(long)]
        via_daemon: bool,
    },
    /// Compute a local three-bucket FinOps savings receipt from verified compute_receipts rows.
    Roi(Box<AuditRoiArgs>),
    /// Emit a strict-allowlist V-INV-21 in-toto v1 + DSSE PR receipt.
    PrReceipt(Box<AuditPrReceiptArgs>),
}

/// CLI arguments for `srx audit pr-receipt` (`V-INV-21`, strict metadata allowlist).
#[derive(Debug, clap::Args)]
pub struct AuditPrReceiptArgs {
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Git commit OID (40 or 64 lowercase hexadecimal characters).
    #[arg(long)]
    pub commit_oid: String,
    /// Optional ChangeId filter (32 lowercase hexadecimal characters).
    #[arg(long)]
    pub change_id: Option<String>,
    /// Repeatable pinned MCP server SHA-256 digest (64 lowercase hexadecimal characters).
    #[arg(long = "mcp-digest")]
    pub mcp_digests: Vec<String>,
    /// Mode-0600 Ed25519 signing seed (32 raw bytes or 64 hex chars).
    #[arg(long)]
    pub signing_key: PathBuf,
    /// Key identifier embedded in the DSSE signature entry.
    #[arg(long, default_value = "org-pr-1")]
    pub key_id: String,
    /// Query active digests and confinement axes from the live srxd daemon.
    #[arg(long)]
    pub via_daemon: bool,
    /// Optional output path (mode 0600 on Unix).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Optional SEAM-04 cost_center filter (1..=64 bytes, no control or BiDi chars).
    #[arg(long)]
    pub cost_center: Option<String>,
    #[arg(long)]
    pub json: bool,
}

/// CLI arguments for `srx verify pr-receipt` (`V-INV-21` offline verifier).
#[derive(Debug, clap::Args)]
pub struct VerifyPrReceiptArgs {
    /// Path to the JSON PR receipt bundle file.
    pub path: PathBuf,
    /// Optional pinned lowercase hex Ed25519 verifying key.
    #[arg(long)]
    pub verifying_key_hex: Option<String>,
    /// Optional expected Git commit OID (40 or 64 lowercase hex chars).
    #[arg(long)]
    pub expected_commit: Option<String>,
    /// Fail unless oracle_verdict equals "pass".
    #[arg(long)]
    pub require_pass: bool,
    #[arg(long)]
    pub json: bool,
    /// Print a sanitized GitHub-Flavored Markdown summary table (conflicts with --json).
    #[arg(long, conflicts_with = "json")]
    pub markdown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfinementAxesSummary {
    autonomy_mode: String,
    sandbox_tier: String,
    egress_tier: String,
    sandbox_backend: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentSessionPredicateV1 {
    schema_version: u32,
    spec_id: String,
    srx_version: String,
    commit_oid: String,
    change_id_hex: Option<String>,
    confinement_axes: ConfinementAxesSummary,
    policy_bundle_sha256: String,
    org_mdm_sha256: Option<String>,
    advisory_db_sha256: Option<String>,
    mcp_server_digests: Vec<String>,
    oracle_verdict: String,
    oracle_receipts_count: u64,
    verify_receipts_count: u64,
    audit_chain_heads: BTreeMap<String, String>,
    telemetry_sent: bool,
    zero_raw_prompts: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrReceiptSubjectDigestV1 {
    #[serde(rename = "gitCommit")]
    git_commit: String,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PrReceiptSubjectV1 {
    name: String,
    digest: PrReceiptSubjectDigestV1,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentSessionStatementV1 {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<PrReceiptSubjectV1>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: AgentSessionPredicateV1,
}

fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_commit_oid(s: &str) -> bool {
    is_lower_hex(s, 40) || is_lower_hex(s, 64)
}

fn is_safe_ascii_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

fn classify_oracle_verdict(
    oracle_rows: &[AuditExportRow],
    verify_rows: &[AuditExportRow],
) -> String {
    if oracle_rows.is_empty() && verify_rows.is_empty() {
        return "not_run".to_owned();
    }
    let mut passed: u64 = 0;
    let mut failed: u64 = 0;

    for row in verify_rows {
        let Some(rec) = row.record.as_object() else {
            failed = failed.saturating_add(1);
            continue;
        };
        if rec.get("read_only_ok").and_then(Value::as_bool) == Some(false) {
            failed = failed.saturating_add(1);
            continue;
        }
        let verdict = rec
            .get("verdict")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase());
        match verdict.as_deref() {
            Some("pass" | "passed" | "allow" | "ok") => passed = passed.saturating_add(1),
            _ => failed = failed.saturating_add(1),
        }
    }

    for row in oracle_rows {
        let verdict_raw = row
            .record
            .as_object()
            .and_then(|o| o.get("verdict_jcs"))
            .and_then(Value::as_str);
        let Some(raw) = verdict_raw else {
            failed = failed.saturating_add(1);
            continue;
        };
        let Ok(parsed) = serde_json::from_str::<Value>(raw) else {
            failed = failed.saturating_add(1);
            continue;
        };
        let Some(obj) = parsed.as_object() else {
            failed = failed.saturating_add(1);
            continue;
        };
        if obj.get("passed").and_then(Value::as_bool) == Some(true) {
            passed = passed.saturating_add(1);
        } else if obj.get("passed").and_then(Value::as_bool) == Some(false) {
            failed = failed.saturating_add(1);
        } else {
            let status = obj
                .get("verdict")
                .or_else(|| obj.get("status"))
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            match status.as_deref() {
                Some("pass" | "passed" | "ok") => passed = passed.saturating_add(1),
                _ => failed = failed.saturating_add(1),
            }
        }
    }

    if passed > 0 && failed == 0 {
        "pass".to_owned()
    } else if failed > 0 && passed == 0 {
        "fail".to_owned()
    } else if passed > 0 && failed > 0 {
        "mixed".to_owned()
    } else {
        "fail".to_owned()
    }
}

fn validate_pr_receipt_predicate(pred: &AgentSessionPredicateV1) -> Result<(), String> {
    if pred.schema_version != 1 {
        return Err(format!(
            "unsupported PR receipt predicate schema_version {}",
            pred.schema_version
        ));
    }
    if pred.spec_id != "V-INV-21" {
        return Err("PR receipt predicate spec_id must equal 'V-INV-21'".to_owned());
    }
    if pred.telemetry_sent {
        return Err("PR receipt predicate must set telemetry_sent=false".to_owned());
    }
    if !pred.zero_raw_prompts {
        return Err("PR receipt predicate must set zero_raw_prompts=true".to_owned());
    }
    if !is_valid_commit_oid(&pred.commit_oid) {
        return Err("commit_oid must be 40 or 64 lowercase hexadecimal characters".to_owned());
    }
    if let Some(ref cid) = pred.change_id_hex
        && !is_lower_hex(cid, 32)
    {
        return Err("change_id_hex must be 32 lowercase hexadecimal characters".to_owned());
    }
    if !is_safe_ascii_token(&pred.srx_version) {
        return Err("srx_version contains invalid characters".to_owned());
    }
    if !is_safe_ascii_token(&pred.confinement_axes.autonomy_mode)
        || !is_safe_ascii_token(&pred.confinement_axes.sandbox_tier)
        || !is_safe_ascii_token(&pred.confinement_axes.egress_tier)
        || !is_safe_ascii_token(&pred.confinement_axes.sandbox_backend)
    {
        return Err("confinement_axes contains invalid token characters".to_owned());
    }
    if !is_lower_hex(&pred.policy_bundle_sha256, 64) {
        return Err("policy_bundle_sha256 must be 64 lowercase hexadecimal characters".to_owned());
    }
    if let Some(ref mdm) = pred.org_mdm_sha256
        && !is_lower_hex(mdm, 64)
    {
        return Err("org_mdm_sha256 must be 64 lowercase hexadecimal characters".to_owned());
    }
    if let Some(ref adv) = pred.advisory_db_sha256
        && !is_lower_hex(adv, 64)
    {
        return Err("advisory_db_sha256 must be 64 lowercase hexadecimal characters".to_owned());
    }
    if pred.mcp_server_digests.len() > MAX_MCP_SERVER_DIGESTS {
        return Err(format!(
            "mcp_server_digests count ({}) exceeds limit {MAX_MCP_SERVER_DIGESTS}",
            pred.mcp_server_digests.len()
        ));
    }
    for digest in &pred.mcp_server_digests {
        if !is_lower_hex(digest, 64) {
            return Err(
                "each mcp_server_digests entry must be 64 lowercase hexadecimal characters"
                    .to_owned(),
            );
        }
    }
    if !matches!(
        pred.oracle_verdict.as_str(),
        "pass" | "fail" | "not_run" | "mixed"
    ) {
        return Err(format!(
            "invalid oracle_verdict '{}'; expected pass, fail, not_run, or mixed",
            pred.oracle_verdict
        ));
    }
    if pred.audit_chain_heads.len() != AuditTable::ALL.len() {
        return Err(format!(
            "audit_chain_heads must contain exactly {} entries",
            AuditTable::ALL.len()
        ));
    }
    for table in AuditTable::ALL {
        let key = table.as_str();
        let Some(head) = pred.audit_chain_heads.get(key) else {
            return Err(format!("audit_chain_heads missing table '{key}'"));
        };
        if !is_lower_hex(head, 64) {
            return Err(format!(
                "audit_chain_heads['{key}'] must be 64 lowercase hexadecimal characters"
            ));
        }
    }
    Ok(())
}

fn cmd_audit_pr_receipt(args: AuditPrReceiptArgs) -> Result<(), String> {
    if !is_valid_commit_oid(&args.commit_oid) {
        return Err("--commit-oid must be 40 or 64 lowercase hexadecimal characters".to_owned());
    }
    if let Some(ref cid) = args.change_id
        && !is_lower_hex(cid, 32)
    {
        return Err("--change-id must be 32 lowercase hexadecimal characters".to_owned());
    }
    if args.key_id.trim().is_empty()
        || args.key_id.len() > 128
        || args.key_id.chars().any(is_unsafe_path_char)
    {
        return Err("--key-id must be 1..=128 characters without control or BiDi chars".to_owned());
    }
    if let Some(ref cc) = args.cost_center
        && (cc.is_empty()
            || cc.len() > MAX_FINOPS_COST_CENTER_BYTES
            || cc.chars().any(is_unsafe_path_char))
    {
        return Err(format!(
            "--cost-center must be 1..={MAX_FINOPS_COST_CENTER_BYTES} bytes without control or BiDi chars"
        ));
    }
    let mut mcp_set = BTreeSet::new();
    for digest in &args.mcp_digests {
        if !is_lower_hex(digest, 64) {
            return Err("--mcp-digest must be 64 lowercase hexadecimal characters".to_owned());
        }
        mcp_set.insert(digest.clone());
    }
    if mcp_set.len() > MAX_MCP_SERVER_DIGESTS {
        return Err(format!(
            "--mcp-digest count ({}) exceeds limit {MAX_MCP_SERVER_DIGESTS}",
            mcp_set.len()
        ));
    }
    let mcp_server_digests: Vec<String> = mcp_set.into_iter().collect();

    let dir = validate_state_dir(args.state_dir.clone())?;
    let db_path = resolve_audit_db(Some(dir.clone()))?;
    let store = AuditStore::open_read_only(&db_path).map_err(|e| e.to_string())?;
    let tables = store.table_count().map_err(|e| e.to_string())?;
    let triggers = store.trigger_count().map_err(|e| e.to_string())?;
    if tables < EXPECTED_AUDIT_TABLES || triggers < EXPECTED_AUDIT_TRIGGERS {
        return Err(format!(
            "audit integrity check failed: tables={tables} (expected >= {EXPECTED_AUDIT_TABLES}), triggers={triggers} (expected >= {EXPECTED_AUDIT_TRIGGERS})"
        ));
    }
    let summaries = store
        .verify_all_chains()
        .map_err(|e| format!("audit hash chain verification failed: {e}"))?;
    let mut audit_chain_heads = BTreeMap::new();
    for s in &summaries {
        audit_chain_heads.insert(s.table.as_str().to_owned(), s.head_hash_hex.clone());
    }

    let oracle_report = store
        .export_verified(&AuditExportQuery {
            tables: vec![AuditTable::OracleReceipts],
            since_seq: 1,
            until_seq: None,
            change_id_hex: args.change_id.clone(),
            max_rows: 10_000,
        })
        .map_err(|e| format!("export verified oracle_receipts failed: {e}"))?;
    let verify_report = store
        .export_verified(&AuditExportQuery {
            tables: vec![AuditTable::VerifyReceipts],
            since_seq: 1,
            until_seq: None,
            change_id_hex: args.change_id.clone(),
            max_rows: 10_000,
        })
        .map_err(|e| format!("export verified verify_receipts failed: {e}"))?;
    let oracle_verdict = classify_oracle_verdict(&oracle_report.rows, &verify_report.rows);

    let (policy_bundle_sha256, org_mdm_sha256, advisory_db_sha256, confinement_axes) =
        if args.via_daemon {
            let dto: srx_proto::DiagBundleDto = crate::client::rpc_call_empty(
                &dir,
                srx_proto::SocketPlane::Client,
                srx_proto::CMD_DIAG_BUNDLE,
            )?;
            (
                dto.policy_bundle_sha256,
                dto.org_mdm_sha256,
                dto.advisory_db_sha256,
                ConfinementAxesSummary {
                    autonomy_mode: format!("{:?}", dto.autonomy_mode),
                    sandbox_tier: format!("{:?}", dto.sandbox_tier),
                    egress_tier: format!("{:?}", dto.egress_tier),
                    sandbox_backend: dto.sandbox_backend,
                },
            )
        } else {
            let mdm_jcs = FsMdmPolicyLoader::os_default()
                .load_org_policy()
                .map_err(|e| e.to_string())?;
            let axes = DefaultConfigResolver
                .resolve(mdm_jcs.as_deref(), None, None, None, false)
                .map_err(|e| e.to_string())?;
            let doctor = run_doctor_probes();
            let (policy_sha, mdm_sha, adv_sha) = resolve_dsse_digests(false, None, &dir)?;
            (
                policy_sha,
                mdm_sha,
                adv_sha,
                ConfinementAxesSummary {
                    autonomy_mode: format!("{:?}", axes.autonomy),
                    sandbox_tier: format!("{:?}", axes.sandbox),
                    egress_tier: format!("{:?}", axes.egress),
                    sandbox_backend: doctor.backend_id.to_owned(),
                },
            )
        };

    let predicate = AgentSessionPredicateV1 {
        schema_version: 1,
        spec_id: "V-INV-21".to_owned(),
        srx_version: env!("CARGO_PKG_VERSION").to_owned(),
        commit_oid: args.commit_oid,
        change_id_hex: args.change_id,
        confinement_axes,
        policy_bundle_sha256,
        org_mdm_sha256,
        advisory_db_sha256,
        mcp_server_digests,
        oracle_verdict: oracle_verdict.clone(),
        oracle_receipts_count: oracle_report.rows.len() as u64,
        verify_receipts_count: verify_report.rows.len() as u64,
        audit_chain_heads,
        telemetry_sent: false,
        zero_raw_prompts: true,
    };
    validate_pr_receipt_predicate(&predicate)?;

    let predicate_jcs = to_jcs(&serde_json::to_value(&predicate).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let predicate_sha256 = sha256_hex_lower(predicate_jcs.as_bytes());
    let statement = AgentSessionStatementV1 {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        subject: vec![PrReceiptSubjectV1 {
            name: "git-commit".to_owned(),
            digest: PrReceiptSubjectDigestV1 {
                git_commit: predicate.commit_oid.clone(),
                sha256: predicate_sha256.clone(),
            },
        }],
        predicate_type: SHARBH_AGENT_SESSION_PREDICATE_V1.to_owned(),
        predicate,
    };
    let statement_val = serde_json::to_value(&statement).map_err(|e| e.to_string())?;
    let statement_jcs = to_jcs(&statement_val).map_err(|e| e.to_string())?;

    let mut key_bytes = read_bounded_nofollow(
        &args.signing_key,
        MAX_SIGNING_KEY_BYTES,
        true,
        "--signing-key",
    )?;
    let seed_res = decode_signing_seed(&key_bytes);
    key_bytes.fill(0);
    std::hint::black_box(&key_bytes);
    let mut seed = seed_res?;

    let sign_res = sign_dsse_envelope_from_seed(
        IN_TOTO_DSSE_PAYLOAD_TYPE,
        statement_jcs.as_bytes(),
        &args.key_id,
        &seed,
    );
    seed.fill(0);
    std::hint::black_box(&seed);
    let (envelope, verifying_key_hex) =
        sign_res.map_err(|e| format!("failed to sign DSSE PR receipt: {e}"))?;

    let bundle = AuditProofBundleV1 {
        schema_version: 1,
        offline_only: true,
        key_id: args.key_id,
        verifying_key_hex,
        envelope,
    };
    let serialized = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    if let Some(out_path) = args.out.as_deref() {
        crate::diag::write_bundle_nofollow(out_path, serialized.as_bytes())?;
    }
    if args.json || args.out.is_none() {
        println!("{serialized}");
    } else if let Some(out_path) = args.out.as_deref() {
        println!(
            "OK: V-INV-21 PR receipt written to {} (commit={} verdict={} sha256={})",
            out_path.display(),
            statement.predicate.commit_oid,
            oracle_verdict,
            predicate_sha256
        );
    }
    Ok(())
}

/// Verifies an offline `V-INV-21` `in-toto` v1 + `DSSE` PR provenance receipt (`srx verify pr-receipt`).
pub fn cmd_verify_pr_receipt(args: VerifyPrReceiptArgs) -> Result<ExitCode, String> {
    let bytes = read_bounded_nofollow(
        &args.path,
        MAX_BUNDLE_FILE_BYTES,
        false,
        "PR receipt bundle",
    )?;
    let bundle: AuditProofBundleV1 = serde_json::from_slice(&bytes)
        .map_err(|e| format!("invalid PR receipt bundle JSON: {e}"))?;
    if bundle.schema_version != 1 {
        return Err(format!(
            "unsupported PR receipt bundle schema_version {}",
            bundle.schema_version
        ));
    }
    if !bundle.offline_only {
        return Err("PR receipt bundle must set offline_only=true".to_owned());
    }
    if let Some(ref expected) = args.expected_commit
        && !is_valid_commit_oid(expected)
    {
        return Err(
            "--expected-commit must be 40 or 64 lowercase hexadecimal characters".to_owned(),
        );
    }
    let (effective_vk, pinned_key_verified) = match args.verifying_key_hex.as_deref() {
        Some(pinned) => {
            if !is_lower_hex(pinned, 64) {
                return Err(
                    "--verifying-key-hex must be 64 lowercase hexadecimal characters".to_owned(),
                );
            }
            if bundle.verifying_key_hex != pinned {
                return Err("bundle verifying_key_hex does not match pinned key".to_owned());
            }
            (pinned, true)
        }
        None => (bundle.verifying_key_hex.as_str(), false),
    };
    let payload_bytes = verify_single_dsse_ed25519(
        IN_TOTO_DSSE_PAYLOAD_TYPE,
        &bundle.envelope,
        &bundle.key_id,
        effective_vk,
        MAX_DSSE_STATEMENT_BYTES,
    )
    .map_err(|e| format!("DSSE signature verification failed: {e}"))?;

    let statement: AgentSessionStatementV1 = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid V-INV-21 in-toto statement (strict allowlist): {e}"))?;
    if statement.statement_type != IN_TOTO_STATEMENT_V1 {
        return Err("unexpected in-toto statement _type".to_owned());
    }
    if statement.predicate_type != SHARBH_AGENT_SESSION_PREDICATE_V1 {
        return Err("unexpected in-toto predicateType".to_owned());
    }
    if statement.subject.len() != 1 {
        return Err("V-INV-21 statement must contain exactly one subject entry".to_owned());
    }
    let subject = &statement.subject[0];
    if subject.name != "git-commit" {
        return Err("V-INV-21 subject name must equal 'git-commit'".to_owned());
    }
    validate_pr_receipt_predicate(&statement.predicate)?;
    if subject.digest.git_commit != statement.predicate.commit_oid {
        return Err("subject gitCommit digest does not match predicate commit_oid".to_owned());
    }
    let predicate_jcs =
        to_jcs(&serde_json::to_value(&statement.predicate).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let actual_sha256 = sha256_hex_lower(predicate_jcs.as_bytes());
    if subject.digest.sha256 != actual_sha256 {
        return Err("subject digest.sha256 mismatch against predicate".to_owned());
    }
    if let Some(ref expected) = args.expected_commit
        && statement.predicate.commit_oid != *expected
    {
        return Err(format!(
            "PR receipt commit_oid ({}) does not match expected ({expected})",
            statement.predicate.commit_oid
        ));
    }
    if args.require_pass && statement.predicate.oracle_verdict != "pass" {
        return Err(format!(
            "PR receipt oracle_verdict is '{}' (expected 'pass')",
            statement.predicate.oracle_verdict
        ));
    }

    let payload = json!({
        "ok": true,
        "spec_id": statement.predicate.spec_id,
        "key_id": bundle.key_id,
        "verifying_key_hex": effective_vk,
        "pinned_key_verified": pinned_key_verified,
        "commit_oid": statement.predicate.commit_oid,
        "change_id_hex": statement.predicate.change_id_hex,
        "oracle_verdict": statement.predicate.oracle_verdict,
        "oracle_receipts_count": statement.predicate.oracle_receipts_count,
        "verify_receipts_count": statement.predicate.verify_receipts_count,
        "predicate_sha256": actual_sha256,
        "policy_bundle_sha256": statement.predicate.policy_bundle_sha256,
        "org_mdm_sha256": statement.predicate.org_mdm_sha256,
        "advisory_db_sha256": statement.predicate.advisory_db_sha256,
        "mcp_server_digests": statement.predicate.mcp_server_digests,
        "confinement_axes": statement.predicate.confinement_axes,
        "audit_chain_heads": statement.predicate.audit_chain_heads,
        "telemetry_sent": statement.predicate.telemetry_sent,
        "zero_raw_prompts": statement.predicate.zero_raw_prompts,
    });
    let human = format!(
        "OK: V-INV-21 PR receipt verified (key_id={} pinned={} commit={} verdict={} sha256={})",
        sanitize_terminal_text(&bundle.key_id),
        pinned_key_verified,
        statement.predicate.commit_oid,
        statement.predicate.oracle_verdict,
        actual_sha256
    );
    if args.markdown {
        let md = format!(
            "### Sharbh V-INV-21 PR Provenance Receipt\n\n\
| Field | Value |\n\
| :--- | :--- |\n\
| Status | `VERIFIED` |\n\
| Spec | `V-INV-21` (`{SHARBH_AGENT_SESSION_PREDICATE_V1}`) |\n\
| Commit OID | `{}` |\n\
| Oracle Verdict | `{}` (oracle={}, verify={}) |\n\
| Confinement Axes | `autonomy={} sandbox={} egress={} backend={}` |\n\
| Pinned Key Verified | `{pinned_key_verified}` (key_id=`{}`) |\n\
| Policy Bundle SHA-256 | `{}` |\n\
| OrgMdm SHA-256 | `{}` |\n\
| Advisory DB SHA-256 | `{}` |\n\
| Pinned MCP Digests | `{}` |\n\
| Audit Chain Heads | `{}/{}` verified |\n\
| Predicate SHA-256 | `{actual_sha256}` |\n\
| Privacy & Telemetry | `zero_raw_prompts=true`, `telemetry_sent=false` |",
            escape_md_cell(&statement.predicate.commit_oid),
            escape_md_cell(&statement.predicate.oracle_verdict),
            statement.predicate.oracle_receipts_count,
            statement.predicate.verify_receipts_count,
            escape_md_cell(&statement.predicate.confinement_axes.autonomy_mode),
            escape_md_cell(&statement.predicate.confinement_axes.sandbox_tier),
            escape_md_cell(&statement.predicate.confinement_axes.egress_tier),
            escape_md_cell(&statement.predicate.confinement_axes.sandbox_backend),
            escape_md_cell(&bundle.key_id),
            escape_md_cell(&statement.predicate.policy_bundle_sha256),
            escape_md_cell(
                statement
                    .predicate
                    .org_mdm_sha256
                    .as_deref()
                    .unwrap_or("none")
            ),
            escape_md_cell(
                statement
                    .predicate
                    .advisory_db_sha256
                    .as_deref()
                    .unwrap_or("none")
            ),
            statement.predicate.mcp_server_digests.len(),
            statement.predicate.audit_chain_heads.len(),
            AuditTable::ALL.len(),
        );
        println!("{md}");
        return Ok(ExitCode::SUCCESS);
    }
    print_or_json(&payload, args.json, &human)?;
    Ok(ExitCode::SUCCESS)
}

fn escape_md_cell(raw: &str) -> String {
    let clean = sanitize_terminal_text(raw);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '|' | '`' | '<' | '>' | '[' | ']' | '\\' => out.push(' '),
            c => out.push(c),
        }
    }
    out.trim().to_owned()
}

fn format_micro_usd_dollars(micro: u64) -> String {
    let dollars = micro / 1_000_000;
    let frac = micro % 1_000_000;
    format!("${dollars}.{frac:06}")
}

/// CLI arguments for `srx audit roi` (offline, zero telemetry, zero BYOK markup).
#[derive(Debug, clap::Args)]
pub struct AuditRoiArgs {
    #[arg(long)]
    pub state_dir: Option<PathBuf>,
    /// Optional local rate card (.yaml, .toml, or .json) capped at 64 KiB.
    #[arg(long)]
    pub rate_card: Option<PathBuf>,
    /// Optional mode-0600 Ed25519 signing seed to emit an in-toto v1 + DSSE receipt.
    #[arg(long)]
    pub signing_key: Option<PathBuf>,
    /// Key identifier embedded in the DSSE signature entry.
    #[arg(long, default_value = "org-finops-1")]
    pub key_id: String,
    /// Optional output path (mode 0600 on Unix).
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Optional SEAM-04 cost_center filter (1..=64 bytes, no control or BiDi chars).
    #[arg(long)]
    pub cost_center: Option<String>,
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
struct FinopsRateCard {
    frontier_input_micro_usd_per_1k: u64,
    frontier_output_micro_usd_per_1k: u64,
    cache_read_savings_micro_usd_per_1k: u64,
}

fn set_rate_card_field(card: &mut FinopsRateCard, key: &str, val: u64) -> Result<(), String> {
    if val > MAX_MICRO_USD_PER_1K {
        return Err(format!(
            "rate card field '{key}' exceeds maximum {MAX_MICRO_USD_PER_1K} micro-USD per 1k tokens"
        ));
    }
    match key {
        "frontier_input_micro_usd_per_1k" => card.frontier_input_micro_usd_per_1k = val,
        "frontier_output_micro_usd_per_1k" => card.frontier_output_micro_usd_per_1k = val,
        "cache_read_savings_micro_usd_per_1k" => card.cache_read_savings_micro_usd_per_1k = val,
        other => {
            return Err(format!("unknown rate card field '{other}'"));
        }
    }
    Ok(())
}

fn parse_rate_card(path: &Path) -> Result<(FinopsRateCard, String), String> {
    let raw = read_bounded_nofollow(path, MAX_RATE_CARD_BYTES, false, "--rate-card")?;
    let digest = sha256_hex_lower(&raw);
    let src = std::str::from_utf8(&raw)
        .map_err(|e| format!("rate card {} is not UTF-8: {e}", path.display()))?;
    let trimmed = src.trim();
    if trimmed.is_empty() {
        return Err(format!("rate card {} is empty", path.display()));
    }
    let mut card = FinopsRateCard::default();
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid JSON rate card {}: {e}", path.display()))?;
        let obj = val
            .as_object()
            .ok_or_else(|| "JSON rate card must be an object".to_owned())?;
        for (k, v) in obj {
            let n = v
                .as_u64()
                .ok_or_else(|| format!("rate card field '{k}' must be a non-negative integer"))?;
            set_rate_card_field(&mut card, k, n)?;
        }
        return Ok((card, digest));
    }
    if let Ok(toml_val) = toml::from_str::<toml::Value>(trimmed)
        && let Some(table) = toml_val.as_table()
    {
        for (k, v) in table {
            let raw_i = v
                .as_integer()
                .ok_or_else(|| format!("rate card field '{k}' must be a non-negative integer"))?;
            let n = u64::try_from(raw_i)
                .map_err(|_| format!("rate card field '{k}' must be non-negative"))?;
            set_rate_card_field(&mut card, k, n)?;
        }
        return Ok((card, digest));
    }
    for (idx, raw_line) in trimmed.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v_str) = line
            .split_once(':')
            .ok_or_else(|| format!("invalid rate card line {}: '{line}'", idx + 1))?;
        let key = k.trim();
        let n = v_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("rate card field '{key}' must be a non-negative integer"))?;
        set_rate_card_field(&mut card, key, n)?;
    }
    Ok((card, digest))
}

fn json_u64_field(obj: &serde_json::Map<String, Value>, key: &str) -> u64 {
    obj.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn cmd_audit_roi(args: AuditRoiArgs) -> Result<(), String> {
    if args.key_id.trim().is_empty()
        || args.key_id.len() > 128
        || args.key_id.chars().any(is_unsafe_path_char)
    {
        return Err("--key-id must be 1..=128 characters without control or BiDi chars".to_owned());
    }
    if let Some(ref cc) = args.cost_center
        && (cc.is_empty()
            || cc.len() > MAX_FINOPS_COST_CENTER_BYTES
            || cc.chars().any(is_unsafe_path_char))
    {
        return Err(format!(
            "--cost-center must be 1..={MAX_FINOPS_COST_CENTER_BYTES} bytes without control or BiDi chars"
        ));
    }
    let (card, rate_card_sha256) = match args.rate_card.as_deref() {
        Some(path) => parse_rate_card(path)?,
        None => (FinopsRateCard::default(), "default-zero-rate".to_owned()),
    };
    let db_path = resolve_audit_db(args.state_dir)?;
    let store = AuditStore::open_read_only(&db_path).map_err(|e| e.to_string())?;
    let summaries = store
        .verify_all_chains()
        .map_err(|e| format!("audit hash chain verification failed: {e}"))?;
    let compute_summary = summaries
        .iter()
        .find(|s| s.table == AuditTable::ComputeReceipts);
    let compute_receipts_head_hash = compute_summary
        .map(|s| s.head_hash_hex.clone())
        .unwrap_or_else(|| "0".repeat(64));

    let report = store
        .export_verified(&AuditExportQuery {
            tables: vec![AuditTable::ComputeReceipts],
            since_seq: 1,
            until_seq: None,
            change_id_hex: None,
            max_rows: 100_000,
        })
        .map_err(|e| format!("export verified compute_receipts failed: {e}"))?;

    let mut matched_rows: u64 = 0;
    let mut actual_cost_micro_usd: u128 = 0;
    let mut local_mesh_turns: u64 = 0;
    let mut offloaded_in_tokens: u128 = 0;
    let mut offloaded_out_tokens: u128 = 0;
    let mut pruned_context_tokens: u128 = 0;
    let mut prefix_cache_hit_tokens: u128 = 0;
    let mut spend_lease_halts: u64 = 0;
    let mut seam04_tagged_rows: u64 = 0;
    let mut seam04_estimated_rows: u64 = 0;
    let mut seam04_traceparent_rows: u64 = 0;
    let mut seam04_route_attested_rows: u64 = 0;
    let mut llm_bucket: (u64, u128) = (0, 0);
    let mut compute_bucket: (u64, u128) = (0, 0);
    let mut oracle_bucket: (u64, u128) = (0, 0);
    let mut cost_centers: BTreeMap<String, (u64, u128)> = BTreeMap::new();

    for row in &report.rows {
        let Some(rec) = row.record.as_object() else {
            continue;
        };
        let ext_raw_opt = rec.get("ext_jcs").and_then(Value::as_str);
        let seam04 = match ext_raw_opt {
            Some(ext_raw) => FinOpsExtV1::extract_from_ext_jcs(ext_raw)
                .map_err(|e| format!("invalid SEAM-04 srx_finops_v1 in compute_receipts: {e}"))?,
            None => None,
        };
        if let Some(ref want) = args.cost_center
            && seam04.as_ref().and_then(|f| f.cost_center.as_deref()) != Some(want.as_str())
        {
            continue;
        }
        matched_rows = matched_rows.saturating_add(1);
        let row_cost = u128::from(json_u64_field(rec, "cost_micro_usd"));
        actual_cost_micro_usd = actual_cost_micro_usd.saturating_add(row_cost);
        if let Some(finops) = seam04 {
            seam04_tagged_rows = seam04_tagged_rows.saturating_add(1);
            if finops.estimated {
                seam04_estimated_rows = seam04_estimated_rows.saturating_add(1);
            }
            if finops.traceparent.is_some() {
                seam04_traceparent_rows = seam04_traceparent_rows.saturating_add(1);
            }
            if finops.route_attestation_sha256.is_some() {
                seam04_route_attested_rows = seam04_route_attested_rows.saturating_add(1);
            }
            let bucket_slot = match finops.bucket {
                FinOpsBucket::Llm => &mut llm_bucket,
                FinOpsBucket::Compute => &mut compute_bucket,
                FinOpsBucket::Oracle => &mut oracle_bucket,
            };
            bucket_slot.0 = bucket_slot.0.saturating_add(1);
            bucket_slot.1 = bucket_slot.1.saturating_add(row_cost);
            if let Some(cc) = finops.cost_center {
                let entry = cost_centers.entry(cc).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(1);
                entry.1 = entry.1.saturating_add(row_cost);
            }
        }
        if let Some(tk) = rec.get("target_kind").and_then(Value::as_str)
            && matches!(tk, "MeshPeer" | "Local" | "local")
        {
            local_mesh_turns = local_mesh_turns.saturating_add(1);
        }
        if let Some(ext_raw) = ext_raw_opt
            && let Ok(ext_val) = serde_json::from_str::<Value>(ext_raw)
            && let Some(ext_obj) = ext_val.as_object()
        {
            let finops_obj = ext_obj
                .get("finops")
                .and_then(Value::as_object)
                .unwrap_or(ext_obj);
            let in_tok = if finops_obj.contains_key("mesh_local_offloaded_input_tokens") {
                json_u64_field(finops_obj, "mesh_local_offloaded_input_tokens")
            } else {
                json_u64_field(finops_obj, "mesh_local_offloaded_tokens")
            };
            offloaded_in_tokens = offloaded_in_tokens.saturating_add(u128::from(in_tok));
            offloaded_out_tokens = offloaded_out_tokens.saturating_add(u128::from(json_u64_field(
                finops_obj,
                "mesh_local_offloaded_output_tokens",
            )));
            pruned_context_tokens = pruned_context_tokens.saturating_add(u128::from(
                json_u64_field(finops_obj, "pruned_context_tokens"),
            ));
            prefix_cache_hit_tokens = prefix_cache_hit_tokens.saturating_add(u128::from(
                json_u64_field(finops_obj, "prefix_cache_hit_tokens"),
            ));
            spend_lease_halts =
                spend_lease_halts.saturating_add(json_u64_field(finops_obj, "spend_lease_halts"));
        }
    }

    let cost_centers_json: serde_json::Map<String, Value> = cost_centers
        .into_iter()
        .map(|(cc, (rows, cost))| {
            (
                cc,
                json!({
                    "rows": rows,
                    "actual_cost_micro_usd": u64::try_from(cost).unwrap_or(u64::MAX),
                }),
            )
        })
        .collect();

    let in_rate = u128::from(card.frontier_input_micro_usd_per_1k);
    let out_rate = u128::from(card.frontier_output_micro_usd_per_1k);
    let cache_rate = u128::from(card.cache_read_savings_micro_usd_per_1k);
    let api_avoided_micro_usd = offloaded_in_tokens
        .saturating_mul(in_rate)
        .checked_div(1_000)
        .unwrap_or(0)
        .saturating_add(
            offloaded_out_tokens
                .saturating_mul(out_rate)
                .checked_div(1_000)
                .unwrap_or(0),
        )
        .saturating_add(
            prefix_cache_hit_tokens
                .saturating_mul(cache_rate)
                .checked_div(1_000)
                .unwrap_or(0),
        );
    let pruning_avoided_micro_usd = pruned_context_tokens
        .saturating_mul(in_rate)
        .checked_div(1_000)
        .unwrap_or(0);
    let total_measured_avoided_micro_usd =
        api_avoided_micro_usd.saturating_add(pruning_avoided_micro_usd);

    let receipt = json!({
        "schema": "sharbh.audit-roi/v1",
        "audit_chain_verified": true,
        "compute_receipts_rows": matched_rows,
        "cost_center_filter": args.cost_center,
        "compute_receipts_head_hash": compute_receipts_head_hash,
        "truncated": report.truncated,
        "local_mesh_turns": local_mesh_turns,
        "rate_card_sha256": rate_card_sha256,
        "rate_card": card,
        "actual_cost_micro_usd": u64::try_from(actual_cost_micro_usd).unwrap_or(u64::MAX),
        "total_measured_avoided_micro_usd": u64::try_from(total_measured_avoided_micro_usd).unwrap_or(u64::MAX),
        "zero_byok_markup": true,
        "telemetry_sent": false,
        "seam04_finops": {
            "tagged_rows": seam04_tagged_rows,
            "estimated_rows": seam04_estimated_rows,
            "traceparent_rows": seam04_traceparent_rows,
            "route_attested_rows": seam04_route_attested_rows,
            "buckets": {
                "llm": {
                    "rows": llm_bucket.0,
                    "actual_cost_micro_usd": u64::try_from(llm_bucket.1).unwrap_or(u64::MAX),
                },
                "compute": {
                    "rows": compute_bucket.0,
                    "actual_cost_micro_usd": u64::try_from(compute_bucket.1).unwrap_or(u64::MAX),
                },
                "oracle": {
                    "rows": oracle_bucket.0,
                    "actual_cost_micro_usd": u64::try_from(oracle_bucket.1).unwrap_or(u64::MAX),
                },
            },
            "cost_centers": cost_centers_json,
        },
        "measured_direct_api_avoidance": {
            "offloaded_input_tokens": u64::try_from(offloaded_in_tokens).unwrap_or(u64::MAX),
            "offloaded_output_tokens": u64::try_from(offloaded_out_tokens).unwrap_or(u64::MAX),
            "prefix_cache_hit_tokens": u64::try_from(prefix_cache_hit_tokens).unwrap_or(u64::MAX),
            "avoided_micro_usd": u64::try_from(api_avoided_micro_usd).unwrap_or(u64::MAX),
            "disclosure": ROI_DISCLOSURE,
        },
        "measured_context_pruning_delta": {
            "pruned_context_tokens": u64::try_from(pruned_context_tokens).unwrap_or(u64::MAX),
            "avoided_micro_usd": u64::try_from(pruning_avoided_micro_usd).unwrap_or(u64::MAX),
        },
        "prevented_runaway_events_unpriced": {
            "spend_lease_halts": spend_lease_halts,
        },
    });

    let rendered_doc = if let Some(key_path) = args.signing_key.as_deref() {
        let mut key_bytes =
            read_bounded_nofollow(key_path, MAX_SIGNING_KEY_BYTES, true, "--signing-key")?;
        let seed_res = decode_signing_seed(&key_bytes);
        key_bytes.fill(0);
        std::hint::black_box(&key_bytes);
        let mut seed = seed_res?;

        let receipt_jcs = to_jcs(&receipt).map_err(|e| e.to_string())?;
        let receipt_sha256 = sha256_hex_lower(receipt_jcs.as_bytes());
        let statement = json!({
            "_type": IN_TOTO_STATEMENT_V1,
            "subject": [{
                "name": "srx-audit.db",
                "digest": { "sha256": receipt_sha256 },
            }],
            "predicateType": SHARBH_AUDIT_ROI_PREDICATE_V1,
            "predicate": receipt,
        });
        let statement_jcs = to_jcs(&statement).map_err(|e| e.to_string())?;
        let sign_res = sign_dsse_envelope_from_seed(
            IN_TOTO_DSSE_PAYLOAD_TYPE,
            statement_jcs.as_bytes(),
            &args.key_id,
            &seed,
        );
        seed.fill(0);
        std::hint::black_box(&seed);
        let (envelope, verifying_key_hex) =
            sign_res.map_err(|e| format!("failed to sign DSSE ROI receipt: {e}"))?;
        let bundle = AuditProofBundleV1 {
            schema_version: 1,
            offline_only: true,
            key_id: args.key_id,
            verifying_key_hex,
            envelope,
        };
        serde_json::to_value(&bundle).map_err(|e| e.to_string())?
    } else {
        receipt.clone()
    };

    if let Some(out_path) = args.out.as_deref() {
        let serialized = serde_json::to_string_pretty(&rendered_doc).map_err(|e| e.to_string())?;
        crate::diag::write_bundle_nofollow(out_path, serialized.as_bytes())?;
    }

    if args.json || args.signing_key.is_some() || args.out.is_none() {
        println!(
            "{}",
            serde_json::to_string_pretty(&rendered_doc).map_err(|e| e.to_string())?
        );
    } else {
        println!(
            "OK: local FinOps ROI receipt (rows={} local_mesh_turns={} actual_micro_usd={} avoided_micro_usd={} spend_lease_halts={})",
            matched_rows,
            local_mesh_turns,
            actual_cost_micro_usd,
            total_measured_avoided_micro_usd,
            spend_lease_halts
        );
        println!("  Note: {ROI_DISCLOSURE}");
    }
    Ok(())
}

pub(crate) fn resolve_dsse_digests(
    via_daemon: bool,
    mdm_jcs_override: Option<&str>,
    dir: &Path,
) -> Result<(String, Option<String>, Option<String>), String> {
    if via_daemon {
        let dto: srx_proto::DiagBundleDto = crate::client::rpc_call_empty(
            dir,
            srx_proto::SocketPlane::Client,
            srx_proto::CMD_DIAG_BUNDLE,
        )?;
        Ok((
            dto.policy_bundle_sha256,
            dto.org_mdm_sha256,
            dto.advisory_db_sha256,
        ))
    } else {
        let mdm_sha = if let Some(override_jcs) = mdm_jcs_override {
            Some(sha256_hex_lower(override_jcs.as_bytes()))
        } else {
            let mdm_jcs = FsMdmPolicyLoader::os_default()
                .load_org_policy()
                .map_err(|e| e.to_string())?;
            mdm_jcs.as_deref().map(|s| sha256_hex_lower(s.as_bytes()))
        };
        let adv_sha = probe_advisory_db_sha256(dir)?;
        Ok((baseline_policy_bundle_sha256(), mdm_sha, adv_sha))
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn export_dsse_bundle_with_mdm_override(
    state_dir: &Path,
    tables: &[String],
    since_seq: u64,
    until_seq: Option<u64>,
    change_id: Option<&str>,
    limit: usize,
    via_daemon: bool,
    signing_key: &Path,
    key_id: &str,
    out: &Path,
    mdm_jcs_override: Option<&str>,
) -> Result<(), String> {
    if since_seq == 0 {
        return Err("--since-seq must be >= 1".to_owned());
    }
    if let Some(until) = until_seq
        && until < since_seq
    {
        return Err(format!(
            "--until-seq ({until}) must be >= --since-seq ({since_seq})"
        ));
    }
    if limit == 0 {
        return Err("--limit must be >= 1".to_owned());
    }
    if let Some(cid) = change_id
        && !is_lower_hex(cid, 32)
    {
        return Err("--change-id must be 32 lowercase hexadecimal characters".to_owned());
    }
    if key_id.trim().is_empty() || key_id.len() > 128 || key_id.chars().any(is_unsafe_path_char) {
        return Err("--key-id must be 1..=128 characters without control or BiDi chars".to_owned());
    }
    if tables.len() > MAX_EXPORT_TABLES {
        return Err(format!(
            "--table count ({}) exceeds limit {MAX_EXPORT_TABLES}",
            tables.len()
        ));
    }
    for raw in tables {
        let _ = AuditTable::parse(raw).map_err(|e| e.to_string())?;
    }
    let dir = validate_state_dir(Some(state_dir.to_path_buf()))?;
    let matcher = LinearSecretMatcher::new();
    let (table_summaries_val, mut rows_val, truncated, _schema_version) = load_export_rows(
        via_daemon, &dir, tables, since_seq, until_seq, change_id, limit,
    )?;
    for row in &mut rows_val {
        redact_json_value(row, &matcher, 0)?;
    }
    let mut key_bytes =
        read_bounded_nofollow(signing_key, MAX_SIGNING_KEY_BYTES, true, "signing key")?;
    let seed_res = decode_signing_seed(&key_bytes);
    key_bytes.fill(0);
    std::hint::black_box(&key_bytes);
    let mut seed = seed_res?;
    let rows_jcs = to_jcs(&Value::Array(rows_val.clone())).map_err(|e| e.to_string())?;
    let rows_sha256 = sha256_hex_lower(rows_jcs.as_bytes());
    let (policy_bundle_sha256, org_mdm_sha256, advisory_db_sha256) =
        resolve_dsse_digests(via_daemon, mdm_jcs_override, &dir)?;
    let subject_name = change_id.unwrap_or("srx-audit.db");
    let statement = json!({
        "_type": IN_TOTO_STATEMENT_V1,
        "subject": [{
            "name": subject_name,
            "digest": {
                "sha256": rows_sha256,
            }
        }],
        "predicateType": SHARBH_AUDIT_EXPORT_PREDICATE_V1,
        "predicate": {
            "schema_version": 1,
            "change_id_hex": change_id,
            "tables": table_summaries_val,
            "exported_row_count": rows_val.len(),
            "truncated": truncated,
            "policy_bundle_sha256": policy_bundle_sha256,
            "org_mdm_sha256": org_mdm_sha256,
            "advisory_db_sha256": advisory_db_sha256,
            "rows": rows_val,
        }
    });
    let statement_jcs = match to_jcs(&statement) {
        Ok(jcs) => jcs,
        Err(e) => {
            seed.fill(0);
            std::hint::black_box(&seed);
            return Err(e.to_string());
        }
    };
    let sign_res = sign_dsse_envelope_from_seed(
        IN_TOTO_DSSE_PAYLOAD_TYPE,
        statement_jcs.as_bytes(),
        key_id,
        &seed,
    );
    seed.fill(0);
    std::hint::black_box(&seed);
    let (envelope, verifying_key_hex) =
        sign_res.map_err(|e| format!("failed to sign DSSE bundle: {e}"))?;
    let bundle = AuditProofBundleV1 {
        schema_version: 1,
        offline_only: true,
        key_id: key_id.to_owned(),
        verifying_key_hex,
        envelope,
    };
    let rendered = serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?;
    crate::diag::write_bundle_nofollow(out, rendered.as_bytes())
}

fn load_export_rows(
    via_daemon: bool,
    dir: &Path,
    tables: &[String],
    since_seq: u64,
    until_seq: Option<u64>,
    change_id: Option<&str>,
    limit: usize,
) -> Result<(Value, Vec<Value>, bool, u32), String> {
    if via_daemon {
        let req = srx_proto::AuditExportReq {
            tables: tables.to_vec(),
            since_seq,
            until_seq,
            change_id_hex: change_id.map(str::to_owned),
            max_rows: u32::try_from(limit).unwrap_or(u32::MAX),
        };
        let resp: srx_proto::AuditExportResp = crate::client::rpc_call(
            dir,
            srx_proto::SocketPlane::Client,
            srx_proto::CMD_AUDIT_EXPORT,
            &req,
        )?;
        let mut rows = Vec::with_capacity(resp.rows.len());
        for r in resp.rows {
            let record: Value = serde_json::from_str(&r.record_json)
                .map_err(|e| format!("invalid daemon export record_json: {e}"))?;
            rows.push(json!({
                "table": r.table,
                "seq": r.seq,
                "created_ns": r.created_ns,
                "prev_row_hash_hex": r.prev_row_hash_hex,
                "row_hash_hex": r.row_hash_hex,
                "record": record,
            }));
        }
        let summaries = serde_json::to_value(resp.tables).map_err(|e| e.to_string())?;
        Ok((summaries, rows, resp.truncated, resp.schema_version))
    } else {
        let mut parsed_tables = Vec::with_capacity(tables.len());
        for raw in tables {
            parsed_tables.push(AuditTable::parse(raw).map_err(|e| e.to_string())?);
        }
        let db_path = resolve_audit_db(Some(dir.to_path_buf()))?;
        let store = AuditStore::open_read_only(&db_path).map_err(|e| e.to_string())?;
        let report = store
            .export_verified(&AuditExportQuery {
                tables: parsed_tables,
                since_seq,
                until_seq,
                change_id_hex: change_id.map(str::to_owned),
                max_rows: limit,
            })
            .map_err(|e| format!("audit export failed: {e}"))?;
        let mut rows = Vec::with_capacity(report.rows.len());
        for row in &report.rows {
            rows.push(serde_json::to_value(row).map_err(|e| e.to_string())?);
        }
        let summaries = serde_json::to_value(&report.tables).map_err(|e| e.to_string())?;
        Ok((summaries, rows, report.truncated, report.schema_version))
    }
}

pub(crate) fn baseline_policy_bundle_sha256() -> String {
    let mut bytes =
        Vec::with_capacity(CEDAR_SCHEMA_SRC.len() + 4 + CEDAR_BASELINE_POLICIES_SRC.len());
    bytes.extend_from_slice(CEDAR_SCHEMA_SRC.as_bytes());
    bytes.extend_from_slice(b"\n--\n");
    bytes.extend_from_slice(CEDAR_BASELINE_POLICIES_SRC.as_bytes());
    sha256_hex_lower(&bytes)
}

pub(crate) fn validate_state_dir(state_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    let dir = state_dir.unwrap_or_else(default_state_dir);
    if dir.as_os_str().is_empty()
        || dir.to_string_lossy().chars().any(is_unsafe_path_char)
        || dir.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "state directory '{}' is empty, contains control or BiDi characters, or traverses '..'",
            dir.display()
        ));
    }
    Ok(dir)
}

pub(crate) fn probe_advisory_db_sha256(state_dir: &Path) -> Result<Option<String>, String> {
    let path = state_dir.join("srx-advisory.db");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("advisory database check failed: {err}")),
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("srx-advisory.db must be a regular non-symlink file".to_owned());
    }
    if meta.len() > MAX_ADVISORY_DB_BYTES {
        return Err(format!(
            "srx-advisory.db exceeds {MAX_ADVISORY_DB_BYTES} byte limit"
        ));
    }
    let confined =
        ConfinedDir::open(state_dir).map_err(|e| format!("open state directory failed: {e}"))?;
    let mut file = NativeFs
        .open_read_nofollow_under(&confined, "srx-advisory.db")
        .map_err(|e| format!("open srx-advisory.db failed: {e}"))?;
    let (digest, _) = sha256_hex_lower_reader(&mut file, MAX_ADVISORY_DB_BYTES)
        .map_err(|e| format!("read srx-advisory.db failed: {e}"))?;
    Ok(Some(digest))
}

fn resolve_audit_db(state_dir: Option<PathBuf>) -> Result<PathBuf, String> {
    let dir = validate_state_dir(state_dir)?;
    let dir_meta = fs::symlink_metadata(&dir)
        .map_err(|e| format!("state directory unavailable ({}): {e}", dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(format!(
            "state directory '{}' must be a regular non-symlink directory",
            dir.display()
        ));
    }
    let db = dir.join("srx-audit.db");
    let db_meta = fs::symlink_metadata(&db)
        .map_err(|e| format!("audit database unavailable ({}): {e}", db.display()))?;
    if db_meta.file_type().is_symlink() || !db_meta.file_type().is_file() {
        return Err(format!(
            "audit database '{}' must be a regular non-symlink file",
            db.display()
        ));
    }
    Ok(db)
}

fn parse_category_arg(raw: &str) -> Result<AuditCategory, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tasklifecycle" | "task_lifecycle" => Ok(AuditCategory::TaskLifecycle),
        "leaseevent" | "lease_event" => Ok(AuditCategory::LeaseEvent),
        "checkpointevent" | "checkpoint_event" => Ok(AuditCategory::CheckpointEvent),
        "breakerevent" | "breaker_event" => Ok(AuditCategory::BreakerEvent),
        "oraclereceipt" | "oracle_receipt" => Ok(AuditCategory::OracleReceipt),
        "policydecision" | "policy_decision" => Ok(AuditCategory::PolicyDecision),
        "inboxevent" | "inbox_event" => Ok(AuditCategory::InboxEvent),
        "workerhealth" | "worker_health" => Ok(AuditCategory::WorkerHealth),
        "operatoroverride" | "operator_override" => Ok(AuditCategory::OperatorOverride),
        "configdrift" | "config_drift" => Ok(AuditCategory::ConfigDrift),
        "attestation" => Ok(AuditCategory::Attestation),
        "tombstone" => Ok(AuditCategory::Tombstone),
        "pluginevent" | "plugin_event" => Ok(AuditCategory::PluginEvent),
        other => Err(format!(
            "unknown audit category '{other}'; expected one of TaskLifecycle, LeaseEvent, CheckpointEvent, BreakerEvent, OracleReceipt, PolicyDecision, InboxEvent, WorkerHealth, OperatorOverride, ConfigDrift, Attestation, Tombstone, PluginEvent"
        )),
    }
}

fn redact_json_value(
    value: &mut Value,
    matcher: &LinearSecretMatcher,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_REDACT_DEPTH {
        return Err("audit JSON nesting depth exceeds redaction limit".to_owned());
    }
    match value {
        Value::String(s) => {
            *s = matcher.redact(s).0;
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item, matcher, depth + 1)?;
            }
        }
        Value::Object(map) => {
            let old = std::mem::take(map);
            for (k, mut v) in old {
                let redacted_key = matcher.redact(&k).0;
                redact_json_value(&mut v, matcher, depth + 1)?;
                map.insert(redacted_key, v);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

pub(crate) fn read_bounded_nofollow(
    path: &Path,
    max_bytes: u64,
    require_private_mode: bool,
    label: &str,
) -> Result<Vec<u8>, String> {
    if path.as_os_str().is_empty()
        || path.to_string_lossy().chars().any(is_unsafe_path_char)
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "{label} path is empty, contains control or BiDi characters, or traverses '..'"
        ));
    }
    let pre = fs::symlink_metadata(path).map_err(|e| format!("{label} unavailable: {e}"))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    if pre.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {label} failed: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("stat {label} failed: {e}"))?;
    if !meta.file_type().is_file() {
        return Err(format!("{label} must be a regular non-symlink file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (meta.dev(), meta.ino()) != (pre.dev(), pre.ino()) {
            return Err(format!("{label} changed during open"));
        }
        if require_private_mode && (meta.mode() & 0o077) != 0 {
            return Err(format!(
                "{label} mode {:04o} must not be group or world accessible",
                meta.mode() & 0o7777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = require_private_mode;
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read {label} failed: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    Ok(bytes)
}

pub(crate) fn decode_signing_seed(raw: &[u8]) -> Result<[u8; 32], String> {
    if raw.len() == 32 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(raw);
        if seed == [0u8; 32] {
            return Err("all-zero Ed25519 signing seed rejected".to_owned());
        }
        return Ok(seed);
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "signing key must be 32 raw bytes or 64 hexadecimal characters".to_owned())?
        .trim();
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("signing key must be 32 raw bytes or 64 hexadecimal characters".to_owned());
    }
    let mut seed = [0u8; 32];
    let bytes = text.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble_any(bytes[i * 2])?;
        let lo = hex_nibble_any(bytes[i * 2 + 1])?;
        seed[i] = (hi << 4) | lo;
    }
    if seed == [0u8; 32] {
        return Err("all-zero Ed25519 signing seed rejected".to_owned());
    }
    Ok(seed)
}

fn hex_nibble_any(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(10 + (b - b'a')),
        b'A'..=b'F' => Ok(10 + (b - b'A')),
        _ => Err("invalid hexadecimal digit".to_owned()),
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | '_' | '^' | 'X') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c in chars.by_ref() {
                        if c == '\x07' || (prev_esc && c == '\\') {
                            break;
                        }
                        prev_esc = c == '\x1b';
                    }
                }
                _ => {
                    let _ = chars.next();
                }
            }
            continue;
        }
        if ch == '\u{009B}' {
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
            continue;
        }
        if matches!(
            ch,
            '\u{009D}' | '\u{0090}' | '\u{009F}' | '\u{009E}' | '\u{0098}'
        ) {
            let mut prev_esc = false;
            for c in chars.by_ref() {
                if c == '\u{009C}' || c == '\x07' || (prev_esc && c == '\\') {
                    break;
                }
                prev_esc = c == '\x1b';
            }
            continue;
        }
        if matches!(
            ch,
            '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{200B}'..='\u{200F}'
                | '\u{061C}'
                | '\u{00AD}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        ) {
            continue;
        }
        match ch {
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Executes `srx audit <verify|tail|export|report>` strictly read-only.
pub fn cmd_audit(action: AuditAction) -> Result<(), String> {
    match action {
        AuditAction::Verify {
            state_dir,
            from_seq,
            to_seq,
            json,
        } => {
            if from_seq == 0 {
                return Err("--from-seq must be >= 1".to_owned());
            }
            if let Some(to) = to_seq
                && to < from_seq
            {
                return Err(format!(
                    "--to-seq ({to}) must be >= --from-seq ({from_seq})"
                ));
            }
            let db_path = resolve_audit_db(state_dir)?;
            let store = AuditStore::open_read_only(&db_path).map_err(|e| e.to_string())?;
            let tables = store.table_count().map_err(|e| e.to_string())?;
            let triggers = store.trigger_count().map_err(|e| e.to_string())?;
            if tables < EXPECTED_AUDIT_TABLES || triggers < EXPECTED_AUDIT_TRIGGERS {
                return Err(format!(
                    "audit integrity check failed: tables={tables} (expected >= {EXPECTED_AUDIT_TABLES}), triggers={triggers} (expected >= {EXPECTED_AUDIT_TRIGGERS})"
                ));
            }
            let table_chains = store
                .verify_all_chains()
                .map_err(|e| format!("audit hash chain verification failed: {e}"))?;
            let verified = if from_seq > 1 || to_seq.is_some() {
                store
                    .verify_chain(from_seq, to_seq)
                    .map_err(|e| format!("audit hash chain verification failed: {e}"))?
            } else {
                table_chains
                    .iter()
                    .find(|s| s.table == AuditTable::AuditEvents)
                    .map_or(0, |s| s.row_count)
            };
            let (head_seq, head_digest) = store.head_hash().map_err(|e| e.to_string())?;
            let head_hex = hex_lower(&head_digest.0);
            let total_rows: u64 = table_chains.iter().map(|s| s.row_count).sum();
            let payload = json!({
                "ok": true,
                "db_path": db_path.display().to_string(),
                "tables": tables,
                "triggers": triggers,
                "verified": verified,
                "head_seq": head_seq,
                "head_hash": head_hex,
                "table_chains": table_chains,
            });
            let human = format!(
                "OK: audit db verified (tables={tables} triggers={triggers} verified={verified} total_rows={total_rows} head_seq={head_seq} head_hash={head_hex})"
            );
            print_or_json(&payload, json, &human)
        }
        AuditAction::Tail {
            state_dir,
            limit,
            category,
            json,
        } => {
            let parsed_cat = match category.as_deref() {
                Some(raw) => Some(parse_category_arg(raw)?),
                None => None,
            };
            let db_path = resolve_audit_db(state_dir)?;
            let store = AuditStore::open_read_only(&db_path).map_err(|e| e.to_string())?;
            let events = store
                .recent_events(limit, parsed_cat)
                .map_err(|e| e.to_string())?;
            let matcher = LinearSecretMatcher::new();
            let mut rows = Vec::with_capacity(events.len());
            let mut lines = Vec::with_capacity(events.len());
            for ev in &events {
                let actor = matcher.redact(&ev.actor).0;
                let payload_jcs = matcher.redact(&ev.payload_jcs).0;
                let cat_label = format!("{:?}", ev.category);
                lines.push(format!(
                    "#{} [{cat_label}] {} {}",
                    ev.seq,
                    sanitize_terminal_text(&actor),
                    sanitize_terminal_text(&payload_jcs)
                ));
                rows.push(json!({
                    "seq": ev.seq,
                    "event_id": ev.event_id.to_string(),
                    "category": cat_label,
                    "actor": actor,
                    "payload_jcs": payload_jcs,
                    "created_ns": ev.created_ns,
                }));
            }
            let payload = json!({
                "count": rows.len(),
                "events": rows,
            });
            let human = if lines.is_empty() {
                "No audit events recorded.".to_owned()
            } else {
                lines.join("\n")
            };
            print_or_json(&payload, json, &human)
        }
        AuditAction::Export {
            state_dir,
            tables,
            since_seq,
            until_seq,
            change_id,
            limit,
            format,
            via_daemon,
            signing_key,
            key_id,
            out,
        } => {
            if since_seq == 0 {
                return Err("--since-seq must be >= 1".to_owned());
            }
            if let Some(until) = until_seq
                && until < since_seq
            {
                return Err(format!(
                    "--until-seq ({until}) must be >= --since-seq ({since_seq})"
                ));
            }
            if limit == 0 {
                return Err("--limit must be >= 1".to_owned());
            }
            if let Some(ref cid) = change_id
                && !is_lower_hex(cid, 32)
            {
                return Err("--change-id must be 32 lowercase hexadecimal characters".to_owned());
            }
            if tables.len() > MAX_EXPORT_TABLES {
                return Err(format!(
                    "--table count ({}) exceeds limit {MAX_EXPORT_TABLES}",
                    tables.len()
                ));
            }
            let fmt = format.trim().to_ascii_lowercase();
            if fmt != "jsonl" && fmt != "json" && fmt != "dsse-bundle" {
                return Err(format!(
                    "unsupported --format '{format}'; expected 'jsonl', 'json', or 'dsse-bundle'"
                ));
            }
            for raw in &tables {
                let _ = AuditTable::parse(raw).map_err(|e| e.to_string())?;
            }

            let dir = validate_state_dir(state_dir)?;
            let matcher = LinearSecretMatcher::new();
            let (table_summaries_val, mut rows_val, truncated, schema_version) = load_export_rows(
                via_daemon,
                &dir,
                &tables,
                since_seq,
                until_seq,
                change_id.as_deref(),
                limit,
            )?;

            for row in &mut rows_val {
                redact_json_value(row, &matcher, 0)?;
            }

            let rendered = if fmt == "jsonl" {
                let mut lines = Vec::with_capacity(rows_val.len());
                for row in &rows_val {
                    lines.push(serde_json::to_string(row).map_err(|e| e.to_string())?);
                }
                lines.join("\n")
            } else if fmt == "json" {
                let report_val = json!({
                    "schema_version": schema_version,
                    "tables": table_summaries_val,
                    "rows": rows_val,
                    "truncated": truncated,
                });
                serde_json::to_string_pretty(&report_val).map_err(|e| e.to_string())?
            } else {
                if key_id.trim().is_empty()
                    || key_id.len() > 128
                    || key_id.chars().any(is_unsafe_path_char)
                {
                    return Err(
                        "--key-id must be 1..=128 characters without control or BiDi chars"
                            .to_owned(),
                    );
                }
                let key_path = signing_key.as_deref().ok_or_else(|| {
                    "--signing-key is required for --format dsse-bundle".to_owned()
                })?;
                if let Some(ref out_path) = out {
                    return export_dsse_bundle_with_mdm_override(
                        &dir,
                        &tables,
                        since_seq,
                        until_seq,
                        change_id.as_deref(),
                        limit,
                        via_daemon,
                        key_path,
                        &key_id,
                        out_path,
                        None,
                    );
                }
                let mut key_bytes =
                    read_bounded_nofollow(key_path, MAX_SIGNING_KEY_BYTES, true, "signing key")?;
                let seed_res = decode_signing_seed(&key_bytes);
                key_bytes.fill(0);
                std::hint::black_box(&key_bytes);
                let mut seed = seed_res?;
                let rows_jcs =
                    to_jcs(&Value::Array(rows_val.clone())).map_err(|e| e.to_string())?;
                let rows_sha256 = sha256_hex_lower(rows_jcs.as_bytes());
                let (policy_bundle_sha256, org_mdm_sha256, advisory_db_sha256) =
                    resolve_dsse_digests(via_daemon, None, &dir)?;
                let subject_name = change_id.as_deref().unwrap_or("srx-audit.db");
                let statement = json!({
                    "_type": IN_TOTO_STATEMENT_V1,
                    "subject": [{
                        "name": subject_name,
                        "digest": {
                            "sha256": rows_sha256,
                        }
                    }],
                    "predicateType": SHARBH_AUDIT_EXPORT_PREDICATE_V1,
                    "predicate": {
                        "schema_version": 1,
                        "change_id_hex": change_id,
                        "tables": table_summaries_val,
                        "exported_row_count": rows_val.len(),
                        "truncated": truncated,
                        "policy_bundle_sha256": policy_bundle_sha256,
                        "org_mdm_sha256": org_mdm_sha256,
                        "advisory_db_sha256": advisory_db_sha256,
                        "rows": rows_val,
                    }
                });
                let statement_jcs = match to_jcs(&statement) {
                    Ok(jcs) => jcs,
                    Err(e) => {
                        seed.fill(0);
                        std::hint::black_box(&seed);
                        return Err(e.to_string());
                    }
                };
                let sign_res = sign_dsse_envelope_from_seed(
                    IN_TOTO_DSSE_PAYLOAD_TYPE,
                    statement_jcs.as_bytes(),
                    &key_id,
                    &seed,
                );
                seed.fill(0);
                std::hint::black_box(&seed);
                let (envelope, verifying_key_hex) =
                    sign_res.map_err(|e| format!("failed to sign DSSE bundle: {e}"))?;
                let bundle = AuditProofBundleV1 {
                    schema_version: 1,
                    offline_only: true,
                    key_id,
                    verifying_key_hex,
                    envelope,
                };
                serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())?
            };

            if let Some(ref out_path) = out {
                crate::diag::write_bundle_nofollow(out_path, rendered.as_bytes())?;
            } else if !rendered.is_empty() {
                println!("{rendered}");
            }
            Ok(())
        }
        AuditAction::VerifyBundle {
            path,
            verifying_key_hex,
            json,
            markdown,
        } => {
            let bytes = read_bounded_nofollow(&path, MAX_BUNDLE_FILE_BYTES, false, "audit bundle")?;
            let bundle: AuditProofBundleV1 = serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid audit proof bundle JSON: {e}"))?;
            if bundle.schema_version != 1 {
                return Err(format!(
                    "unsupported audit proof bundle schema_version {}",
                    bundle.schema_version
                ));
            }
            if !bundle.offline_only {
                return Err("audit proof bundle must set offline_only=true".to_owned());
            }
            let (effective_vk, pinned_key_verified) = match verifying_key_hex.as_deref() {
                Some(pinned) => {
                    if pinned.len() != 64
                        || !pinned
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    {
                        return Err(
                            "--verifying-key-hex must be 64 lowercase hexadecimal characters"
                                .to_owned(),
                        );
                    }
                    if bundle.verifying_key_hex != pinned {
                        return Err("bundle verifying_key_hex does not match pinned key".to_owned());
                    }
                    (pinned, true)
                }
                None => (bundle.verifying_key_hex.as_str(), false),
            };
            let payload_bytes = verify_single_dsse_ed25519(
                IN_TOTO_DSSE_PAYLOAD_TYPE,
                &bundle.envelope,
                &bundle.key_id,
                effective_vk,
                MAX_DSSE_STATEMENT_BYTES,
            )
            .map_err(|e| format!("DSSE signature verification failed: {e}"))?;
            let statement: Value = serde_json::from_slice(&payload_bytes)
                .map_err(|e| format!("invalid in-toto statement JSON: {e}"))?;
            if statement.get("_type").and_then(Value::as_str) != Some(IN_TOTO_STATEMENT_V1) {
                return Err("unexpected in-toto statement _type".to_owned());
            }
            let predicate_type = statement.get("predicateType").and_then(Value::as_str);
            let subjects = statement
                .get("subject")
                .and_then(Value::as_array)
                .ok_or_else(|| "in-toto statement missing subject entry".to_owned())?;
            if subjects.len() != 1 {
                return Err("in-toto statement must contain exactly one subject entry".to_owned());
            }
            let subject = &subjects[0];
            let subject_name = subject
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let expected_sha256 = subject
                .get("digest")
                .and_then(|d| d.get("sha256"))
                .and_then(Value::as_str)
                .ok_or_else(|| "in-toto subject missing digest.sha256".to_owned())?;
            match predicate_type {
                Some(SHARBH_AUDIT_EXPORT_PREDICATE_V1) => {
                    let rows = statement
                        .get("predicate")
                        .and_then(|p| p.get("rows"))
                        .ok_or_else(|| "in-toto predicate missing rows".to_owned())?;
                    let rows_jcs = to_jcs(rows).map_err(|e| e.to_string())?;
                    let actual_sha256 = sha256_hex_lower(rows_jcs.as_bytes());
                    if actual_sha256 != expected_sha256 {
                        return Err(
                            "in-toto subject digest.sha256 mismatch against rows".to_owned()
                        );
                    }
                    let predicate = statement.get("predicate");
                    let policy_bundle_sha256 = predicate
                        .and_then(|p| p.get("policy_bundle_sha256"))
                        .and_then(Value::as_str);
                    let org_mdm_sha256 = predicate
                        .and_then(|p| p.get("org_mdm_sha256"))
                        .and_then(Value::as_str);
                    let advisory_db_sha256 = predicate
                        .and_then(|p| p.get("advisory_db_sha256"))
                        .and_then(Value::as_str);
                    let exported_row_count = rows.as_array().map_or(0, Vec::len);
                    let payload = json!({
                        "ok": true,
                        "predicate_type": SHARBH_AUDIT_EXPORT_PREDICATE_V1,
                        "key_id": bundle.key_id,
                        "verifying_key_hex": effective_vk,
                        "pinned_key_verified": pinned_key_verified,
                        "subject_name": subject_name,
                        "rows_sha256": actual_sha256,
                        "exported_row_count": exported_row_count,
                        "policy_bundle_sha256": policy_bundle_sha256,
                        "org_mdm_sha256": org_mdm_sha256,
                        "advisory_db_sha256": advisory_db_sha256,
                    });
                    let human = format!(
                        "OK: audit proof bundle verified (key_id={} pinned={} subject={} rows={} sha256={})",
                        sanitize_terminal_text(&bundle.key_id),
                        pinned_key_verified,
                        sanitize_terminal_text(subject_name),
                        exported_row_count,
                        actual_sha256
                    );
                    if markdown {
                        let md = format!(
                            "### Sharbh Audit Export Proof Bundle\n\n\
| Field | Value |\n\
| :--- | :--- |\n\
| Status | `VERIFIED` |\n\
| Predicate Type | `{SHARBH_AUDIT_EXPORT_PREDICATE_V1}` |\n\
| Subject | `{}` |\n\
| Exported Rows | `{exported_row_count}` |\n\
| Rows SHA-256 | `{actual_sha256}` |\n\
| Pinned Key Verified | `{pinned_key_verified}` (key_id=`{}`) |\n\
| Policy Bundle SHA-256 | `{}` |\n\
| OrgMdm SHA-256 | `{}` |\n\
| Advisory DB SHA-256 | `{}` |",
                            escape_md_cell(subject_name),
                            escape_md_cell(&bundle.key_id),
                            escape_md_cell(policy_bundle_sha256.unwrap_or("none")),
                            escape_md_cell(org_mdm_sha256.unwrap_or("none")),
                            escape_md_cell(advisory_db_sha256.unwrap_or("none")),
                        );
                        println!("{md}");
                        return Ok(());
                    }
                    print_or_json(&payload, json, &human)
                }
                Some(SHARBH_AUDIT_ROI_PREDICATE_V1) => {
                    let predicate = statement
                        .get("predicate")
                        .ok_or_else(|| "in-toto statement missing predicate".to_owned())?;
                    if predicate.get("schema").and_then(Value::as_str)
                        != Some("sharbh.audit-roi/v1")
                    {
                        return Err("unexpected audit-roi predicate schema".to_owned());
                    }
                    if predicate
                        .get("audit_chain_verified")
                        .and_then(Value::as_bool)
                        != Some(true)
                    {
                        return Err(
                            "audit-roi predicate must set audit_chain_verified=true".to_owned()
                        );
                    }
                    if predicate.get("zero_byok_markup").and_then(Value::as_bool) != Some(true) {
                        return Err("audit-roi predicate must set zero_byok_markup=true".to_owned());
                    }
                    if predicate.get("telemetry_sent").and_then(Value::as_bool) != Some(false) {
                        return Err("audit-roi predicate must set telemetry_sent=false".to_owned());
                    }
                    let pred_jcs = to_jcs(predicate).map_err(|e| e.to_string())?;
                    let actual_sha256 = sha256_hex_lower(pred_jcs.as_bytes());
                    if actual_sha256 != expected_sha256 {
                        return Err(
                            "in-toto subject digest.sha256 mismatch against audit-roi predicate"
                                .to_owned(),
                        );
                    }
                    let rows = predicate
                        .get("compute_receipts_rows")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let actual_cost = predicate
                        .get("actual_cost_micro_usd")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let avoided = predicate
                        .get("total_measured_avoided_micro_usd")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let payload = json!({
                        "ok": true,
                        "predicate_type": SHARBH_AUDIT_ROI_PREDICATE_V1,
                        "key_id": bundle.key_id,
                        "verifying_key_hex": effective_vk,
                        "pinned_key_verified": pinned_key_verified,
                        "subject_name": subject_name,
                        "predicate_sha256": actual_sha256,
                        "compute_receipts_rows": rows,
                        "cost_center_filter": predicate.get("cost_center_filter"),
                        "rate_card_sha256": predicate.get("rate_card_sha256"),
                        "compute_receipts_head_hash": predicate.get("compute_receipts_head_hash"),
                        "actual_cost_micro_usd": actual_cost,
                        "total_measured_avoided_micro_usd": avoided,
                        "zero_byok_markup": true,
                        "telemetry_sent": false,
                        "seam04_finops": predicate.get("seam04_finops"),
                    });
                    let human = format!(
                        "OK: FinOps ROI proof bundle verified (key_id={} pinned={} rows={} actual_micro_usd={} avoided_micro_usd={} sha256={})",
                        sanitize_terminal_text(&bundle.key_id),
                        pinned_key_verified,
                        rows,
                        actual_cost,
                        avoided,
                        actual_sha256
                    );
                    if markdown {
                        let cost_center = predicate
                            .get("cost_center_filter")
                            .and_then(Value::as_str)
                            .unwrap_or("all");
                        let rate_card_sha = predicate
                            .get("rate_card_sha256")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        let md = format!(
                            "### Sharbh Offline FinOps ROI Receipt\n\n\
| Field | Value |\n\
| :--- | :--- |\n\
| Status | `VERIFIED` |\n\
| Predicate Type | `{SHARBH_AUDIT_ROI_PREDICATE_V1}` |\n\
| Compute Receipt Rows | `{rows}` |\n\
| Cost Center Filter | `{}` |\n\
| Actual Cost | `{}` (`{actual_cost}` micro-USD) |\n\
| Measured Avoided Spend | `{}` (`{avoided}` micro-USD) |\n\
| Rate Card SHA-256 | `{}` |\n\
| Pinned Key Verified | `{pinned_key_verified}` (key_id=`{}`) |\n\
| Predicate SHA-256 | `{actual_sha256}` |\n\
| Commercial Boundary | `zero_byok_markup=true`, `telemetry_sent=false` |\n\
| Disclosure | {ROI_DISCLOSURE} |",
                            escape_md_cell(cost_center),
                            format_micro_usd_dollars(actual_cost),
                            format_micro_usd_dollars(avoided),
                            escape_md_cell(rate_card_sha),
                            escape_md_cell(&bundle.key_id),
                        );
                        println!("{md}");
                        return Ok(());
                    }
                    print_or_json(&payload, json, &human)
                }
                _ => Err("unexpected in-toto predicateType".to_owned()),
            }
        }
        AuditAction::Report {
            state_dir,
            json,
            via_daemon,
        } => {
            let dir = validate_state_dir(state_dir)?;
            if via_daemon {
                let dto: srx_proto::DiagBundleDto = crate::client::rpc_call_empty(
                    &dir,
                    srx_proto::SocketPlane::Client,
                    srx_proto::CMD_DIAG_BUNDLE,
                )?;
                let payload = json!({
                    "source": "daemon",
                    "srx_version": dto.srx_version,
                    "os": dto.os,
                    "arch": dto.arch,
                    "autonomy_mode": dto.autonomy_mode,
                    "sandbox_tier": dto.sandbox_tier,
                    "egress_tier": dto.egress_tier,
                    "org_mdm_active": dto.org_mdm_active,
                    "org_mdm_sha256": dto.org_mdm_sha256,
                    "policy_bundle_sha256": dto.policy_bundle_sha256,
                    "advisory_db_sha256": dto.advisory_db_sha256,
                    "sandbox_backend": dto.sandbox_backend,
                    "recommended_tier": dto.recommended_tier,
                    "egress_enforcement": dto.egress_enforcement,
                    "can_enforce_airgap_alone": dto.can_enforce_airgap_alone,
                    "same_uid_ptrace_isolated": dto.same_uid_ptrace_isolated,
                    "cedar_schema_valid": dto.cedar_schema_valid,
                    "audit_db_present": dto.audit_db_present,
                    "audit_chain_ok": dto.audit_chain_ok,
                    "audit_table_counts": dto.audit_table_counts,
                    "audit_head_hashes": dto.audit_head_hashes,
                });
                let human = format!(
                    "Sharbh Confinement Report v{} (via daemon)\n  Platform: {} ({})\n  Axes: autonomy={:?} sandbox={:?} egress={:?}\n  OrgMdm active: {}\n  Policy bundle SHA-256: {}\n  Advisory DB SHA-256: {}\n  Sandbox backend: {} (egress_enforcement={}, airgap_alone={})\n  Cedar schema valid: {}\n  Audit DB present: {} (chain_ok={}, tables={})",
                    dto.srx_version,
                    dto.os,
                    dto.arch,
                    dto.autonomy_mode,
                    dto.sandbox_tier,
                    dto.egress_tier,
                    dto.org_mdm_active,
                    dto.policy_bundle_sha256,
                    dto.advisory_db_sha256.as_deref().unwrap_or("none"),
                    dto.sandbox_backend,
                    dto.egress_enforcement,
                    dto.can_enforce_airgap_alone,
                    dto.cedar_schema_valid,
                    dto.audit_db_present,
                    dto.audit_chain_ok,
                    dto.audit_table_counts.len(),
                );
                return print_or_json(&payload, json, &human);
            }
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

            let audit_db_path = dir.join("srx-audit.db");
            let (audit_db_present, audit_chain_ok, table_chains) =
                match fs::symlink_metadata(&audit_db_path) {
                    Ok(meta) if !meta.file_type().is_symlink() && meta.file_type().is_file() => {
                        let store = AuditStore::open_read_only(&audit_db_path)
                            .map_err(|e| e.to_string())?;
                        let chains = store
                            .verify_all_chains()
                            .map_err(|e| format!("audit hash chain verification failed: {e}"))?;
                        (true, true, chains)
                    }
                    Ok(_) => {
                        return Err("srx-audit.db must be a regular non-symlink file".to_owned());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        (false, false, Vec::new())
                    }
                    Err(err) => return Err(format!("audit database check failed: {err}")),
                };

            let payload = json!({
                "srx_version": env!("CARGO_PKG_VERSION"),
                "os": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "autonomy_mode": axes.autonomy,
                "sandbox_tier": axes.sandbox,
                "egress_tier": axes.egress,
                "org_mdm_active": org_mdm_active,
                "org_mdm_sha256": org_mdm_sha256,
                "policy_bundle_sha256": policy_bundle_sha256,
                "advisory_db_sha256": advisory_db_sha256,
                "sandbox_backend": doctor.backend_id,
                "recommended_tier": doctor.recommended_tier,
                "egress_enforcement": doctor.egress_enforcement,
                "can_enforce_airgap_alone": doctor.can_enforce_airgap_alone,
                "same_uid_ptrace_isolated": doctor.same_uid_ptrace_isolated,
                "cedar_schema_valid": doctor.cedar_schema_valid,
                "audit_db_present": audit_db_present,
                "audit_chain_ok": audit_chain_ok,
                "table_chains": table_chains,
            });
            let human = format!(
                "Sharbh Confinement Report v{}\n  Platform: {} ({})\n  Axes: autonomy={:?} sandbox={:?} egress={:?}\n  OrgMdm active: {}\n  Policy bundle SHA-256: {}\n  Advisory DB SHA-256: {}\n  Sandbox backend: {} (egress_enforcement={:?}, airgap_alone={})\n  Cedar schema valid: {}\n  Audit DB present: {} (chain_ok={}, tables={})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                axes.autonomy,
                axes.sandbox,
                axes.egress,
                org_mdm_active,
                policy_bundle_sha256,
                advisory_db_sha256.as_deref().unwrap_or("none"),
                doctor.backend_id,
                doctor.egress_enforcement,
                doctor.can_enforce_airgap_alone,
                doctor.cedar_schema_valid,
                audit_db_present,
                audit_chain_ok,
                table_chains.len(),
            );
            print_or_json(&payload, json, &human)
        }
        AuditAction::Roi(args) => cmd_audit_roi(*args),
        AuditAction::PrReceipt(args) => cmd_audit_pr_receipt(*args),
    }
}

#[cfg(test)]
mod audit_hardening_tests {
    use super::*;

    #[test]
    fn unsafe_path_and_terminal_sanitizer_strip_tags_and_separators() {
        assert!(is_unsafe_path_char('\u{2028}'));
        assert!(is_unsafe_path_char('\u{2060}'));
        assert!(is_unsafe_path_char('\u{E0001}'));
        let cleaned = sanitize_terminal_text("ok\x1b[31mred\x1b[0m\u{E0001}\u{2028}\u{2060}end");
        assert_eq!(cleaned, "okredend");
    }

    #[test]
    fn export_dsse_rejects_inverted_seq_bad_change_id_and_bad_key_id() {
        let dir = Path::new("/tmp");
        let key = Path::new("/tmp/key");
        let out = Path::new("/tmp/out.json");
        assert!(
            export_dsse_bundle_with_mdm_override(
                dir,
                &[],
                10,
                Some(5),
                None,
                10,
                false,
                key,
                "k1",
                out,
                None,
            )
            .is_err()
        );
        assert!(
            export_dsse_bundle_with_mdm_override(
                dir,
                &[],
                1,
                None,
                Some("not-hex"),
                10,
                false,
                key,
                "k1",
                out,
                None,
            )
            .is_err()
        );
        assert!(
            export_dsse_bundle_with_mdm_override(
                dir,
                &[],
                1,
                None,
                None,
                10,
                false,
                key,
                "bad\u{E0001}key",
                out,
                None,
            )
            .is_err()
        );
    }
}
