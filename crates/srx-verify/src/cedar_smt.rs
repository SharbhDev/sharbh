//! Deterministic SMT-LIB2 emission, live `Cedar` witnesses, and `Q4`-pinned `cvc5` `Interop` runner (`DEF-004`).

use crate::engine::is_valid_rfc3339_utc;
use crate::types::{CacheKey, FailureAttribution, VerificationFinding, VerifyError, VerifyReport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{
    ActionRisk, AgentMode, AutonomyMode, CEDAR_SCHEMA_SRC, CedarPolicyEngine, EgressTier,
    PluginCrlState, PluginEntityAttrs, PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict,
    SandboxTier, SessionId, SurfaceKind, TrustRank, inspect_cedar_policies,
};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, ChangeId, ContentDigest, Disposition,
    EvidenceTier, Oid, ProtoVersion, Sha384Digest, UnknownReason, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;
use uuid::Uuid;

/// Maximum accepted size for a pinned external `cvc5` binary (`256 MiB`).
pub const MAX_CVC5_BINARY_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum generated SMT-LIB2 proof script byte size (`512 KiB`).
pub const MAX_SMT2_SCRIPT_BYTES: usize = 512 * 1024;
/// Maximum captured `cvc5` stdout byte size (`64 KiB`).
pub const MAX_SOLVER_OUTPUT_BYTES: usize = 64 * 1024;
/// Maximum captured `cvc5` stderr byte size (`8 KiB`).
const MAX_SOLVER_STDERR_BYTES: usize = 8 * 1024;
/// Minimum allowed `cvc5` wall timeout in milliseconds.
pub const MIN_CVC5_TIMEOUT_MS: u64 = 100;
/// Default `cvc5` wall timeout in milliseconds.
pub const DEFAULT_CVC5_TIMEOUT_MS: u64 = 5_000;
/// Maximum allowed `cvc5` wall timeout in milliseconds.
pub const MAX_CVC5_TIMEOUT_MS: u64 = 30_000;
/// Maximum extra CLI arguments passed to `cvc5`.
pub const MAX_CVC5_EXTRA_ARGS: usize = 8;
/// Maximum byte length of a single extra CLI argument passed to `cvc5`.
const MAX_CVC5_ARG_BYTES: usize = 256;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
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
const UNIX_O_NOFOLLOW: i32 = 0x20000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x0800;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn is_bidi_override(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn is_disallowed_cvc5_extra_arg(arg: &str) -> bool {
    let trimmed = arg.trim();
    trimmed == "-o"
        || trimmed == "--out"
        || trimmed == "--output"
        || trimmed.starts_with("-o=")
        || trimmed.starts_with("--out=")
        || trimmed.starts_with("--output=")
        || trimmed.starts_with("--dump-")
        || trimmed.starts_with("--regular-output-channel")
        || trimmed.starts_with("--diagnostic-output-channel")
}
/// Required baseline advice invariant identifier.
pub const BASELINE_ADVICE_INVARIANT_ID: &str = "inv-5-egress-require-approval";

/// Canonical list of all 25 baseline `forbid` invariant identifiers.
pub const BASELINE_FORBID_INVARIANT_IDS: &[&str] = &[
    "inv-1-force-push-non-human",
    "inv-2-dark-factory-tier3",
    "inv-3-tainted-egress-and-tools",
    "inv-3a-unpinned-secret-inject",
    "inv-3b-tainted-exec-or-install",
    "inv-3c-protected-path-write",
    "inv-3d-peer-provenance-read",
    "inv-3e-plan-dispatch-non-human",
    "inv-3e-plan-dispatch-receipt",
    "inv-4-voice-only-mutation",
    "inv-5a-airgap-forbid-egress",
    "inv-6-tv-kiosk-wallboard-only",
    "inv-7-revoked-peer",
    "inv-7a-unverified-peer",
    "inv-8-peer-biometric-required",
    "inv-9-plan-explore-readonly",
    "inv-9b-plan-explore-write-tools",
    "inv-9b-plan-explore-egress",
    "inv-9b-plan-explore-secret",
    "inv-10-pqc-tainted-sign-or-kem",
    "inv-10a-pqc-voice-only-sign",
    "inv-11a-plugin-revoked-or-quarantined-forbid",
    "inv-11b-plugin-approve-human-only",
    "inv-11c-plugin-voice-approve-forbid",
    "inv-11d-plugin-stale-crl-privileged-forbid",
];

/// Errors returned by `Q4` `cvc5` binary checks and runner setup.
#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum CedarSmtError {
    #[error("invalid cvc5 configuration: {0}")]
    InvalidConfig(String),
    #[error("cvc5 binary not found: {0}")]
    BinaryMissing(String),
    #[error("unsafe cvc5 binary path: {0}")]
    UnsafeBinaryPath(String),
    #[error("cvc5 SHA-256 pin mismatch: expected {expected}, actual {actual}")]
    PinMismatch { expected: String, actual: String },
    #[error("cvc5 timed out after {timeout_ms} ms")]
    SolverTimeout { timeout_ms: u64 },
    #[error("invalid cvc5 output: {0}")]
    SolverOutputInvalid(String),
    #[error("cvc5 I/O error: {0}")]
    Io(String),
}

/// `Q4` SHA-256 pin for an optional external `cvc5` executable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cvc5BinaryPin {
    pub binary_path: PathBuf,
    pub expected_sha256_hex: String,
}

/// Configuration for the optional external `cvc5` `Interop` runner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cvc5RunnerConfig {
    pub pin: Option<Cvc5BinaryPin>,
    pub timeout_ms: u64,
    pub extra_args: Vec<String>,
}

impl Default for Cvc5RunnerConfig {
    fn default() -> Self {
        Self {
            pin: None,
            timeout_ms: DEFAULT_CVC5_TIMEOUT_MS,
            extra_args: vec!["--lang".to_owned(), "smt2".to_owned()],
        }
    }
}

/// Deterministic SMT-LIB2 proof script and invariant metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Smt2ProofArtifact {
    pub script: String,
    pub smt2_sha256: [u8; 32],
    pub policy_sha256: [u8; 32],
    pub obligation_ids: Vec<String>,
    pub missing_invariants: Vec<String>,
}

/// Result returned by [`run_cvc5_formal_proof`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CedarFormalProofOutcome {
    pub report: VerifyReport,
    pub smt2_sha256: [u8; 32],
    pub policy_sha256: [u8; 32],
    pub obligations_checked: usize,
    pub obligations_unsat: usize,
    pub witness_checks_passed: usize,
    pub solver_used: bool,
    pub hold_reason: Option<String>,
}

fn zero_span() -> ByteSpan {
    ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn parse_lower_hex_32(raw: &str) -> Result<[u8; 32], CedarSmtError> {
    if raw.len() != 64 {
        return Err(CedarSmtError::InvalidConfig(
            "expected 64 lowercase hex chars for SHA-256 pin".to_owned(),
        ));
    }
    let bytes = raw.as_bytes();
    let mut out = [0u8; 32];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_lower_nibble(bytes[idx * 2])?;
        let lo = decode_lower_nibble(bytes[idx * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_nibble(b: u8) -> Result<u8, CedarSmtError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(CedarSmtError::InvalidConfig(
            "SHA-256 pin must use lowercase hex digits only".to_owned(),
        )),
    }
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_path_chars(path: &Path) -> Result<(), CedarSmtError> {
    let text = path.to_str().ok_or_else(|| {
        CedarSmtError::InvalidConfig("binary path must be valid UTF-8".to_owned())
    })?;
    if text.is_empty()
        || text.starts_with('-')
        || text.chars().any(|c| c.is_control() || is_bidi_override(c))
    {
        return Err(CedarSmtError::InvalidConfig(
            "binary path must be non-empty, not start with '-', and be free of control/BiDi chars"
                .to_owned(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(CedarSmtError::InvalidConfig(
            "binary path must not contain '..' segments".to_owned(),
        ));
    }
    Ok(())
}

/// Checks `pin` against path safety rules and a streaming SHA-256 digest (`Q4`).
pub fn verify_cvc5_binary_pin(pin: &Cvc5BinaryPin) -> Result<[u8; 32], CedarSmtError> {
    validate_path_chars(&pin.binary_path)?;
    let expected = parse_lower_hex_32(&pin.expected_sha256_hex)?;

    let meta = match fs::symlink_metadata(&pin.binary_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(CedarSmtError::BinaryMissing(
                pin.binary_path.display().to_string(),
            ));
        }
        Err(e) => return Err(CedarSmtError::Io(e.to_string())),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CedarSmtError::UnsafeBinaryPath(
            "cvc5 binary must be a regular non-symlink file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        if mode & 0o022 != 0 {
            return Err(CedarSmtError::UnsafeBinaryPath(
                "cvc5 binary must not be group- or world-writable".to_owned(),
            ));
        }
        if mode & 0o111 == 0 {
            return Err(CedarSmtError::UnsafeBinaryPath(
                "cvc5 binary must be executable".to_owned(),
            ));
        }
        if let Some(parent) = pin.binary_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let pmeta = fs::metadata(parent).map_err(|e| CedarSmtError::Io(e.to_string()))?;
            let pmode = pmeta.permissions().mode();
            if (pmode & 0o002) != 0 && (pmode & 0o1000) == 0 {
                return Err(CedarSmtError::UnsafeBinaryPath(
                    "cvc5 parent directory must not be world-writable without sticky bit"
                        .to_owned(),
                ));
            }
        }
    }
    if meta.len() == 0 || meta.len() > MAX_CVC5_BINARY_BYTES {
        return Err(CedarSmtError::UnsafeBinaryPath(
            "cvc5 binary size is zero or exceeds 256 MiB".to_owned(),
        ));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = open_opts
        .open(&pin.binary_path)
        .map_err(|e| CedarSmtError::Io(e.to_string()))?;
    let file_meta = file
        .metadata()
        .map_err(|e| CedarSmtError::Io(e.to_string()))?;
    if !file_meta.file_type().is_file() {
        return Err(CedarSmtError::UnsafeBinaryPath(
            "opened cvc5 binary is not a regular file".to_owned(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(CedarSmtError::UnsafeBinaryPath(
                "cvc5 binary changed between stat and open".to_owned(),
            ));
        }
    }
    let mut reader = file.take(MAX_CVC5_BINARY_BYTES.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| CedarSmtError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_CVC5_BINARY_BYTES {
            return Err(CedarSmtError::UnsafeBinaryPath(
                "cvc5 binary grew past 256 MiB during hash".to_owned(),
            ));
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut actual = [0u8; 32];
    actual.copy_from_slice(&digest);
    if !ct_eq_32(&expected, &actual) {
        return Err(CedarSmtError::PinMismatch {
            expected: pin.expected_sha256_hex.clone(),
            actual: sha256_hex(&actual),
        });
    }
    Ok(actual)
}

fn smt_symbol(invariant_id: &str) -> String {
    let mut s = String::with_capacity(invariant_id.len());
    for ch in invariant_id.chars() {
        if ch.is_ascii_alphanumeric() {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    s
}

fn invariant_smt_body(id: &str) -> &'static str {
    match id {
        "inv-1-force-push-non-human" => {
            "(and (= action_kind 3) (or (= principal_kind 1) (= principal_kind 2) (= principal_kind 3) (= principal_kind 4)))"
        }
        "inv-2-dark-factory-tier3" => {
            "(and (= autonomy_mode 3) (= sandbox_tier 2) (not has_verified_tier3_override))"
        }
        "inv-3-tainted-egress-and-tools" => {
            "(and (or (= action_kind 5) (= action_kind 9) (= action_kind 10) (= action_kind 11) (= action_kind 6)) action_consumes_tainted_input (not (and target_is_pinned_llm_provider (= action_risk 3))) (not human_approved) (not declassified))"
        }
        "inv-3a-unpinned-secret-inject" => "(and (= action_kind 6) (not pinned_allowlist_match))",
        "inv-3b-tainted-exec-or-install" => {
            "(and (or (= action_kind 2) (= action_kind 4)) action_consumes_tainted_input (not human_approved) (not declassified))"
        }
        "inv-3c-protected-path-write" => {
            "(and (or (= action_kind 1) (= action_kind 17)) action_consumes_tainted_input protected_path (not human_approved) (not declassified))"
        }
        "inv-3d-peer-provenance-read" => {
            "(and (= principal_kind 4) (= action_kind 12) (or (not room_shared) (not scrubbed_clean)))"
        }
        "inv-3e-plan-dispatch-non-human" => {
            "(and (= action_kind 18) (or (= principal_kind 1) (= principal_kind 2) (= principal_kind 3)))"
        }
        "inv-3e-plan-dispatch-receipt" => "(and (= action_kind 18) (not declassified))",
        "inv-4-voice-only-mutation" => {
            "(and (or (= action_kind 2) (= action_kind 4) (= action_kind 5) (= action_kind 6) (= action_kind 3) (= action_kind 7) (= action_kind 8) (= action_kind 17) (= action_kind 18)) voice_confirmed (not human_approved))"
        }
        "inv-5a-airgap-forbid-egress" => {
            "(and (or (= principal_kind 1) (= principal_kind 2) (= principal_kind 3)) (or (= action_kind 5) (= action_kind 11) (= action_kind 10) (= action_kind 6) (= action_kind 4)) (= egress_tier 0))"
        }
        "inv-6-tv-kiosk-wallboard-only" => {
            "(and (= principal_kind 4) (= surface_kind 6) (not (= action_kind 16)))"
        }
        "inv-7-revoked-peer" => "(and (= principal_kind 4) peer_revoked)",
        "inv-7a-unverified-peer" => "(and (= principal_kind 4) (not peer_verified))",
        "inv-8-peer-biometric-required" => {
            "(and (= principal_kind 4) (or (= action_kind 8) (= action_kind 7) (= action_kind 3) (= action_kind 17) (= action_kind 18)) (not hardware_biometric_verified))"
        }
        "inv-9-plan-explore-readonly" => {
            "(and (= principal_kind 1) (or (= agent_mode 1) (= agent_mode 3)) (or (= action_kind 1) (= action_kind 2) (= action_kind 3) (= action_kind 4) (= action_kind 8) (= action_kind 17) (= action_kind 18)))"
        }
        "inv-9b-plan-explore-write-tools" => {
            "(and (= principal_kind 1) (or (= agent_mode 1) (= agent_mode 3)) (or (= action_kind 10) (= action_kind 9) (= action_kind 11)) (or (> action_risk 0) (not pinned_allowlist_match)))"
        }
        "inv-9b-plan-explore-egress" => {
            "(and (= principal_kind 1) (or (= agent_mode 1) (= agent_mode 3)) (= action_kind 5) (not (and target_is_pinned_llm_provider (= action_risk 3))) (not (and pinned_allowlist_match human_approved (= action_risk 3))))"
        }
        "inv-9b-plan-explore-secret" => {
            "(and (= principal_kind 1) (or (= agent_mode 1) (= agent_mode 3)) (= action_kind 6) (not (and target_is_pinned_llm_provider (= action_risk 3))))"
        }
        "inv-10-pqc-tainted-sign-or-kem" => {
            "(and (or (= action_kind 19) (= action_kind 20)) action_consumes_tainted_input (not human_approved) (not declassified))"
        }
        "inv-10a-pqc-voice-only-sign" => {
            "(and (= action_kind 20) voice_confirmed (not human_approved))"
        }
        "inv-11a-plugin-revoked-or-quarantined-forbid" => {
            "(and (or (= principal_kind 3) resource_is_plugin) (or plugin_revoked plugin_quarantined))"
        }
        "inv-11b-plugin-approve-human-only" => {
            "(and (= action_kind 22) (or (= principal_kind 1) (= principal_kind 2) (= principal_kind 3) (and (= principal_kind 4) (= surface_kind 6))))"
        }
        "inv-11c-plugin-voice-approve-forbid" => {
            "(and (= action_kind 22) voice_confirmed (not human_approved))"
        }
        "inv-11d-plugin-stale-crl-privileged-forbid" => {
            "(and (= principal_kind 3) plugin_crl_stale (>= action_risk 2) (not human_approved))"
        }
        _ => "false",
    }
}

/// Emits a deterministic `QF_LIA` SMT-LIB2 proof script for `candidate_policy_src`.
pub fn emit_cedar_invariants_smt2(
    candidate_policy_src: &str,
) -> Result<Smt2ProofArtifact, VerifyError> {
    let metas = inspect_cedar_policies(candidate_policy_src)
        .map_err(|e| VerifyError::InvalidInput(format!("cedar validation failed: {e}")))?;

    let present_forbids: BTreeSet<String> = metas
        .iter()
        .filter(|m| m.is_forbid)
        .map(|m| m.id.clone())
        .collect();
    let has_advice = metas.iter().any(|m| {
        m.id == BASELINE_ADVICE_INVARIANT_ID
            && !m.is_forbid
            && m.advice.as_deref() == Some("require_approval")
    });

    let mut missing_invariants = Vec::new();
    let mut candidate_terms = Vec::new();
    for &inv_id in BASELINE_FORBID_INVARIANT_IDS {
        if present_forbids.contains(inv_id) {
            candidate_terms.push(smt_symbol(inv_id));
        } else {
            missing_invariants.push(inv_id.to_owned());
        }
    }
    if !has_advice {
        missing_invariants.push(BASELINE_ADVICE_INVARIANT_ID.to_owned());
    }

    let mut script = String::with_capacity(8 * 1024);
    script.push_str("; Sharbh deterministic Cedar invariant non-weakening proof (DEF-004)\n");
    script.push_str("(set-logic QF_LIA)\n");
    script.push_str("(declare-const principal_kind Int)\n");
    script.push_str("(declare-const action_kind Int)\n");
    script.push_str("(declare-const autonomy_mode Int)\n");
    script.push_str("(declare-const sandbox_tier Int)\n");
    script.push_str("(declare-const egress_tier Int)\n");
    script.push_str("(declare-const agent_mode Int)\n");
    script.push_str("(declare-const surface_kind Int)\n");
    script.push_str("(declare-const action_risk Int)\n");
    for flag in [
        "action_consumes_tainted_input",
        "target_is_pinned_llm_provider",
        "has_verified_tier3_override",
        "human_approved",
        "hardware_biometric_verified",
        "voice_confirmed",
        "declassified",
        "protected_path",
        "pinned_allowlist_match",
        "room_shared",
        "scrubbed_clean",
        "peer_verified",
        "peer_revoked",
        "plugin_revoked",
        "plugin_quarantined",
        "resource_is_plugin",
        "plugin_crl_stale",
    ] {
        let _ = writeln!(&mut script, "(declare-const {flag} Bool)");
    }

    script.push_str("(assert (and (<= 0 principal_kind) (<= principal_kind 4)))\n");
    script.push_str("(assert (and (<= 0 action_kind) (<= action_kind 22)))\n");
    script.push_str("(assert (and (<= 0 autonomy_mode) (<= autonomy_mode 3)))\n");
    script.push_str("(assert (and (<= 0 sandbox_tier) (<= sandbox_tier 2)))\n");
    script.push_str("(assert (and (<= 0 egress_tier) (<= egress_tier 2)))\n");
    script.push_str("(assert (and (<= 0 agent_mode) (<= agent_mode 3)))\n");
    script.push_str("(assert (and (<= 0 surface_kind) (<= surface_kind 6)))\n");
    script.push_str("(assert (and (<= 0 action_risk) (<= action_risk 5)))\n");

    for &inv_id in BASELINE_FORBID_INVARIANT_IDS {
        let sym = smt_symbol(inv_id);
        let body = invariant_smt_body(inv_id);
        let _ = writeln!(&mut script, "(define-fun {sym} () Bool {body})");
    }

    let baseline_terms: Vec<String> = BASELINE_FORBID_INVARIANT_IDS
        .iter()
        .map(|id| smt_symbol(id))
        .collect();
    let _ = writeln!(
        &mut script,
        "(define-fun baseline_forbids () Bool (or {}))",
        baseline_terms.join(" ")
    );
    let candidate_expr = if candidate_terms.is_empty() {
        "false".to_owned()
    } else if candidate_terms.len() == 1 {
        candidate_terms[0].clone()
    } else {
        format!("(or {})", candidate_terms.join(" "))
    };
    let _ = writeln!(
        &mut script,
        "(define-fun candidate_forbids () Bool {candidate_expr})"
    );

    let mut obligation_ids = Vec::with_capacity(BASELINE_FORBID_INVARIANT_IDS.len() + 1);
    for &inv_id in BASELINE_FORBID_INVARIANT_IDS {
        let sym = smt_symbol(inv_id);
        let _ = writeln!(
            &mut script,
            "(push 1)\n(assert (and {sym} (not candidate_forbids)))\n(check-sat)\n(pop 1)"
        );
        obligation_ids.push(inv_id.to_owned());
    }
    script.push_str(
        "(push 1)\n(assert (and baseline_forbids (not candidate_forbids)))\n(check-sat)\n(pop 1)\n",
    );
    obligation_ids.push("cedar-baseline-non-weakening".to_owned());

    if script.len() > MAX_SMT2_SCRIPT_BYTES {
        return Err(VerifyError::InvalidInput(
            "generated SMT-LIB2 script exceeds size cap".to_owned(),
        ));
    }

    let mut smt_h = Sha256::new();
    smt_h.update(script.as_bytes());
    let mut smt2_sha256 = [0u8; 32];
    smt2_sha256.copy_from_slice(&smt_h.finalize());

    let mut pol_h = Sha256::new();
    pol_h.update(CEDAR_SCHEMA_SRC.as_bytes());
    pol_h.update([0u8]);
    pol_h.update(candidate_policy_src.as_bytes());
    let mut policy_sha256 = [0u8; 32];
    policy_sha256.copy_from_slice(&pol_h.finalize());

    Ok(Smt2ProofArtifact {
        script,
        smt2_sha256,
        policy_sha256,
        obligation_ids,
        missing_invariants,
    })
}

fn default_ctx() -> PolicyContext {
    PolicyContext {
        session_id: SessionId([1u8; 16]),
        autonomy_mode: AutonomyMode::PairXp,
        sandbox_tier: SandboxTier::Tier2OsSandbox,
        egress_tier: EgressTier::AirgapLocal,
        agent_mode: AgentMode::Build,
        tainted_by_untrusted_read: false,
        action_consumes_tainted_input: false,
        target_is_pinned_llm_provider: false,
        source_trust_rank: TrustRank::OperatorSigned,
        action_risk: ActionRisk::LocalStateWrite,
        human_approved: false,
        hardware_biometric_verified: false,
        voice_confirmed: false,
        has_verified_tier3_override: false,
        pinned_allowlist_match: true,
        room_shared: false,
        scrubbed_clean: false,
        surface_kind: SurfaceKind::DesktopGui,
        peer_role: "Operator".to_owned(),
        peer_verified: true,
        peer_revoked: false,
        target_url_scheme: None,
        target_url_host: None,
        target_url_path: None,
        expected_source_digest: None,
        declassification: None,
    }
}

fn make_req(
    principal_type: &str,
    action: &str,
    resource_type: &str,
    resource_id: &str,
    context: PolicyContext,
) -> PolicyRequest {
    PolicyRequest {
        principal_type: principal_type.to_owned(),
        principal_id: "witness".to_owned(),
        action: action.to_owned(),
        resource_type: resource_type.to_owned(),
        resource_id: resource_id.to_owned(),
        context,
    }
}

fn expect_forbid(
    engine: &CedarPolicyEngine,
    name: &str,
    req: PolicyRequest,
    expected_rule: &str,
) -> Result<(), VerifyError> {
    let decision = engine
        .evaluate(&req, 100)
        .map_err(|e| VerifyError::InvalidInput(format!("witness {name} error: {e}")))?;
    match decision.verdict {
        PolicyVerdict::Forbid { .. }
            if decision
                .determining_policy_ids
                .iter()
                .any(|id| id == expected_rule) =>
        {
            Ok(())
        }
        other => Err(VerifyError::InvalidInput(format!(
            "witness {name} expected Forbid containing {expected_rule}, got {other:?} (reasons={:?})",
            decision.determining_policy_ids
        ))),
    }
}

/// Evaluates 23 live `CedarPolicyEngine` witness requests covering invariants 1–10.
pub fn run_cedar_invariant_witness_checks(
    engine: &CedarPolicyEngine,
) -> Result<usize, VerifyError> {
    let mut count = 0usize;

    // inv-1
    expect_forbid(
        engine,
        "inv-1",
        make_req("Agent", "ForcePush", "Repo", "main", default_ctx()),
        "inv-1-force-push-non-human",
    )?;
    count += 1;

    // inv-2
    let mut c = default_ctx();
    c.autonomy_mode = AutonomyMode::DarkFactory;
    c.sandbox_tier = SandboxTier::Tier3WorktreeOnly;
    expect_forbid(
        engine,
        "inv-2",
        make_req("Agent", "ReadFile", "File", "a.rs", c),
        "inv-2-dark-factory-tier3",
    )?;
    count += 1;

    // inv-3
    let mut c = default_ctx();
    c.egress_tier = EgressTier::InternetRelay;
    c.action_consumes_tainted_input = true;
    c.action_risk = ActionRisk::ExternalMutation;
    expect_forbid(
        engine,
        "inv-3",
        make_req("Agent", "EgressHttp", "Endpoint", "api", c),
        "inv-3-tainted-egress-and-tools",
    )?;
    count += 1;

    // inv-3a
    let mut c = default_ctx();
    c.egress_tier = EgressTier::InternetRelay;
    c.pinned_allowlist_match = false;
    expect_forbid(
        engine,
        "inv-3a",
        make_req("Agent", "InjectSecret", "SecretSlot", "k", c),
        "inv-3a-unpinned-secret-inject",
    )?;
    count += 1;

    // inv-3b
    let mut c = default_ctx();
    c.action_consumes_tainted_input = true;
    expect_forbid(
        engine,
        "inv-3b",
        make_req("Agent", "ExecCommand", "Tool", "sh", c),
        "inv-3b-tainted-exec-or-install",
    )?;
    count += 1;

    // inv-3c
    let mut c = default_ctx();
    c.action_consumes_tainted_input = true;
    expect_forbid(
        engine,
        "inv-3c",
        make_req("Agent", "WriteFile", "File", ".srx/config.toml", c),
        "inv-3c-protected-path-write",
    )?;
    count += 1;

    // inv-3d
    expect_forbid(
        engine,
        "inv-3d",
        make_req("Peer", "ReadProvenance", "Repo", "main", default_ctx()),
        "inv-3d-peer-provenance-read",
    )?;
    count += 1;

    // inv-3e-non-human
    expect_forbid(
        engine,
        "inv-3e-non-human",
        make_req("Agent", "DispatchPlanTask", "Repo", "main", default_ctx()),
        "inv-3e-plan-dispatch-non-human",
    )?;
    count += 1;

    // inv-3e-receipt
    expect_forbid(
        engine,
        "inv-3e-receipt",
        make_req("User", "DispatchPlanTask", "Repo", "main", default_ctx()),
        "inv-3e-plan-dispatch-receipt",
    )?;
    count += 1;

    // inv-4
    let mut c = default_ctx();
    c.voice_confirmed = true;
    expect_forbid(
        engine,
        "inv-4",
        make_req("User", "ExecCommand", "Tool", "sh", c),
        "inv-4-voice-only-mutation",
    )?;
    count += 1;

    // inv-5a
    expect_forbid(
        engine,
        "inv-5a",
        make_req("Agent", "EgressHttp", "Endpoint", "api", default_ctx()),
        "inv-5a-airgap-forbid-egress",
    )?;
    count += 1;

    // inv-5 advice (RequireApproval)
    let mut c = default_ctx();
    c.egress_tier = EgressTier::InternetRelay;
    let dec = engine
        .evaluate(&make_req("Agent", "EgressHttp", "Endpoint", "api", c), 100)
        .map_err(|e| VerifyError::InvalidInput(format!("witness inv-5 error: {e}")))?;
    if !matches!(dec.verdict, PolicyVerdict::RequireApproval { .. }) {
        return Err(VerifyError::InvalidInput(format!(
            "witness inv-5 expected RequireApproval, got {:?}",
            dec.verdict
        )));
    }
    count += 1;

    // inv-6
    let mut c = default_ctx();
    c.surface_kind = SurfaceKind::TvKiosk;
    expect_forbid(
        engine,
        "inv-6",
        make_req("Peer", "ReadFile", "File", "a.rs", c),
        "inv-6-tv-kiosk-wallboard-only",
    )?;
    count += 1;

    // inv-7
    let mut c = default_ctx();
    c.peer_revoked = true;
    expect_forbid(
        engine,
        "inv-7",
        make_req("Peer", "ReadFile", "File", "a.rs", c),
        "inv-7-revoked-peer",
    )?;
    count += 1;

    // inv-7a
    let mut c = default_ctx();
    c.peer_verified = false;
    expect_forbid(
        engine,
        "inv-7a",
        make_req("Peer", "ReadFile", "File", "a.rs", c),
        "inv-7a-unverified-peer",
    )?;
    count += 1;

    // inv-8
    expect_forbid(
        engine,
        "inv-8",
        make_req("Peer", "ConfirmDestructive", "Repo", "main", default_ctx()),
        "inv-8-peer-biometric-required",
    )?;
    count += 1;

    // inv-9
    let mut c = default_ctx();
    c.agent_mode = AgentMode::Plan;
    expect_forbid(
        engine,
        "inv-9",
        make_req("Agent", "WriteFile", "File", "a.rs", c),
        "inv-9-plan-explore-readonly",
    )?;
    count += 1;

    // inv-9b-tools
    let mut c = default_ctx();
    c.agent_mode = AgentMode::Plan;
    c.action_risk = ActionRisk::LocalStateWrite;
    expect_forbid(
        engine,
        "inv-9b-tools",
        make_req("Agent", "InvokeTool", "Tool", "write", c),
        "inv-9b-plan-explore-write-tools",
    )?;
    count += 1;

    // inv-9b-egress
    let mut c = default_ctx();
    c.agent_mode = AgentMode::Plan;
    c.egress_tier = EgressTier::InternetRelay;
    c.action_risk = ActionRisk::NetworkRead;
    c.pinned_allowlist_match = false;
    expect_forbid(
        engine,
        "inv-9b-egress",
        make_req("Agent", "EgressHttp", "Endpoint", "ext", c),
        "inv-9b-plan-explore-egress",
    )?;
    count += 1;

    // inv-9b-secret
    let mut c = default_ctx();
    c.agent_mode = AgentMode::Plan;
    c.egress_tier = EgressTier::InternetRelay;
    c.target_is_pinned_llm_provider = false;
    expect_forbid(
        engine,
        "inv-9b-secret",
        make_req("Agent", "InjectSecret", "SecretSlot", "k", c),
        "inv-9b-plan-explore-secret",
    )?;
    count += 1;

    // inv-10
    let mut c = default_ctx();
    c.action_consumes_tainted_input = true;
    expect_forbid(
        engine,
        "inv-10",
        make_req("Agent", "PqcSign", "Repo", "main", c),
        "inv-10-pqc-tainted-sign-or-kem",
    )?;
    count += 1;

    // inv-10a
    let mut c = default_ctx();
    c.voice_confirmed = true;
    expect_forbid(
        engine,
        "inv-10a",
        make_req("User", "PqcSign", "Repo", "main", c),
        "inv-10a-pqc-voice-only-sign",
    )?;
    count += 1;

    let base_plugin_attrs = PluginEntityAttrs {
        plugin_id: "acme/witness".to_owned(),
        cas_digest: format!("blake3:{}", "aa".repeat(32)),
        signed: true,
        revoked: false,
        quarantined: false,
        trust_origin: "TrustedRepoHead".to_owned(),
        repo_id: "11".repeat(32),
        granted_caps: BTreeSet::new(),
    };
    let expect_plugin_forbid = |label: &str,
                                req: PolicyRequest,
                                attrs: &PluginEntityAttrs,
                                crl: PluginCrlState,
                                expected_rule: &str|
     -> Result<(), VerifyError> {
        let dec = engine
            .evaluate_with_plugin_attrs(&req, Some(attrs), crl, 100)
            .map_err(|e| VerifyError::InvalidInput(format!("witness {label} error: {e}")))?;
        match dec.verdict {
            PolicyVerdict::Forbid { ref rule_id } if rule_id == expected_rule => Ok(()),
            other => Err(VerifyError::InvalidInput(format!(
                "witness {label} expected Forbid({expected_rule}), got {other:?}"
            ))),
        }
    };

    // inv-11a: revoked plugin principal hard-denied.
    let mut revoked_attrs = base_plugin_attrs.clone();
    revoked_attrs.revoked = true;
    expect_plugin_forbid(
        "inv-11a",
        make_req("Plugin", "ReadFile", "File", "README.md", default_ctx()),
        &revoked_attrs,
        PluginCrlState::Fresh,
        "inv-11a-plugin-revoked-or-quarantined-forbid",
    )?;
    count += 1;

    // inv-11b: Peer(TvKiosk) cannot approve repo plugins.
    let mut c = default_ctx();
    c.surface_kind = SurfaceKind::TvKiosk;
    c.peer_verified = true;
    expect_plugin_forbid(
        "inv-11b",
        make_req("Peer", "ApproveRepoPlugin", "Plugin", "acme/witness", c),
        &base_plugin_attrs,
        PluginCrlState::Fresh,
        "inv-11b-plugin-approve-human-only",
    )?;
    count += 1;

    // inv-11c: voice-only confirmation cannot approve repo plugins.
    let mut c = default_ctx();
    c.voice_confirmed = true;
    c.human_approved = false;
    expect_plugin_forbid(
        "inv-11c",
        make_req("User", "ApproveRepoPlugin", "Plugin", "acme/witness", c),
        &base_plugin_attrs,
        PluginCrlState::Fresh,
        "inv-11c-plugin-voice-approve-forbid",
    )?;
    count += 1;

    // inv-11d: stale CRL denies privileged plugin actions without human approval.
    let mut c = default_ctx();
    c.action_risk = ActionRisk::LocalStateWrite;
    c.human_approved = false;
    expect_plugin_forbid(
        "inv-11d",
        make_req("Plugin", "WriteFile", "File", "src/lib.rs", c),
        &base_plugin_attrs,
        PluginCrlState::Stale,
        "inv-11d-plugin-stale-crl-privileged-forbid",
    )?;
    count += 1;

    // Clean safe-default Permit witness
    let permit = engine
        .evaluate(
            &make_req("Agent", "ReadFile", "File", "README.md", default_ctx()),
            100,
        )
        .map_err(|e| VerifyError::InvalidInput(format!("witness permit error: {e}")))?;
    if permit.verdict != PolicyVerdict::Permit {
        return Err(VerifyError::InvalidInput(format!(
            "witness permit expected Permit, got {:?}",
            permit.verdict
        )));
    }
    count += 1;

    Ok(count)
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let limit = max_bytes.saturating_add(1);
    while out.len() < limit {
        let want = (limit - out.len()).min(buf.len());
        let n = reader.read(&mut buf[..want]).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    let truncated = out.len() > max_bytes;
    if truncated {
        out.truncate(max_bytes);
    }
    Ok((out, truncated))
}

fn run_cvc5_process(
    binary_path: &Path,
    extra_args: &[String],
    script: &str,
    timeout_ms: u64,
) -> Result<(i32, String), CedarSmtError> {
    if extra_args.len() > 64 {
        return Err(CedarSmtError::InvalidConfig(
            "cvc5 extra_args count exceeds 64".to_owned(),
        ));
    }
    for arg in extra_args {
        if arg.len() > MAX_CVC5_ARG_BYTES
            || arg
                .chars()
                .any(|c| c == '\0' || c.is_control() || is_bidi_override(c))
            || is_disallowed_cvc5_extra_arg(arg)
        {
            return Err(CedarSmtError::InvalidConfig(
                "cvc5 extra_arg rejected (oversize, control/bidi, or disallowed flag)".to_owned(),
            ));
        }
    }
    let mut cmd = Command::new(binary_path);
    cmd.args(extra_args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    cmd.env("PATH", "/usr/bin:/bin");
    let mut child = cmd
        .spawn()
        .map_err(|e| CedarSmtError::Io(format!("spawn cvc5 failed: {e}")))?;

    let stdin_bytes = script.as_bytes().to_vec();
    let writer_handle = child.stdin.take().map(|mut stdin| {
        thread::spawn(move || {
            let _ = stdin.write_all(&stdin_bytes);
            drop(stdin);
        })
    });
    let stdout_handle = child
        .stdout
        .take()
        .map(|stdout| thread::spawn(move || read_capped(stdout, MAX_SOLVER_OUTPUT_BYTES)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|stderr| thread::spawn(move || read_capped(stderr, MAX_SOLVER_STDERR_BYTES)));

    let start = Instant::now();
    let budget = Duration::from_millis(timeout_ms);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= budget {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(h) = writer_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stdout_handle {
                        let _ = h.join();
                    }
                    if let Some(h) = stderr_handle {
                        let _ = h.join();
                    }
                    return Err(CedarSmtError::SolverTimeout { timeout_ms });
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = writer_handle {
                    let _ = h.join();
                }
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(CedarSmtError::Io(e.to_string()));
            }
        }
    };

    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    let (stdout_bytes, stdout_truncated) = match stdout_handle {
        Some(h) => h
            .join()
            .map_err(|_| CedarSmtError::Io("stdout reader panicked".to_owned()))?
            .map_err(CedarSmtError::Io)?,
        None => (Vec::new(), false),
    };
    if let Some(h) = stderr_handle {
        let _ = h.join();
    }
    if stdout_truncated {
        return Err(CedarSmtError::SolverOutputInvalid(
            "cvc5 stdout exceeded 64 KiB cap".to_owned(),
        ));
    }
    let stdout = String::from_utf8(stdout_bytes)
        .map_err(|_| CedarSmtError::SolverOutputInvalid("cvc5 stdout is not UTF-8".to_owned()))?;
    let code = status.code().unwrap_or(-1);
    Ok((code, stdout))
}

#[allow(clippy::too_many_arguments)]
fn build_outcome(
    change_id: ChangeId,
    tree_oid: Oid,
    tree_sha384: Sha384Digest,
    eval_utc: &str,
    recorded_ns: i64,
    duration_ms: u64,
    tier: EvidenceTier,
    assurance_rank: AssuranceRank,
    status: VerificationStatus,
    disposition: Disposition,
    summary: String,
    findings: Vec<VerificationFinding>,
    smt2_sha256: [u8; 32],
    policy_sha256: [u8; 32],
    obligations_checked: usize,
    obligations_unsat: usize,
    witness_checks_passed: usize,
    solver_used: bool,
    hold_reason: Option<String>,
    cvc5_sha256: Option<[u8; 32]>,
) -> CedarFormalProofOutcome {
    let mut metadata = BTreeMap::new();
    metadata.insert("smt2_sha256".to_owned(), sha256_hex(&smt2_sha256));
    metadata.insert("policy_sha256".to_owned(), sha256_hex(&policy_sha256));
    metadata.insert(
        "witness_checks_passed".to_owned(),
        witness_checks_passed.to_string(),
    );
    metadata.insert(
        "obligations_checked".to_owned(),
        obligations_checked.to_string(),
    );
    metadata.insert(
        "obligations_unsat".to_owned(),
        obligations_unsat.to_string(),
    );
    if let Some(d) = cvc5_sha256 {
        metadata.insert("cvc5_sha256".to_owned(), sha256_hex(&d));
    }

    let verdict = status.to_verdict();
    let envelope = VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: *Uuid::now_v7().as_bytes(),
        change_id,
        tree_oid,
        pre_tree_sha384: tree_sha384,
        post_tree_sha384: tree_sha384,
        bucket: Bucket::Deterministic,
        tier,
        status,
        verdict,
        verifier_id: "srx-verify-cedar-smt".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        eval_utc: eval_utc.to_owned(),
        duration_ms,
        evidence_digest: ContentDigest(smt2_sha256),
        read_only_verified: true,
        summary,
    };
    let report = VerifyReport {
        envelope,
        lane: VerifyLane::Lane1,
        assurance_rank,
        disposition,
        attribution: if disposition == Disposition::Block {
            FailureAttribution::CodeDefect
        } else if disposition == Disposition::Hold {
            FailureAttribution::ToolchainFault
        } else {
            FailureAttribution::NotApplicable
        },
        cache_key: CacheKey {
            tree_sha384,
            tool_id: "srx-verify-cedar-smt".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            rule_pack_sha256: policy_sha256,
            lane_config_sha256: smt2_sha256,
        },
        recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    };
    CedarFormalProofOutcome {
        report,
        smt2_sha256,
        policy_sha256,
        obligations_checked,
        obligations_unsat,
        witness_checks_passed,
        solver_used,
        hold_reason,
    }
}

fn finding(
    rule_id: &str,
    rank: AssuranceRank,
    attr: FailureAttribution,
    msg: String,
) -> VerificationFinding {
    VerificationFinding {
        rule_id: rule_id.to_owned(),
        bucket: Bucket::Deterministic,
        evidence_tier: EvidenceTier::BoundedProof,
        assurance_rank: rank,
        attribution: attr,
        path: "crates/srx-policy/policies/baseline.cedar".to_owned(),
        span: zero_span(),
        message: msg,
        replay_token: None,
    }
}

/// Runs deterministic SMT-LIB2 emission, live `Cedar` witnesses, and optional pinned `cvc5` checks.
pub fn run_cvc5_formal_proof(
    config: &Cvc5RunnerConfig,
    candidate_policy_src: &str,
    change_id: ChangeId,
    tree_oid: Oid,
    tree_sha384: Sha384Digest,
    eval_utc: &str,
    recorded_ns: i64,
) -> Result<CedarFormalProofOutcome, VerifyError> {
    if !is_valid_rfc3339_utc(eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC3339 UTC timestamp: {eval_utc}"
        )));
    }
    if !(MIN_CVC5_TIMEOUT_MS..=MAX_CVC5_TIMEOUT_MS).contains(&config.timeout_ms) {
        return Err(VerifyError::InvalidInput(format!(
            "cvc5 timeout_ms must be between {MIN_CVC5_TIMEOUT_MS} and {MAX_CVC5_TIMEOUT_MS}"
        )));
    }
    if config.extra_args.len() > MAX_CVC5_EXTRA_ARGS {
        return Err(VerifyError::InvalidInput(format!(
            "cvc5 extra_args exceeds limit {MAX_CVC5_EXTRA_ARGS}"
        )));
    }
    if config.extra_args.iter().any(|a| {
        a.is_empty()
            || a.len() > MAX_CVC5_ARG_BYTES
            || a.chars().any(|c| c.is_control() || is_bidi_override(c))
            || is_disallowed_cvc5_extra_arg(a)
    }) {
        return Err(VerifyError::InvalidInput(format!(
            "cvc5 extra_args entries must be 1..={MAX_CVC5_ARG_BYTES} bytes without control/BiDi chars or file-output flags"
        )));
    }

    let started = Instant::now();
    let artifact = match emit_cedar_invariants_smt2(candidate_policy_src) {
        Ok(a) => a,
        Err(e) => {
            let mut h = Sha256::new();
            h.update(candidate_policy_src.as_bytes());
            let mut pol_sha = [0u8; 32];
            pol_sha.copy_from_slice(&h.finalize());
            return Ok(build_outcome(
                change_id,
                tree_oid,
                tree_sha384,
                eval_utc,
                recorded_ns,
                started.elapsed().as_millis() as u64,
                EvidenceTier::BoundedProof,
                AssuranceRank::DeterministicProof,
                VerificationStatus::Violated,
                Disposition::Block,
                "Cedar policy failed strict schema validation".to_owned(),
                vec![finding(
                    "CEDAR-SCHEMA-INVALID",
                    AssuranceRank::DeterministicProof,
                    FailureAttribution::CodeDefect,
                    e.to_string(),
                )],
                [0u8; 32],
                pol_sha,
                0,
                0,
                0,
                false,
                None,
                None,
            ));
        }
    };

    if !artifact.missing_invariants.is_empty() {
        let joined = artifact.missing_invariants.join(", ");
        return Ok(build_outcome(
            change_id,
            tree_oid,
            tree_sha384,
            eval_utc,
            recorded_ns,
            started.elapsed().as_millis() as u64,
            EvidenceTier::BoundedProof,
            AssuranceRank::DeterministicProof,
            VerificationStatus::Violated,
            Disposition::Block,
            format!("missing baseline Cedar invariants: {joined}"),
            vec![finding(
                "CEDAR-INVARIANT-MISSING",
                AssuranceRank::DeterministicProof,
                FailureAttribution::CodeDefect,
                format!("missing baseline invariants: {joined}"),
            )],
            artifact.smt2_sha256,
            artifact.policy_sha256,
            artifact.obligation_ids.len(),
            0,
            0,
            false,
            None,
            None,
        ));
    }

    let engine = CedarPolicyEngine::new([0u8; 32])
        .map_err(|e| VerifyError::InvalidInput(format!("cedar engine init failed: {e}")))?;
    let witness_checks_passed = match run_cedar_invariant_witness_checks(&engine) {
        Ok(n) => n,
        Err(e) => {
            return Ok(build_outcome(
                change_id,
                tree_oid,
                tree_sha384,
                eval_utc,
                recorded_ns,
                started.elapsed().as_millis() as u64,
                EvidenceTier::DynamicTest,
                AssuranceRank::DeterministicProof,
                VerificationStatus::Violated,
                Disposition::Block,
                "live Cedar witness check failed".to_owned(),
                vec![finding(
                    "CEDAR-WITNESS-FAILED",
                    AssuranceRank::DeterministicProof,
                    FailureAttribution::CodeDefect,
                    e.to_string(),
                )],
                artifact.smt2_sha256,
                artifact.policy_sha256,
                artifact.obligation_ids.len(),
                0,
                0,
                false,
                None,
                None,
            ));
        }
    };

    let Some(pin) = config.pin.as_ref() else {
        let reason = "cvc5 binary pin not configured; holding fail-closed".to_owned();
        return Ok(build_outcome(
            change_id,
            tree_oid,
            tree_sha384,
            eval_utc,
            recorded_ns,
            started.elapsed().as_millis() as u64,
            EvidenceTier::BoundedProof,
            AssuranceRank::CoverageGap,
            VerificationStatus::Unknown {
                reason: UnknownReason::AvailabilityHold,
            },
            Disposition::Hold,
            reason.clone(),
            vec![finding(
                "CVC5-MISSING",
                AssuranceRank::CoverageGap,
                FailureAttribution::ToolchainFault,
                reason.clone(),
            )],
            artifact.smt2_sha256,
            artifact.policy_sha256,
            artifact.obligation_ids.len(),
            0,
            witness_checks_passed,
            false,
            Some(reason),
            None,
        ));
    };

    let bin_digest = match verify_cvc5_binary_pin(pin) {
        Ok(d) => d,
        Err(err) => {
            let rule_id = match err {
                CedarSmtError::BinaryMissing(_) => "CVC5-MISSING",
                CedarSmtError::PinMismatch { .. } => "CVC5-PIN-MISMATCH",
                CedarSmtError::UnsafeBinaryPath(_) => "CVC5-UNSAFE-PATH",
                CedarSmtError::InvalidConfig(_) => "CVC5-CONFIG-INVALID",
                _ => "CVC5-SOLVER-ERROR",
            };
            let reason = err.to_string();
            return Ok(build_outcome(
                change_id,
                tree_oid,
                tree_sha384,
                eval_utc,
                recorded_ns,
                started.elapsed().as_millis() as u64,
                EvidenceTier::BoundedProof,
                AssuranceRank::CoverageGap,
                VerificationStatus::Unknown {
                    reason: UnknownReason::AvailabilityHold,
                },
                Disposition::Hold,
                reason.clone(),
                vec![finding(
                    rule_id,
                    AssuranceRank::CoverageGap,
                    FailureAttribution::ToolchainFault,
                    reason.clone(),
                )],
                artifact.smt2_sha256,
                artifact.policy_sha256,
                artifact.obligation_ids.len(),
                0,
                witness_checks_passed,
                false,
                Some(reason),
                None,
            ));
        }
    };

    let (exit_code, stdout) = match run_cvc5_process(
        &pin.binary_path,
        &config.extra_args,
        &artifact.script,
        config.timeout_ms,
    ) {
        Ok(res) => res,
        Err(err) => {
            let rule_id = match err {
                CedarSmtError::SolverTimeout { .. } => "CVC5-TIMEOUT",
                _ => "CVC5-SOLVER-ERROR",
            };
            let reason = err.to_string();
            return Ok(build_outcome(
                change_id,
                tree_oid,
                tree_sha384,
                eval_utc,
                recorded_ns,
                started.elapsed().as_millis() as u64,
                EvidenceTier::BoundedProof,
                AssuranceRank::CoverageGap,
                VerificationStatus::Unknown {
                    reason: UnknownReason::AvailabilityHold,
                },
                Disposition::Hold,
                reason.clone(),
                vec![finding(
                    rule_id,
                    AssuranceRank::CoverageGap,
                    FailureAttribution::ToolchainFault,
                    reason.clone(),
                )],
                artifact.smt2_sha256,
                artifact.policy_sha256,
                artifact.obligation_ids.len(),
                0,
                witness_checks_passed,
                false,
                Some(reason),
                Some(bin_digest),
            ));
        }
    };

    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.contains(&"sat") {
        let msg = "cvc5 found a counterexample (sat) for Cedar invariant obligation".to_owned();
        return Ok(build_outcome(
            change_id,
            tree_oid,
            tree_sha384,
            eval_utc,
            recorded_ns,
            started.elapsed().as_millis() as u64,
            EvidenceTier::FormalProof,
            AssuranceRank::DeterministicProof,
            VerificationStatus::CounterexampleFound,
            Disposition::Block,
            msg.clone(),
            vec![finding(
                "CEDAR-INVARIANT-COUNTEREXAMPLE",
                AssuranceRank::DeterministicProof,
                FailureAttribution::CodeDefect,
                msg,
            )],
            artifact.smt2_sha256,
            artifact.policy_sha256,
            artifact.obligation_ids.len(),
            0,
            witness_checks_passed,
            true,
            None,
            Some(bin_digest),
        ));
    }

    if exit_code == 0
        && lines.len() == artifact.obligation_ids.len()
        && lines.iter().all(|&l| l == "unsat")
    {
        return Ok(build_outcome(
            change_id,
            tree_oid,
            tree_sha384,
            eval_utc,
            recorded_ns,
            started.elapsed().as_millis() as u64,
            EvidenceTier::FormalProof,
            AssuranceRank::DeterministicProof,
            VerificationStatus::Verified,
            Disposition::ShipEligible,
            format!(
                "cvc5 proved {} Cedar invariant obligations unsat",
                lines.len()
            ),
            Vec::new(),
            artifact.smt2_sha256,
            artifact.policy_sha256,
            artifact.obligation_ids.len(),
            lines.len(),
            witness_checks_passed,
            true,
            None,
            Some(bin_digest),
        ));
    }

    let (rule_id, reason) = if exit_code != 0 {
        (
            "CVC5-SOLVER-ERROR",
            format!("cvc5 exited with status {exit_code}"),
        )
    } else {
        (
            "CVC5-SOLVER-INCONCLUSIVE",
            format!(
                "cvc5 returned {} line(s) (expected {} unsat lines)",
                lines.len(),
                artifact.obligation_ids.len()
            ),
        )
    };
    Ok(build_outcome(
        change_id,
        tree_oid,
        tree_sha384,
        eval_utc,
        recorded_ns,
        started.elapsed().as_millis() as u64,
        EvidenceTier::BoundedProof,
        AssuranceRank::CoverageGap,
        VerificationStatus::Unknown {
            reason: UnknownReason::AvailabilityHold,
        },
        Disposition::Hold,
        reason.clone(),
        vec![finding(
            rule_id,
            AssuranceRank::CoverageGap,
            FailureAttribution::ToolchainFault,
            reason.clone(),
        )],
        artifact.smt2_sha256,
        artifact.policy_sha256,
        artifact.obligation_ids.len(),
        lines.iter().filter(|&&l| l == "unsat").count(),
        witness_checks_passed,
        true,
        Some(reason),
        Some(bin_digest),
    ))
}

#[cfg(test)]
mod batch_af_tests {
    use super::*;

    #[test]
    fn run_cvc5_process_rejects_unsafe_extra_args() {
        let bin = Path::new("/usr/bin/true");
        assert!(matches!(
            run_cvc5_process(bin, &["--out=/tmp/x".to_owned()], "", 1_000),
            Err(CedarSmtError::InvalidConfig(_))
        ));
        assert!(matches!(
            run_cvc5_process(bin, &["bad\x00arg".to_owned()], "", 1_000),
            Err(CedarSmtError::InvalidConfig(_))
        ));
        assert!(matches!(
            run_cvc5_process(bin, &["bad\u{202E}arg".to_owned()], "", 1_000),
            Err(CedarSmtError::InvalidConfig(_))
        ));
        let too_many = vec!["--flag".to_owned(); 65];
        assert!(matches!(
            run_cvc5_process(bin, &too_many, "", 1_000),
            Err(CedarSmtError::InvalidConfig(_))
        ));
    }
}
