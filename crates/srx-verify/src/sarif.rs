//! Bounded `SARIF 2.1.0` subset ingestion and `IncidentAlert` sanitization (`V-TEST-37`).

use crate::VerifyError;
use crate::dsse::{
    DsseEnvelope, DsseSignature, IN_TOTO_DSSE_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1, InTotoSubject,
    MAX_DSSE_SIGNATURES, decode_base64_strict, dsse_pae, encode_base64,
};
use crate::gates::verify_trust_root;
use crate::pqc::SqliteNonceReplayStore;
use crate::types::TrustRoot;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{
    LinearSecretMatcher, MAX_JSON_DEPTH, SecretMatcher, parse_json_no_duplicate_keys,
};
use srx_proto::{AssuranceRank, Oid, TrustRank};
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Sharbh predicate URI for pinned `SARIF 2.1.0` attestations (`SRX-ASSURE-06`).
pub const SHARBH_SARIF_PREDICATE_V1: &str = "https://sharbh.dev/attestation/sarif/v1";

/// Maximum accepted `SARIF 2.1.0` payload size (`1 MiB`).
pub const MAX_SARIF_BYTES: usize = 1024 * 1024;
/// Maximum number of `runs` elements accepted in one `SARIF 2.1.0` document.
pub const MAX_SARIF_RUNS: usize = 64;
/// Maximum number of `results` elements accepted across all runs.
pub const MAX_SARIF_RESULTS: usize = 4_096;
/// Maximum byte length of a `SARIF` artifact URI.
pub const MAX_SARIF_URI_BYTES: usize = 1_024;
/// Maximum accepted `IncidentAlert` webhook payload size (`64 KiB`).
pub const MAX_INCIDENT_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum byte length of a `SARIF` message or alert summary string.
const MAX_TEXT_BYTES: usize = 8 * 1024;
const MAX_SARIF_RULE_ID_BYTES: usize = 256;
const MAX_SARIF_PARTIAL_FPS: usize = 32;
const MAX_SARIF_PARTIAL_FP_BYTES: usize = 512;
const MAX_ALERT_META_BYTES: usize = 256;
const MAX_SARIF_ATTESTATION_PAYLOAD_B64: usize = 64 * 1024;
const MAX_ATTESTATION_TOKEN_BYTES: usize = 128;

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn validate_attestation_token(label: &str, raw: &str) -> Result<(), VerifyError> {
    if raw.is_empty()
        || raw.len() > MAX_ATTESTATION_TOKEN_BYTES
        || raw.trim() != raw
        || raw.chars().any(|c| {
            c.is_control() || srx_proto::is_invisible_format(c) || srx_proto::is_bidi_override(c)
        })
    {
        return Err(VerifyError::InvalidInput(format!(
            "invalid sarif attestation {label}"
        )));
    }
    Ok(())
}

/// Normalized location for a parsed `SARIF` finding.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum FindingLocation {
    ByteSpan { start: u64, len: u64 },
    LineRange { start_line: u32, end_line: u32 },
    FileOnly,
    ArtifactComponent { component: String },
}

/// Sanitized `SARIF 2.1.0` finding with bounded assurance and trust ranks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SarifFinding {
    pub rule_id: String,
    pub level: String,
    pub message: String,
    pub artifact_uri: String,
    pub location: FindingLocation,
    pub fingerprint: String,
    pub assurance_rank: AssuranceRank,
    pub trust_rank: TrustRank,
}

/// Result of ingesting and deduplicating one `SARIF 2.1.0` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SarifIngestReport {
    pub findings: Vec<SarifFinding>,
    pub deduplicated_count: usize,
    pub assurance_cap: AssuranceRank,
}

/// Sanitized webhook incident alert always forced to `TrustRank::UntrustedExternal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IncidentAlert {
    pub alert_id: String,
    pub source: String,
    pub severity: String,
    pub summary_redacted: String,
    pub trust_rank: TrustRank,
    pub redaction_count: u32,
}

/// Predicate binding a `SARIF 2.1.0` digest to one scanner, tree OID, expiry, and nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SarifAttestationPredicate {
    pub scanner_tool_id: String,
    pub target_tree_oid: Oid,
    pub expires_ns: i64,
    pub replay_nonce: String,
}

/// Detached DSSE attestation proof for a `SARIF 2.1.0` report (trust root is external).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SarifAttestationProof {
    pub dsse_envelope: DsseEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SarifInTotoStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: SarifAttestationPredicate,
}

#[derive(Debug, Deserialize)]
struct RawSarifDoc {
    version: String,
    runs: Vec<RawSarifRun>,
}

#[derive(Debug, Deserialize)]
struct RawSarifTool {
    driver: Option<RawSarifDriver>,
}

#[derive(Debug, Deserialize)]
struct RawSarifDriver {
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawSarifRun {
    #[serde(default)]
    tool: Option<RawSarifTool>,
    results: Vec<RawSarifResult>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSarifResult {
    rule_id: Option<String>,
    level: Option<String>,
    message: Option<RawSarifMessage>,
    locations: Option<Vec<RawSarifLocation>>,
    partial_fingerprints: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct RawSarifMessage {
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSarifLocation {
    physical_location: Option<RawPhysicalLocation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPhysicalLocation {
    artifact_location: Option<RawArtifactLocation>,
    region: Option<RawSarifRegion>,
}

#[derive(Debug, Deserialize)]
struct RawArtifactLocation {
    uri: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawSarifRegion {
    byte_offset: Option<u64>,
    byte_length: Option<u64>,
    start_line: Option<u32>,
    end_line: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct RawIncidentAlert {
    alert_id: String,
    source: String,
    severity: String,
    summary: String,
}

fn has_unsafe_text_char(s: &str, allow_ws_ctrl: bool) -> bool {
    s.chars().any(|c| {
        if c == '\0' || srx_proto::is_invisible_format(c) {
            return true;
        }
        if !c.is_control() {
            return false;
        }
        if allow_ws_ctrl && matches!(c, '\n' | '\r' | '\t') {
            return false;
        }
        true
    })
}

fn is_windows_reserved_stem(seg: &str) -> bool {
    let stem = seg.split('.').next().unwrap_or(seg);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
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

fn validate_confined_uri(
    uri: &str,
    worktree_root: &ConfinedDir,
) -> Result<(bool, String), VerifyError> {
    if uri.is_empty() || uri.len() > MAX_SARIF_URI_BYTES {
        return Err(VerifyError::InvalidInput(format!(
            "sarif artifact URI length invalid: {}",
            uri.len()
        )));
    }
    if has_unsafe_text_char(uri, false) {
        return Err(VerifyError::InvalidInput(
            "sarif artifact URI contains control or invisible/BiDi characters".to_owned(),
        ));
    }
    if let Some(rest) = uri.strip_prefix("pkg:") {
        if rest.trim().is_empty() || rest.chars().any(char::is_whitespace) {
            return Err(VerifyError::InvalidInput(
                "sarif pkg URI component is empty or contains whitespace".to_owned(),
            ));
        }
        return Ok((true, uri.to_owned()));
    }
    let lower = uri.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
        || lower.contains("%252e")
        || lower.contains("%252f")
        || lower.contains("%255c")
        || lower.contains("%2500")
    {
        return Err(VerifyError::SandboxViolation(format!(
            "sarif artifact URI contains encoded traversal or separator: {uri}"
        )));
    }
    if uri.starts_with('/')
        || uri.starts_with('\\')
        || uri.contains("://")
        || uri.contains('\\')
        || uri.contains(':')
    {
        return Err(VerifyError::SandboxViolation(format!(
            "sarif artifact URI must be relative to worktree: {uri}"
        )));
    }
    let mut cur = worktree_root.as_path().to_path_buf();
    let mut norm_parts = Vec::new();
    for segment in uri.split('/') {
        if segment == ".." {
            return Err(VerifyError::SandboxViolation(format!(
                "sarif artifact URI escapes worktree: {uri}"
            )));
        }
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment.ends_with('.')
            || segment.starts_with(' ')
            || segment.ends_with(' ')
            || is_windows_reserved_stem(segment)
        {
            return Err(VerifyError::SandboxViolation(format!(
                "sarif artifact URI contains unsafe path segment: {uri}"
            )));
        }
        norm_parts.push(segment);
        cur.push(segment);
        if let Ok(meta) = std::fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(VerifyError::SandboxViolation(format!(
                "sarif artifact URI targets symlink: {uri}"
            )));
        }
    }
    if norm_parts.is_empty() {
        return Err(VerifyError::InvalidInput(
            "sarif artifact URI resolves to empty path".to_owned(),
        ));
    }
    let normalized = norm_parts.join("/");
    // Check confined target when present as a regular file.
    if let Ok(meta) = std::fs::symlink_metadata(&cur)
        && meta.file_type().is_file()
    {
        let fs = NativeFs;
        let _ = fs
            .read_capped_under(worktree_root, &normalized, 1)
            .map_err(|e| {
                VerifyError::SandboxViolation(format!("confined read {normalized}: {e}"))
            })?;
    }
    Ok((false, normalized))
}

fn canonical_fingerprint(
    rule_id: &str,
    uri: &str,
    location: &FindingLocation,
    partial: Option<&BTreeMap<String, String>>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"srx.sarif.fp/v1\0");
    hasher.update((rule_id.len() as u32).to_be_bytes());
    hasher.update(rule_id.as_bytes());
    // Always hash the artifact URI: tools such as CodeQL compute partialFingerprints from
    // the line text only, so the same line in two files would otherwise collide.
    hasher.update((uri.len() as u32).to_be_bytes());
    hasher.update(uri.as_bytes());
    if let Some(map) = partial
        && !map.is_empty()
    {
        hasher.update([1u8]);
        for (k, v) in map {
            hasher.update((k.len() as u32).to_be_bytes());
            hasher.update(k.as_bytes());
            hasher.update((v.len() as u32).to_be_bytes());
            hasher.update(v.as_bytes());
        }
    } else {
        hasher.update([0u8]);
        let loc_tag = match location {
            FindingLocation::ByteSpan { start, len } => format!("b:{start}:{len}"),
            FindingLocation::LineRange {
                start_line,
                end_line,
            } => format!("l:{start_line}:{end_line}"),
            FindingLocation::FileOnly => "f".to_owned(),
            FindingLocation::ArtifactComponent { component } => format!("a:{component}"),
        };
        hasher.update((loc_tag.len() as u32).to_be_bytes());
        hasher.update(loc_tag.as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn parse_location(
    region: Option<&RawSarifRegion>,
    is_component: bool,
    uri: &str,
) -> Result<FindingLocation, VerifyError> {
    if is_component {
        return Ok(FindingLocation::ArtifactComponent {
            component: uri.to_owned(),
        });
    }
    let Some(reg) = region else {
        return Ok(FindingLocation::FileOnly);
    };
    if let (Some(start), Some(len)) = (reg.byte_offset, reg.byte_length) {
        if start.checked_add(len).is_none() {
            return Err(VerifyError::InvalidInput(
                "sarif byteOffset + byteLength overflow".to_owned(),
            ));
        }
        return Ok(FindingLocation::ByteSpan { start, len });
    }
    if let Some(start_line) = reg.start_line {
        if start_line == 0 || reg.end_line == Some(0) {
            return Err(VerifyError::InvalidInput(
                "sarif line numbers must be >= 1".to_owned(),
            ));
        }
        let end_line = reg.end_line.unwrap_or(start_line).max(start_line);
        return Ok(FindingLocation::LineRange {
            start_line,
            end_line,
        });
    }
    if reg.end_line == Some(0) {
        return Err(VerifyError::InvalidInput(
            "sarif region endLine must be >= 1".to_owned(),
        ));
    }
    Ok(FindingLocation::FileOnly)
}

fn sha256_hex_lower(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Signs a detached [`SarifAttestationProof`] over `sarif_bytes` and `predicate`.
pub fn sign_sarif_attestation(
    sarif_bytes: &[u8],
    predicate: SarifAttestationPredicate,
    signers: &[(&str, &SigningKey)],
) -> Result<SarifAttestationProof, VerifyError> {
    if signers.is_empty() || signers.len() > MAX_DSSE_SIGNATURES {
        return Err(VerifyError::InvalidInput(format!(
            "sarif attestation signer count must be 1..={MAX_DSSE_SIGNATURES}"
        )));
    }
    validate_attestation_token("scanner_tool_id", &predicate.scanner_tool_id)?;
    validate_attestation_token("replay_nonce", &predicate.replay_nonce)?;
    if predicate.expires_ns <= 0 {
        return Err(VerifyError::InvalidInput(
            "sarif attestation expires_ns must be > 0".to_owned(),
        ));
    }
    let mut seen_signer_ids = BTreeSet::new();
    for &(key_id, _) in signers {
        validate_attestation_token("keyid", key_id)?;
        if !seen_signer_ids.insert(key_id) {
            return Err(VerifyError::InvalidInput(
                "duplicate signer keyid in sarif attestation".to_owned(),
            ));
        }
    }
    let mut digest = BTreeMap::new();
    digest.insert("sha256".to_owned(), sha256_hex_lower(sarif_bytes));
    let stmt = SarifInTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
        subject: vec![InTotoSubject {
            name: "sarif-report".to_owned(),
            digest,
        }],
        predicate_type: SHARBH_SARIF_PREDICATE_V1.to_owned(),
        predicate,
    };
    let payload_bytes = serde_json::to_vec(&stmt)
        .map_err(|e| VerifyError::InvalidInput(format!("encode sarif statement: {e}")))?;
    let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, &payload_bytes);
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, sk) in signers {
        let sig = sk.sign(&pae);
        signatures.push(DsseSignature {
            keyid: key_id.to_owned(),
            sig: encode_base64(&sig.to_bytes()),
        });
    }
    Ok(SarifAttestationProof {
        dsse_envelope: DsseEnvelope {
            payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
            payload: encode_base64(&payload_bytes),
            signatures,
        },
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_sarif_attestation(
    sarif_bytes: &[u8],
    doc: &RawSarifDoc,
    expected_tree_oid: &Oid,
    now_ns: i64,
    proof: &SarifAttestationProof,
    trust_root: &TrustRoot,
    last_seen_version: u64,
    replay_store: &mut SqliteNonceReplayStore,
) -> Result<(), VerifyError> {
    let env = &proof.dsse_envelope;
    if env.payload_type != IN_TOTO_DSSE_PAYLOAD_TYPE {
        return Err(VerifyError::InvalidInput(
            "sarif attestation payloadType mismatch".to_owned(),
        ));
    }
    if env.signatures.is_empty() || env.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(VerifyError::InvalidInput(
            "sarif attestation signature count out of bounds".to_owned(),
        ));
    }
    if env.payload.is_empty() || env.payload.len() > MAX_SARIF_ATTESTATION_PAYLOAD_B64 {
        return Err(VerifyError::InvalidInput(
            "sarif attestation payload size out of bounds".to_owned(),
        ));
    }
    let payload_bytes =
        decode_base64_strict(&env.payload).map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
    // Verify DSSE signatures and trust root strictly over exact decoded bytes before JSON parsing.
    let pae = dsse_pae(&env.payload_type, &payload_bytes);
    let mut signers_by_id: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for s in &trust_root.signers {
        if signers_by_id
            .insert(s.key_id.as_str(), s.public_key_bytes.as_slice())
            .is_some()
        {
            return Err(VerifyError::InvalidInput(
                "duplicate trust root signer key_id".to_owned(),
            ));
        }
    }
    let mut seen_keys = BTreeSet::new();
    let mut active_key_ids = Vec::with_capacity(env.signatures.len());
    for entry in &env.signatures {
        validate_attestation_token("keyid", &entry.keyid)?;
        if !seen_keys.insert(entry.keyid.as_str()) {
            return Err(VerifyError::InvalidInput(
                "duplicate keyid in sarif attestation".to_owned(),
            ));
        }
        let Some(&pk_bytes) = signers_by_id.get(entry.keyid.as_str()) else {
            return Err(VerifyError::InvalidInput(format!(
                "unknown signer keyid {}",
                entry.keyid
            )));
        };
        let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
            VerifyError::InvalidInput("invalid ed25519 public key length".to_owned())
        })?;
        let vk = VerifyingKey::from_bytes(&pk_arr)
            .map_err(|e| VerifyError::InvalidInput(format!("invalid ed25519 key: {e}")))?;
        if vk.is_weak() {
            return Err(VerifyError::InvalidInput(
                "weak ed25519 verifying key rejected".to_owned(),
            ));
        }
        let sig_bytes = decode_base64_strict(&entry.sig)
            .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            VerifyError::InvalidInput("invalid ed25519 signature length".to_owned())
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&pae, &sig).map_err(|_| {
            VerifyError::InvalidInput("sarif attestation signature invalid".to_owned())
        })?;
        active_key_ids.push(entry.keyid.clone());
    }
    verify_trust_root(trust_root, last_seen_version, now_ns, &active_key_ids)
        .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
    let stmt_val = parse_json_no_duplicate_keys(&payload_bytes, MAX_JSON_DEPTH)
        .map_err(|e| VerifyError::InvalidInput(format!("invalid sarif attestation json: {e}")))?;
    let stmt: SarifInTotoStatement = serde_json::from_value(stmt_val)
        .map_err(|e| VerifyError::InvalidInput(format!("malformed sarif statement: {e}")))?;
    if stmt.statement_type != IN_TOTO_STATEMENT_V1
        || stmt.predicate_type != SHARBH_SARIF_PREDICATE_V1
    {
        return Err(VerifyError::InvalidInput(
            "sarif attestation statement/predicate type mismatch".to_owned(),
        ));
    }
    let actual_sha = sha256_hex_lower(sarif_bytes);
    if stmt.subject.len() != 1
        || stmt.subject[0].name != "sarif-report"
        || stmt.subject[0].digest.len() != 1
        || !stmt.subject[0]
            .digest
            .get("sha256")
            .is_some_and(|d| ct_eq_bytes(d.as_bytes(), actual_sha.as_bytes()))
    {
        return Err(VerifyError::InvalidInput(
            "sarif attestation sha256 digest mismatch".to_owned(),
        ));
    }
    if stmt.predicate.target_tree_oid != *expected_tree_oid {
        return Err(VerifyError::InvalidInput(
            "sarif attestation target_tree_oid mismatch".to_owned(),
        ));
    }
    if stmt.predicate.expires_ns <= 0 || now_ns < 0 || now_ns > stmt.predicate.expires_ns {
        return Err(VerifyError::InvalidInput(
            "sarif attestation expired or non-positive timestamp".to_owned(),
        ));
    }
    validate_attestation_token("scanner_tool_id", &stmt.predicate.scanner_tool_id)?;
    validate_attestation_token("replay_nonce", &stmt.predicate.replay_nonce)?;
    let tool_id = stmt.predicate.scanner_tool_id.as_str();
    if doc.runs.is_empty() {
        return Err(VerifyError::InvalidInput(
            "sarif attestation requires non-empty runs".to_owned(),
        ));
    }
    for run in &doc.runs {
        let driver_name = run
            .tool
            .as_ref()
            .and_then(|t| t.driver.as_ref())
            .and_then(|d| d.name.as_deref());
        if driver_name != Some(tool_id) {
            return Err(VerifyError::InvalidInput(
                "sarif run tool.driver.name does not match attestation scanner_tool_id".to_owned(),
            ));
        }
    }
    let mut sorted_signers = active_key_ids.clone();
    sorted_signers.sort();
    let signer_binding = sorted_signers.join(",");
    replay_store
        .record_once(
            &stmt.predicate.replay_nonce,
            "sarif-v1",
            &signer_binding,
            now_ns,
        )
        .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
    Ok(())
}

/// Parses and validates a bounded `SARIF 2.1.0` document against `worktree_root`.
///
/// Unsigned external reports are capped at [`AssuranceRank::UnverifiedCandidate`]
/// and tagged [`TrustRank::UntrustedExternal`].
pub fn ingest_sarif_bytes(
    bytes: &[u8],
    worktree_root: &ConfinedDir,
    expected_tree_oid: &Oid,
    now_ns: i64,
    attestation: Option<(
        &SarifAttestationProof,
        &TrustRoot,
        u64,
        &mut SqliteNonceReplayStore,
    )>,
) -> Result<SarifIngestReport, VerifyError> {
    if bytes.is_empty() || bytes.len() > MAX_SARIF_BYTES {
        return Err(VerifyError::InvalidInput(format!(
            "sarif payload byte length {} out of bounds (1..={MAX_SARIF_BYTES})",
            bytes.len()
        )));
    }
    let parsed_val = parse_json_no_duplicate_keys(bytes, MAX_JSON_DEPTH).map_err(|e| {
        VerifyError::InvalidInput(format!("malformed or duplicate-key sarif json: {e}"))
    })?;
    let doc: RawSarifDoc = serde_json::from_value(parsed_val)
        .map_err(|e| VerifyError::InvalidInput(format!("malformed sarif json: {e}")))?;
    if doc.version != "2.1.0" {
        return Err(VerifyError::InvalidInput(format!(
            "unsupported sarif version `{}` (expected 2.1.0)",
            doc.version
        )));
    }
    if doc.runs.len() > MAX_SARIF_RUNS {
        return Err(VerifyError::InvalidInput(format!(
            "sarif run count {} exceeds limit {MAX_SARIF_RUNS}",
            doc.runs.len()
        )));
    }

    let signed_attestation_valid = if let Some((proof, root, last_seen, replay_store)) = attestation
    {
        verify_sarif_attestation(
            bytes,
            &doc,
            expected_tree_oid,
            now_ns,
            proof,
            root,
            last_seen,
            replay_store,
        )?;
        true
    } else {
        false
    };

    let matcher = LinearSecretMatcher::default();
    let assurance_cap = if signed_attestation_valid {
        AssuranceRank::DeterministicProof
    } else {
        AssuranceRank::UnverifiedCandidate
    };
    let trust_rank = if signed_attestation_valid {
        TrustRank::VerifiedArtifact
    } else {
        TrustRank::UntrustedExternal
    };

    let mut total_results = 0usize;
    let mut deduplicated_count = 0usize;
    let mut seen_fps: BTreeSet<String> = BTreeSet::new();
    let mut findings = Vec::new();

    for run in &doc.runs {
        for res in &run.results {
            total_results = total_results.saturating_add(1);
            if total_results > MAX_SARIF_RESULTS {
                return Err(VerifyError::InvalidInput(format!(
                    "sarif result count exceeds limit {MAX_SARIF_RESULTS}"
                )));
            }
            let rule_id = res
                .rule_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| VerifyError::InvalidInput("sarif result missing ruleId".to_owned()))?
                .to_owned();
            if rule_id.len() > MAX_SARIF_RULE_ID_BYTES
                || rule_id.trim() != rule_id
                || has_unsafe_text_char(&rule_id, false)
            {
                return Err(VerifyError::InvalidInput(
                    "sarif ruleId invalid length or control/BiDi character".to_owned(),
                ));
            }
            let level = res
                .level
                .as_deref()
                .unwrap_or("warning")
                .to_ascii_lowercase();
            if !matches!(level.as_str(), "error" | "warning" | "note" | "none") {
                return Err(VerifyError::InvalidInput(format!(
                    "unsupported sarif level `{level}`"
                )));
            }
            if let Some(map) = res.partial_fingerprints.as_ref() {
                if map.len() > MAX_SARIF_PARTIAL_FPS {
                    return Err(VerifyError::InvalidInput(
                        "sarif partialFingerprints count exceeds limit".to_owned(),
                    ));
                }
                for (k, v) in map {
                    if k.is_empty()
                        || k.len() > MAX_SARIF_PARTIAL_FP_BYTES
                        || v.len() > MAX_SARIF_PARTIAL_FP_BYTES
                        || has_unsafe_text_char(k, false)
                        || has_unsafe_text_char(v, false)
                    {
                        return Err(VerifyError::InvalidInput(
                            "sarif partialFingerprints entry invalid".to_owned(),
                        ));
                    }
                }
            }
            let raw_msg = res
                .message
                .as_ref()
                .and_then(|m| m.text.as_deref())
                .ok_or_else(|| {
                    VerifyError::InvalidInput("sarif result missing message.text".to_owned())
                })?;
            if raw_msg.len() > MAX_TEXT_BYTES || has_unsafe_text_char(raw_msg, true) {
                return Err(VerifyError::InvalidInput(format!(
                    "sarif message length {} exceeds {MAX_TEXT_BYTES} or contains unsafe chars",
                    raw_msg.len()
                )));
            }
            let (message, _) = matcher.redact(raw_msg);

            let phys = res
                .locations
                .as_deref()
                .and_then(|ls| ls.first())
                .and_then(|l| l.physical_location.as_ref());
            let artifact_uri = phys
                .and_then(|p| p.artifact_location.as_ref())
                .and_then(|a| a.uri.as_deref())
                .ok_or_else(|| {
                    VerifyError::InvalidInput(
                        "sarif result missing physicalLocation.artifactLocation.uri".to_owned(),
                    )
                })?;
            let (is_component, normalized_uri) =
                validate_confined_uri(artifact_uri, worktree_root)?;
            let location = parse_location(
                phys.and_then(|p| p.region.as_ref()),
                is_component,
                &normalized_uri,
            )?;

            let fingerprint = canonical_fingerprint(
                &rule_id,
                &normalized_uri,
                &location,
                res.partial_fingerprints.as_ref(),
            );
            if !seen_fps.insert(fingerprint.clone()) {
                deduplicated_count = deduplicated_count.saturating_add(1);
                continue;
            }

            findings.push(SarifFinding {
                rule_id,
                level,
                message,
                artifact_uri: normalized_uri,
                location,
                fingerprint,
                assurance_rank: assurance_cap,
                trust_rank,
            });
        }
    }

    Ok(SarifIngestReport {
        findings,
        deduplicated_count,
        assurance_cap,
    })
}

/// Parses and redacts an inbound webhook `IncidentAlert`.
///
/// Forces [`TrustRank::UntrustedExternal`] regardless of any caller-supplied metadata.
pub fn ingest_incident_alert(raw_json: &[u8]) -> Result<IncidentAlert, VerifyError> {
    if raw_json.is_empty() || raw_json.len() > MAX_INCIDENT_PAYLOAD_BYTES {
        return Err(VerifyError::InvalidInput(format!(
            "incident alert length {} out of bounds (1..={MAX_INCIDENT_PAYLOAD_BYTES})",
            raw_json.len()
        )));
    }
    let raw: RawIncidentAlert = serde_json::from_slice(raw_json)
        .map_err(|e| VerifyError::InvalidInput(format!("malformed incident alert json: {e}")))?;
    if raw.alert_id.trim().is_empty()
        || raw.source.trim().is_empty()
        || raw.severity.trim().is_empty()
    {
        return Err(VerifyError::InvalidInput(
            "incident alert requires non-empty alert_id, source, and severity".to_owned(),
        ));
    }
    for (name, val) in [
        ("alert_id", raw.alert_id.as_str()),
        ("source", raw.source.as_str()),
        ("severity", raw.severity.as_str()),
    ] {
        if val.len() > MAX_ALERT_META_BYTES || has_unsafe_text_char(val, false) {
            return Err(VerifyError::InvalidInput(format!(
                "incident alert {name} exceeds cap or contains control/BiDi character"
            )));
        }
    }
    if raw.summary.len() > MAX_TEXT_BYTES || has_unsafe_text_char(&raw.summary, true) {
        return Err(VerifyError::InvalidInput(format!(
            "incident alert summary length {} exceeds {MAX_TEXT_BYTES} or contains unsafe chars",
            raw.summary.len()
        )));
    }
    let matcher = LinearSecretMatcher::default();
    let (alert_id, id_redactions) = matcher.redact(&raw.alert_id);
    let (source, src_redactions) = matcher.redact(&raw.source);
    let (summary_redacted, summary_redactions) = matcher.redact(&raw.summary);
    let redaction_count = id_redactions
        .saturating_add(src_redactions)
        .saturating_add(summary_redactions);
    Ok(IncidentAlert {
        alert_id,
        source,
        severity: raw.severity.to_ascii_lowercase(),
        summary_redacted,
        trust_rank: TrustRank::UntrustedExternal,
        redaction_count,
    })
}

#[cfg(test)]
mod roundtrip_tests {
    use super::*;

    #[test]
    fn ingests_srx_telemetry_sarif_210_with_rules_and_primary_location_hash()
    -> Result<(), VerifyError> {
        let payload = serde_json::json!({
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "srx-lint",
                        "version": "0.0.1",
                        "rules": [{ "id": "SRX001" }]
                    }
                },
                "results": [{
                    "ruleId": "SRX001",
                    "level": "error",
                    "message": { "text": "detected finding" },
                    "partialFingerprints": {
                        "primaryLocationLineHash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": { "uri": "src/lib.rs" },
                            "region": { "startLine": 12, "startColumn": 3 }
                        }
                    }]
                }]
            }]
        });
        let bytes = serde_json::to_vec(&payload)
            .map_err(|e| VerifyError::InvalidInput(format!("serialize: {e}")))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-verify-sarif-rt-{}-{stamp}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src"))
            .map_err(|e| VerifyError::InvalidInput(format!("mkdir: {e}")))?;
        std::fs::write(dir.join("src/lib.rs"), b"pub fn ok() {}\n")
            .map_err(|e| VerifyError::InvalidInput(format!("write: {e}")))?;
        let root = ConfinedDir::open(&dir)
            .map_err(|e| VerifyError::InvalidInput(format!("open confined dir: {e}")))?;
        let zero_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [0u8; 32],
        };
        let report = ingest_sarif_bytes(&bytes, &root, &zero_oid, 0, None)?;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule_id, "SRX001");
        assert_eq!(report.findings[0].artifact_uri, "src/lib.rs");
        assert_eq!(
            report.findings[0].location,
            FindingLocation::LineRange {
                start_line: 12,
                end_line: 12
            }
        );
        assert!(!report.findings[0].fingerprint.is_empty());
        Ok(())
    }

    fn make_temp_dir(tag: &str) -> Result<std::path::PathBuf, VerifyError> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-verify-sarif-{tag}-{}-{stamp}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src"))
            .map_err(|e| VerifyError::InvalidInput(format!("mkdir: {e}")))?;
        std::fs::write(dir.join("src/lib.rs"), b"pub fn ok() {}\n")
            .map_err(|e| VerifyError::InvalidInput(format!("write: {e}")))?;
        Ok(dir)
    }

    #[test]
    fn sarif_keeps_same_partial_fingerprint_in_different_files() -> Result<(), VerifyError> {
        let dir = make_temp_dir("cross-file")?;
        std::fs::write(dir.join("src/b.rs"), b"pub fn ok() {}\n")
            .map_err(|e| VerifyError::InvalidInput(format!("write: {e}")))?;
        let root =
            ConfinedDir::open(&dir).map_err(|e| VerifyError::InvalidInput(format!("open: {e}")))?;
        let sarif = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"codeql"}},"results":[
{"ruleId":"js/xss","message":{"text":"a"},"partialFingerprints":{"primaryLocationLineHash":"abc:1"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"},"region":{"startLine":1}}}]},
{"ruleId":"js/xss","message":{"text":"b"},"partialFingerprints":{"primaryLocationLineHash":"abc:1"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/b.rs"},"region":{"startLine":1}}}]}
]}]}"#;
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [1u8; 32],
        };
        let report = ingest_sarif_bytes(sarif, &root, &tree_oid, 100, None)?;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.deduplicated_count, 0);
        Ok(())
    }

    #[test]
    fn sarif_caps_unsigned_report() -> Result<(), VerifyError> {
        let dir = make_temp_dir("unsigned")?;
        let root =
            ConfinedDir::open(&dir).map_err(|e| VerifyError::InvalidInput(format!("open: {e}")))?;
        let sarif = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"srx-lint"}},"results":[{"ruleId":"R1","message":{"text":"hi"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"}}}]}]}]}"#;
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [1u8; 32],
        };
        let report = ingest_sarif_bytes(sarif, &root, &tree_oid, 100, None)?;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(report.assurance_cap, AssuranceRank::UnverifiedCandidate);
        assert_eq!(
            report.findings[0].assurance_rank,
            AssuranceRank::UnverifiedCandidate
        );
        assert_eq!(report.findings[0].trust_rank, TrustRank::UntrustedExternal);
        Ok(())
    }

    #[test]
    fn sarif_rejects_dup_key_replay_and_wrong_root() -> Result<(), VerifyError> {
        use crate::types::TrustRootSigner;
        let dir = make_temp_dir("pinned")?;
        let root =
            ConfinedDir::open(&dir).map_err(|e| VerifyError::InvalidInput(format!("open: {e}")))?;
        let replay_path = dir.join("verify-replay.db");
        let mut replay = SqliteNonceReplayStore::open(&replay_path)
            .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;

        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let wrong_sk = SigningKey::from_bytes(&[22u8; 32]);
        let trust_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 1_000,
            quorum_m: 1,
            signers: vec![TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "ci".to_owned(),
                public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
            }],
            revoked_key_ids: BTreeSet::new(),
        };
        let wrong_root = TrustRoot {
            signers: vec![TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "ci".to_owned(),
                public_key_bytes: wrong_sk.verifying_key().to_bytes().to_vec(),
            }],
            ..trust_root.clone()
        };
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [9u8; 32],
        };
        let sarif = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"srx-lint"}},"results":[{"ruleId":"R1","message":{"text":"ok"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"}}}]}]}]}"#;
        let proof = sign_sarif_attestation(
            sarif,
            SarifAttestationPredicate {
                scanner_tool_id: "srx-lint".to_owned(),
                target_tree_oid: tree_oid,
                expires_ns: 500,
                replay_nonce: "nonce-sarif-1".to_owned(),
            },
            &[("k1", &sk)],
        )?;

        let dup_sarif = br#"{"version":"2.1.0","version":"2.1.0","runs":[]}"#;
        assert!(ingest_sarif_bytes(dup_sarif, &root, &tree_oid, 100, None).is_err());
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &tree_oid,
                100,
                Some((&proof, &wrong_root, 1, &mut replay))
            )
            .is_err()
        );
        let other_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [8u8; 32],
        };
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &other_oid,
                100,
                Some((&proof, &trust_root, 1, &mut replay))
            )
            .is_err()
        );
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &tree_oid,
                600,
                Some((&proof, &trust_root, 1, &mut replay))
            )
            .is_err()
        );
        let ok = ingest_sarif_bytes(
            sarif,
            &root,
            &tree_oid,
            100,
            Some((&proof, &trust_root, 1, &mut replay)),
        )?;
        assert_eq!(ok.assurance_cap, AssuranceRank::DeterministicProof);
        assert_eq!(ok.findings[0].trust_rank, TrustRank::VerifiedArtifact);
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &tree_oid,
                100,
                Some((&proof, &trust_root, 1, &mut replay))
            )
            .is_err()
        );
        let wrong_tool = sign_sarif_attestation(
            sarif,
            SarifAttestationPredicate {
                scanner_tool_id: "other-tool".to_owned(),
                target_tree_oid: tree_oid,
                expires_ns: 500,
                replay_nonce: "nonce-sarif-2".to_owned(),
            },
            &[("k1", &sk)],
        )?;
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &tree_oid,
                100,
                Some((&wrong_tool, &trust_root, 1, &mut replay))
            )
            .is_err()
        );
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sarif_attestation_hardens_weak_key_subject_payload_and_tokens() -> Result<(), VerifyError> {
        use crate::types::TrustRootSigner;
        let dir = make_temp_dir("attest-hardening")?;
        let root =
            ConfinedDir::open(&dir).map_err(|e| VerifyError::InvalidInput(format!("open: {e}")))?;
        let replay_path = dir.join("verify-replay.db");
        let mut replay = SqliteNonceReplayStore::open(&replay_path)
            .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;

        let sk = SigningKey::from_bytes(&[33u8; 32]);
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [7u8; 32],
        };
        let sarif = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"srx-lint"}},"results":[{"ruleId":"R1","message":{"text":"ok"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"}}}]}]}]}"#;
        let base_pred = SarifAttestationPredicate {
            scanner_tool_id: "srx-lint".to_owned(),
            target_tree_oid: tree_oid,
            expires_ns: 500,
            replay_nonce: "nonce-hard-1".to_owned(),
        };

        // sign_sarif_attestation rejects duplicate signers, non-positive expiry, and bad tokens.
        assert!(
            sign_sarif_attestation(sarif, base_pred.clone(), &[("k1", &sk), ("k1", &sk)]).is_err()
        );
        let mut zero_exp = base_pred.clone();
        zero_exp.expires_ns = 0;
        assert!(sign_sarif_attestation(sarif, zero_exp, &[("k1", &sk)]).is_err());
        for bad_tok in ["", " lead", "bad\u{202E}id", "ctrl\nchar"] {
            let mut p1 = base_pred.clone();
            p1.scanner_tool_id = bad_tok.to_owned();
            assert!(sign_sarif_attestation(sarif, p1, &[("k1", &sk)]).is_err());
            let mut p2 = base_pred.clone();
            p2.replay_nonce = bad_tok.to_owned();
            assert!(sign_sarif_attestation(sarif, p2, &[("k1", &sk)]).is_err());
            assert!(sign_sarif_attestation(sarif, base_pred.clone(), &[(bad_tok, &sk)]).is_err());
        }

        // Weak/small-order Ed25519 verifying key rejected (identity point [1, 0..]).
        let mut weak_pk = [0u8; 32];
        weak_pk[0] = 1;
        let weak_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 1_000,
            quorum_m: 1,
            signers: vec![TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "ci".to_owned(),
                public_key_bytes: weak_pk.to_vec(),
            }],
            revoked_key_ids: BTreeSet::new(),
        };
        let valid_proof = sign_sarif_attestation(sarif, base_pred.clone(), &[("k1", &sk)])?;
        let weak_err = ingest_sarif_bytes(
            sarif,
            &root,
            &tree_oid,
            100,
            Some((&valid_proof, &weak_root, 1, &mut replay)),
        );
        assert!(weak_err.is_err());

        // Oversized DSSE base64 payload rejected before decoding.
        let mut huge_proof = valid_proof.clone();
        huge_proof.dsse_envelope.payload = "A".repeat(MAX_SARIF_ATTESTATION_PAYLOAD_B64 + 4);
        let trust_root = TrustRoot {
            signers: vec![TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "ci".to_owned(),
                public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
            }],
            ..weak_root
        };
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &tree_oid,
                100,
                Some((&huge_proof, &trust_root, 1, &mut replay)),
            )
            .is_err()
        );

        // Subject name mismatch and extra digest entry rejected.
        let actual_sha = sha256_hex_lower(sarif);
        for (name, extra) in [("other-name", false), ("sarif-report", true)] {
            let mut digest = BTreeMap::new();
            digest.insert("sha256".to_owned(), actual_sha.clone());
            if extra {
                digest.insert("sha512".to_owned(), "00".to_owned());
            }
            let stmt = SarifInTotoStatement {
                statement_type: IN_TOTO_STATEMENT_V1.to_owned(),
                subject: vec![InTotoSubject {
                    name: name.to_owned(),
                    digest,
                }],
                predicate_type: SHARBH_SARIF_PREDICATE_V1.to_owned(),
                predicate: base_pred.clone(),
            };
            let payload_bytes =
                serde_json::to_vec(&stmt).map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
            let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, &payload_bytes);
            let sig = sk.sign(&pae);
            let proof = SarifAttestationProof {
                dsse_envelope: DsseEnvelope {
                    payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
                    payload: encode_base64(&payload_bytes),
                    signatures: vec![DsseSignature {
                        keyid: "k1".to_owned(),
                        sig: encode_base64(&sig.to_bytes()),
                    }],
                },
            };
            assert!(
                ingest_sarif_bytes(
                    sarif,
                    &root,
                    &tree_oid,
                    100,
                    Some((&proof, &trust_root, 1, &mut replay)),
                )
                .is_err()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sn_verify_sarif_and_in_toto_statement_verify_end_to_end()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::types::TrustRootSigner;
        let dir = make_temp_dir("sn-verify-dsse-e2e")?;
        let sn_file = dir.join("crates/demo/src/lib.sn");
        if let Some(parent) = sn_file.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(
            &sn_file,
            b"fn div(a: i64, b: i64) -> i64 { return a / b; }\n",
        )?;
        let root = ConfinedDir::open(&dir)?;
        let replay_path = dir.join("verify-replay.db");
        let mut replay = SqliteNonceReplayStore::open(&replay_path)?;

        let sarif_json = concat!(
            r#"{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json","#,
            r#""runs":[{"tool":{"driver":{"name":"sn-verify","version":"0.0.1","#,
            r#""informationUri":"https://github.com/Tantrh/shulni","#,
            r#""rules":[{"id":"OBL_DIV","name":"DivisionSafety","#,
            r#""shortDescription":{"text":"Divisor must be non-zero."}}]}},"#,
            r#""results":[{"ruleId":"OBL_DIV","level":"error","#,
            r#""message":{"text":"division by zero possible"},"#,
            r#""locations":[{"physicalLocation":{"artifactLocation":{"uri":"crates/demo/src/lib.sn"},"#,
            r#""region":{"startLine":12,"startColumn":1}}}]}]}]}"#,
        );
        let sarif = sarif_json.as_bytes();
        let report_sha256_hex = sha256_hex_lower(sarif);

        let sk = SigningKey::from_bytes(&[41u8; 32]);
        let trust_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 2_000_000_000_000_000_000,
            quorum_m: 1,
            signers: vec![TrustRootSigner {
                key_id: "sn-ci-1".to_owned(),
                principal_nfc: "shulni-ci".to_owned(),
                public_key_bytes: sk.verifying_key().to_bytes().to_vec(),
            }],
            revoked_key_ids: BTreeSet::new(),
        };

        let oid_bytes = [0xCCu8; 32];
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: oid_bytes,
        };
        let bytes_csv = oid_bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let nonce = "b".repeat(32);
        let expires_ns: i64 = 1_900_000_000_000_000_000;
        let now_ns: i64 = 1_800_000_000_000_000_000;
        // Exact wire shape emitted by Tantrh/shulni `sn-verify::AttestedSarifBundle::to_statement_json()`.
        let stmt_json = format!(
            "{{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{{\"name\":\"sarif-report\",\"digest\":{{\"sha256\":\"{report_sha256_hex}\"}}}}],\"predicateType\":\"https://sharbh.dev/attestation/sarif/v1\",\"predicate\":{{\"scanner_tool_id\":\"sn-verify\",\"target_tree_oid\":{{\"algo\":2,\"bytes\":[{bytes_csv}]}},\"expires_ns\":{expires_ns},\"replay_nonce\":\"{nonce}\"}}}}"
        );
        let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, stmt_json.as_bytes());
        let sig = sk.sign(&pae);
        let proof = SarifAttestationProof {
            dsse_envelope: DsseEnvelope {
                payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
                payload: encode_base64(stmt_json.as_bytes()),
                signatures: vec![DsseSignature {
                    keyid: "sn-ci-1".to_owned(),
                    sig: encode_base64(&sig.to_bytes()),
                }],
            },
        };

        // 1. Valid sn-verify attestation yields DeterministicProof + VerifiedArtifact.
        let ok = ingest_sarif_bytes(
            sarif,
            &root,
            &tree_oid,
            now_ns,
            Some((&proof, &trust_root, 1, &mut replay)),
        )?;
        assert_eq!(ok.assurance_cap, AssuranceRank::DeterministicProof);
        assert_eq!(ok.findings.len(), 1);
        assert_eq!(ok.findings[0].rule_id, "OBL_DIV");
        assert_eq!(ok.findings[0].trust_rank, TrustRank::VerifiedArtifact);

        // 2. Replaying the same nonce fails closed.
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &tree_oid,
                now_ns,
                Some((&proof, &trust_root, 1, &mut replay)),
            )
            .is_err()
        );

        // 3. Single-byte SARIF mutation invalidates the digest binding.
        let mut flipped = sarif.to_vec();
        if let Some(pos) = flipped.iter().position(|b| *b == b'2') {
            flipped[pos] = b'3';
        }
        assert!(
            ingest_sarif_bytes(
                &flipped,
                &root,
                &tree_oid,
                now_ns,
                Some((&proof, &trust_root, 1, &mut replay)),
            )
            .is_err()
        );

        // 4. Wrong expected_tree_oid fails closed.
        let wrong_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [0xDDu8; 32],
        };
        assert!(
            ingest_sarif_bytes(
                sarif,
                &root,
                &wrong_oid,
                now_ns,
                Some((&proof, &trust_root, 1, &mut replay)),
            )
            .is_err()
        );

        // 5. Unsigned report caps at UnverifiedCandidate / UntrustedExternal.
        let unsigned = ingest_sarif_bytes(sarif, &root, &tree_oid, now_ns, None)?;
        assert_eq!(unsigned.assurance_cap, AssuranceRank::UnverifiedCandidate);
        assert_eq!(
            unsigned.findings[0].trust_rank,
            TrustRank::UntrustedExternal
        );

        // 6. SHA-1 (`algo: 1` with 12 trailing zero bytes) matches sn-verify's 40-hex OID encoding.
        let mut sha1_bytes = [0u8; 32];
        sha1_bytes[..20].fill(0xAA);
        let sha1_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha1,
            bytes: sha1_bytes,
        };
        let sha1_csv = sha1_bytes
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let sha1_nonce = "c".repeat(32);
        let sha1_stmt = format!(
            "{{\"_type\":\"https://in-toto.io/Statement/v1\",\"subject\":[{{\"name\":\"sarif-report\",\"digest\":{{\"sha256\":\"{report_sha256_hex}\"}}}}],\"predicateType\":\"https://sharbh.dev/attestation/sarif/v1\",\"predicate\":{{\"scanner_tool_id\":\"sn-verify\",\"target_tree_oid\":{{\"algo\":1,\"bytes\":[{sha1_csv}]}},\"expires_ns\":{expires_ns},\"replay_nonce\":\"{sha1_nonce}\"}}}}"
        );
        let sha1_pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, sha1_stmt.as_bytes());
        let sha1_sig = sk.sign(&sha1_pae);
        let sha1_proof = SarifAttestationProof {
            dsse_envelope: DsseEnvelope {
                payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
                payload: encode_base64(sha1_stmt.as_bytes()),
                signatures: vec![DsseSignature {
                    keyid: "sn-ci-1".to_owned(),
                    sig: encode_base64(&sha1_sig.to_bytes()),
                }],
            },
        };
        let sha1_ok = ingest_sarif_bytes(
            sarif,
            &root,
            &sha1_oid,
            now_ns,
            Some((&sha1_proof, &trust_root, 1, &mut replay)),
        )?;
        assert_eq!(sha1_ok.assurance_cap, AssuranceRank::DeterministicProof);

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sarif_attestation_verifies_signatures_and_fingerprint_revocations_before_json_parse()
    -> Result<(), VerifyError> {
        use crate::types::TrustRootSigner;
        let dir = make_temp_dir("sig-before-json")?;
        let root =
            ConfinedDir::open(&dir).map_err(|e| VerifyError::InvalidInput(format!("open: {e}")))?;
        let replay_path = dir.join("verify-replay.db");
        let mut replay = SqliteNonceReplayStore::open(&replay_path)
            .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;

        let sk = SigningKey::from_bytes(&[44u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes().to_vec();
        let fp_upper = srx_policy::hub::sha256_hex_lower(&pk_bytes).to_ascii_uppercase();
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [9u8; 32],
        };
        let sarif = br#"{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"srx-lint"}},"results":[{"ruleId":"R1","message":{"text":"ok"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"}}}]}]}]}"#;
        let bad_json = b"{not valid json";
        let trust_root = TrustRoot {
            version: 1,
            not_before_ns: 0,
            expires_ns: 1_000,
            quorum_m: 1,
            signers: vec![TrustRootSigner {
                key_id: "k1".to_owned(),
                principal_nfc: "ci".to_owned(),
                public_key_bytes: pk_bytes,
            }],
            revoked_key_ids: BTreeSet::new(),
        };

        let forged_proof = SarifAttestationProof {
            dsse_envelope: DsseEnvelope {
                payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
                payload: encode_base64(bad_json),
                signatures: vec![DsseSignature {
                    keyid: "k1".to_owned(),
                    sig: encode_base64(&[0x42u8; 64]),
                }],
            },
        };
        let forged_err = ingest_sarif_bytes(
            sarif,
            &root,
            &tree_oid,
            100,
            Some((&forged_proof, &trust_root, 1, &mut replay)),
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(
            forged_err.contains("signature invalid"),
            "expected signature error before JSON parse, got: {forged_err}"
        );
        assert!(
            !forged_err.contains("invalid sarif attestation json"),
            "unexpected JSON error before signature verify: {forged_err}"
        );

        let pae = dsse_pae(IN_TOTO_DSSE_PAYLOAD_TYPE, bad_json);
        let sig = sk.sign(&pae);
        let signed_bad_json_proof = SarifAttestationProof {
            dsse_envelope: DsseEnvelope {
                payload_type: IN_TOTO_DSSE_PAYLOAD_TYPE.to_owned(),
                payload: encode_base64(bad_json),
                signatures: vec![DsseSignature {
                    keyid: "k1".to_owned(),
                    sig: encode_base64(&sig.to_bytes()),
                }],
            },
        };
        let mut revoked_root = trust_root;
        revoked_root
            .revoked_key_ids
            .insert(format!("sha256:{fp_upper}"));
        let revoked_err = ingest_sarif_bytes(
            sarif,
            &root,
            &tree_oid,
            100,
            Some((&signed_bad_json_proof, &revoked_root, 1, &mut replay)),
        )
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
        assert!(
            revoked_err.to_ascii_lowercase().contains("revoked"),
            "expected revoked signer error before JSON parse, got: {revoked_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod sarif_hardening_tests {
    use super::*;

    fn test_confined_root(tag: &str) -> (std::path::PathBuf, ConfinedDir) {
        let dir =
            std::env::temp_dir().join(format!("srx_sarif_hardening_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let root = match ConfinedDir::open(&dir) {
            Ok(r) => r,
            Err(e) => panic!("open confined dir: {e}"),
        };
        (dir, root)
    }

    #[test]
    fn rejects_double_encoded_uri_and_unicode_tags() {
        let (dir, root) = test_confined_root("uri");
        assert!(validate_confined_uri("src/%252e%252e/etc/passwd", &root).is_err());
        assert!(validate_confined_uri("src/%252fsecret.rs", &root).is_err());
        assert!(validate_confined_uri("src/%255csecret.rs", &root).is_err());
        assert!(validate_confined_uri("src/%2500.rs", &root).is_err());
        assert!(validate_confined_uri("src/a\u{E0001}b.rs", &root).is_err());
        assert!(validate_confined_uri("src/a\u{00AD}b.rs", &root).is_err());
        assert!(validate_confined_uri("src/a\u{2060}b.rs", &root).is_err());
        assert!(validate_confined_uri("src/main.rs", &root).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zero_end_line_without_start_line_and_untrimmed_rule_or_empty_fp_key() {
        let reg = RawSarifRegion {
            start_line: None,
            end_line: Some(0),
            byte_offset: None,
            byte_length: None,
        };
        assert!(parse_location(Some(&reg), false, "src/lib.rs").is_err());

        let (dir, root) = test_confined_root("fields");
        let tree_oid = Oid {
            algo: srx_proto::RepoHashAlgo::Sha256,
            bytes: [0x22; 32],
        };
        let untrimmed_rule = br#"{
            "version": "2.1.0",
            "runs": [{
                "results": [{
                    "ruleId": " SRX001 ",
                    "message": { "text": "ok" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/lib.rs" } } }]
                }]
            }]
        }"#;
        assert!(ingest_sarif_bytes(untrimmed_rule, &root, &tree_oid, 0, None).is_err());

        let empty_fp_key = br#"{
            "version": "2.1.0",
            "runs": [{
                "results": [{
                    "ruleId": "SRX001",
                    "partialFingerprints": { "": "abc" },
                    "message": { "text": "ok" },
                    "locations": [{ "physicalLocation": { "artifactLocation": { "uri": "src/lib.rs" } } }]
                }]
            }]
        }"#;
        assert!(ingest_sarif_bytes(empty_fp_key, &root, &tree_oid, 0, None).is_err());

        let tag_in_msg = br#"{"version":"2.1.0","runs":[{"results":[{"ruleId":"SRX001","message":{"text":"token ghp\u00AD_secret"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"}}}]}]}]}"#;
        assert!(ingest_sarif_bytes(tag_in_msg, &root, &tree_oid, 0, None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
