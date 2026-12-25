//! Bounded `SARIF 2.1.0` subset ingestion and `IncidentAlert` sanitization (`V-TEST-37`).

use crate::VerifyError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{AssuranceRank, TrustRank};
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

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

#[derive(Debug, Deserialize)]
struct RawSarifDoc {
    version: String,
    runs: Vec<RawSarifRun>,
}

#[derive(Debug, Deserialize)]
struct RawSarifRun {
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

fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn has_unsafe_text_char(s: &str, allow_ws_ctrl: bool) -> bool {
    s.chars().any(|c| {
        if c == '\0' || is_invisible_or_bidi(c) {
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
        hasher.update((uri.len() as u32).to_be_bytes());
        hasher.update(uri.as_bytes());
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

/// Parses and validates a bounded `SARIF 2.1.0` document against `worktree_root`.
///
/// Unsigned external reports are capped at [`AssuranceRank::UnverifiedCandidate`]
/// and tagged [`TrustRank::UntrustedExternal`].
pub fn ingest_sarif_bytes(
    bytes: &[u8],
    worktree_root: &ConfinedDir,
    signed_attestation_valid: bool,
) -> Result<SarifIngestReport, VerifyError> {
    if bytes.is_empty() || bytes.len() > MAX_SARIF_BYTES {
        return Err(VerifyError::InvalidInput(format!(
            "sarif payload byte length {} out of bounds (1..={MAX_SARIF_BYTES})",
            bytes.len()
        )));
    }
    let doc: RawSarifDoc = serde_json::from_slice(bytes)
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
        assert!(ingest_sarif_bytes(untrimmed_rule, &root, false).is_err());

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
        assert!(ingest_sarif_bytes(empty_fp_key, &root, false).is_err());

        let tag_in_msg = br#"{"version":"2.1.0","runs":[{"results":[{"ruleId":"SRX001","message":{"text":"token ghp\u00AD_secret"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/lib.rs"}}}]}]}]}"#;
        assert!(ingest_sarif_bytes(tag_in_msg, &root, false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
