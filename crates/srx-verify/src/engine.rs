//! Cached lane scheduler, confined SHA-384 tree hashing, and `SteLintBackend` (`Lane0`).

use crate::lattice::{enforce_bucket_cap, is_transient_unknown};
use crate::{
    CacheKey, FailureAttribution, LivenessReport, VerificationFinding, VerifierBackend,
    VerifyError, VerifyReport, VerifyRequest,
};
use sha2::{Digest, Sha384};
use srx_lint::{DefaultSteLinter, ExternalDictPolicy, LintSeverity, SteGlossary, SteLinter};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, ContentDigest, Disposition,
    EvidenceTier, ProtoVersion, Sha384Digest, UnknownReason, Verdict, VerificationEnvelope,
    VerificationStatus, VerifyLane,
};
use srx_sys::{ConfinedDir, NativeFs, OsFs};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Read;
use std::path::Path;
use uuid::Uuid;

const MAX_VERIFY_FILE_BYTES: u64 = 256 * 1024;
/// Maximum size of one file in the tree digest. A larger file fails closed.
pub const MAX_VERIFY_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum cached deterministic reports held inside [`VerifyCache`].
pub const MAX_VERIFY_CACHE_ENTRIES: usize = 4_096;
/// Maximum number of paths accepted by [`hash_confined_tree_sha384`].
pub const MAX_VERIFY_PATHS: usize = 16_384;

/// Strictly validates an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?Z`).
pub fn is_valid_rfc3339_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 || b[b.len() - 1] != b'Z' {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return false;
    }
    let parse_digits = |slice: &[u8]| -> Option<u32> {
        let mut val = 0u32;
        for &ch in slice {
            if !ch.is_ascii_digit() {
                return None;
            }
            val = val.checked_mul(10)?.checked_add(u32::from(ch - b'0'))?;
        }
        Some(val)
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_digits(&b[0..4]),
        parse_digits(&b[5..7]),
        parse_digits(&b[8..10]),
        parse_digits(&b[11..13]),
        parse_digits(&b[14..16]),
        parse_digits(&b[17..19]),
    ) else {
        return false;
    };
    if b.len() > 20 {
        if b[19] != b'.' {
            return false;
        }
        let frac = &b[20..b.len() - 1];
        if frac.is_empty() || frac.len() > 9 || !frac.iter().all(u8::is_ascii_digit) {
            return false;
        }
    }
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

/// Bounded in-memory content-addressed cache rejecting non-deterministic and transient reports.
#[derive(Debug)]
pub struct VerifyCache {
    entries: HashMap<CacheKey, VerifyReport>,
    order: VecDeque<CacheKey>,
    max_entries: usize,
}

impl Default for VerifyCache {
    fn default() -> Self {
        Self::with_capacity(MAX_VERIFY_CACHE_ENTRIES)
    }
}

impl VerifyCache {
    /// Creates an empty verification cache with [`MAX_VERIFY_CACHE_ENTRIES`] capacity.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a bounded verification cache clamped to at least one entry.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Looks up a cached deterministic report by [`CacheKey`].
    pub fn get(&self, key: &CacheKey) -> Option<&VerifyReport> {
        self.entries.get(key)
    }

    /// Inserts a report only when deterministic, non-transient, read-only, and tree-intact.
    pub fn insert(&mut self, report: VerifyReport) -> bool {
        if report.envelope.bucket != Bucket::Deterministic
            || is_transient_unknown(&report.envelope.status)
            || !report.envelope.read_only_verified
            || report.envelope.pre_tree_sha384 != report.envelope.post_tree_sha384
            || matches!(
                report.envelope.verdict,
                Verdict::Unknown {
                    reason: UnknownReason::TimedOut
                        | UnknownReason::ResourceExhausted
                        | UnknownReason::Cancelled
                        | UnknownReason::AvailabilityHold
                        | UnknownReason::InternalError
                        | UnknownReason::DetectorInert
                        | UnknownReason::TreeMutated
                }
            )
        {
            return false;
        }
        if !self.entries.contains_key(&report.cache_key) {
            while self.entries.len() >= self.max_entries {
                if let Some(oldest) = self.order.pop_front() {
                    self.entries.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(report.cache_key.clone());
        }
        self.entries.insert(report.cache_key.clone(), report);
        true
    }

    /// Returns number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the cache has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Computes a deterministic SHA-384 digest over `rel_paths` strictly beneath `root`.
///
/// Streams every byte of each file. A file above [`MAX_VERIFY_HASH_FILE_BYTES`] returns `InvalidInput`.
pub fn hash_confined_tree_sha384(
    root: &Path,
    rel_paths: &[String],
) -> Result<Sha384Digest, VerifyError> {
    if rel_paths.len() > MAX_VERIFY_PATHS {
        return Err(VerifyError::InvalidInput(format!(
            "changed_paths count {} exceeds cap {}",
            rel_paths.len(),
            MAX_VERIFY_PATHS
        )));
    }
    let confined =
        ConfinedDir::open(root).map_err(|e| VerifyError::SandboxViolation(e.to_string()))?;
    let fs = NativeFs;
    let mut sorted = rel_paths.to_vec();
    sorted.sort();
    sorted.dedup();

    let mut hasher = Sha384::new();
    for rel in &sorted {
        // Stream the whole file. A read cap lets two files that differ only after the cap
        // share one tree digest and one verify cache key.
        let file = fs
            .open_read_nofollow_under(&confined, rel)
            .map_err(|e| VerifyError::SandboxViolation(e.to_string()))?;
        let expected_len = file
            .metadata()
            .map_err(|e| VerifyError::Io(format!("stat `{rel}` failed: {e}")))?
            .len();
        if expected_len > MAX_VERIFY_HASH_FILE_BYTES {
            return Err(VerifyError::InvalidInput(format!(
                "`{rel}` is {expected_len} bytes and exceeds the hash cap {MAX_VERIFY_HASH_FILE_BYTES}"
            )));
        }
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update(expected_len.to_le_bytes());
        // Bound the read by the stat length so a file that grows cannot stall the hash.
        let hashed_len = std::io::copy(&mut file.take(expected_len), &mut hasher)
            .map_err(|e| VerifyError::Io(format!("read `{rel}` failed: {e}")))?;
        if hashed_len != expected_len {
            return Err(VerifyError::Io(format!(
                "`{rel}` shrank during the read: expected {expected_len} bytes, read {hashed_len}"
            )));
        }
        hasher.update([0u8]);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 48];
    out.copy_from_slice(&digest);
    Ok(Sha384Digest(out))
}

/// Risk-tiered scheduler enforcing UTC clocks, `two-halves` liveness, cache rules, and RO custody.
#[derive(Debug, Default)]
pub struct VerifyScheduler {
    pub cache: VerifyCache,
}

impl VerifyScheduler {
    /// Creates a scheduler with an empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Executes one backend with mandatory liveness self-test and pre/post SHA-384 verification.
    ///
    /// A cache hit returns the cached verdict bound to the current request. The returned
    /// envelope carries the `change_id`, `tree_oid`, and `eval_utc` of this request and a
    /// fresh `envelope_id`. The report `recorded_ns` is `now_ns` and the report metadata
    /// has `cache_hit = true`. The cache entry does not change.
    pub fn run_backend(
        &mut self,
        backend: &dyn VerifierBackend,
        req: &VerifyRequest,
        rule_pack_sha256: [u8; 32],
        lane_config_sha256: [u8; 32],
        now_ns: i64,
    ) -> Result<VerifyReport, VerifyError> {
        if !is_valid_rfc3339_utc(&req.eval_utc) {
            return Err(VerifyError::InvalidInput(
                "eval_utc must be a valid RFC 3339 UTC timestamp ending in Z".to_owned(),
            ));
        }

        let root = Path::new(&req.worktree_root);
        let pre_sha = hash_confined_tree_sha384(root, &req.changed_paths)?;
        let cache_key = CacheKey {
            tree_sha384: pre_sha,
            tool_id: backend.tool_id().to_owned(),
            tool_version: backend.tool_version().to_owned(),
            rule_pack_sha256,
            lane_config_sha256,
        };

        if let Some(hit) = self.cache.get(&cache_key) {
            let mut report = hit.clone();
            report.envelope.envelope_id = *Uuid::now_v7().as_bytes();
            report.envelope.change_id = req.change_id;
            report.envelope.tree_oid = req.tree_oid;
            report.envelope.eval_utc = req.eval_utc.clone();
            report.recorded_ns = now_ns;
            report
                .metadata
                .insert("cache_hit".to_owned(), "true".to_owned());
            return Ok(report);
        }

        // Mandatory two-halves liveness self-test before inspecting target.
        let liveness = backend.run_liveness()?;
        if !liveness.clean_twin_passed || !liveness.planted_positive_caught {
            let mut metadata = BTreeMap::new();
            metadata.insert(
                "inert_code".to_owned(),
                liveness
                    .inert_code
                    .unwrap_or_else(|| "STANDALONE_INSTRUMENT_INERT".to_owned()),
            );
            metadata.insert("detector_id".to_owned(), liveness.detector_id);
            let status = VerificationStatus::Unknown {
                reason: UnknownReason::DetectorInert,
            };
            let envelope = VerificationEnvelope {
                schema_version: ProtoVersion::CURRENT,
                envelope_id: *Uuid::now_v7().as_bytes(),
                change_id: req.change_id,
                tree_oid: req.tree_oid,
                pre_tree_sha384: pre_sha,
                post_tree_sha384: pre_sha,
                bucket: backend.bucket(),
                tier: EvidenceTier::Unverified,
                status,
                verdict: Verdict::Unknown {
                    reason: UnknownReason::DetectorInert,
                },
                verifier_id: backend.tool_id().to_owned(),
                tool_version: backend.tool_version().to_owned(),
                eval_utc: req.eval_utc.clone(),
                duration_ms: 0,
                evidence_digest: ContentDigest([0u8; 32]),
                read_only_verified: true,
                summary: "detector failed two-halves liveness self-test".to_owned(),
            };
            return Ok(VerifyReport {
                envelope,
                lane: backend.lane(),
                assurance_rank: AssuranceRank::CoverageGap,
                disposition: Disposition::Block,
                attribution: FailureAttribution::OracleDefect,
                cache_key,
                recorded_ns: now_ns,
                replay_tokens: Vec::new(),
                findings: Vec::new(),
                metadata,
            });
        }

        let mut report = backend.execute(req)?;
        let post_sha = hash_confined_tree_sha384(root, &req.changed_paths)?;
        report.lane = backend.lane();
        report.envelope.bucket = backend.bucket();
        report.envelope.verifier_id = backend.tool_id().to_owned();
        report.envelope.tool_version = backend.tool_version().to_owned();
        report.envelope.change_id = req.change_id;
        report.envelope.tree_oid = req.tree_oid;
        report.envelope.eval_utc = req.eval_utc.clone();
        report.envelope.verdict = report.envelope.status.to_verdict();
        report.cache_key = cache_key;
        report.recorded_ns = now_ns;
        report.envelope.pre_tree_sha384 = pre_sha;
        report.envelope.post_tree_sha384 = post_sha;

        if post_sha != pre_sha {
            report.envelope.read_only_verified = false;
            report.envelope.status = VerificationStatus::Unknown {
                reason: UnknownReason::TreeMutated,
            };
            report.envelope.verdict = Verdict::Unknown {
                reason: UnknownReason::TreeMutated,
            };
            report.disposition = Disposition::Block;
            report.attribution = FailureAttribution::SandboxFault;
            report.envelope.summary = "worktree mutated during verification check".to_owned();
            return Ok(report);
        }

        report.envelope.read_only_verified = true;
        let (capped_tier, capped_rank) = enforce_bucket_cap(
            report.envelope.bucket,
            report.envelope.tier,
            report.assurance_rank,
        );
        report.envelope.tier = capped_tier;
        report.assurance_rank = capped_rank;
        for finding in &mut report.findings {
            finding.bucket = backend.bucket();
            let (f_tier, f_rank) = enforce_bucket_cap(
                backend.bucket(),
                finding.evidence_tier,
                finding.assurance_rank,
            );
            finding.evidence_tier = f_tier;
            finding.assurance_rank = f_rank;
        }
        if backend.bucket() == Bucket::NonDeterministic {
            report.disposition = Disposition::Hold;
        } else if matches!(report.envelope.verdict, Verdict::Fail) {
            report.disposition = Disposition::Block;
        } else if !report.envelope.is_pass() && report.disposition > Disposition::Hold {
            report.disposition = Disposition::Hold;
        }

        let _ = self.cache.insert(report.clone());
        Ok(report)
    }
}

/// Real `Lane0` deterministic backend wrapping `srx-lint`.
#[derive(Default)]
pub struct SteLintBackend {
    glossary: SteGlossary,
    linter: DefaultSteLinter,
}

impl SteLintBackend {
    /// Creates a `Lane0` ASD-STE100 verifier using `glossary`.
    pub fn new(glossary: SteGlossary) -> Self {
        Self {
            glossary,
            linter: DefaultSteLinter::default(),
        }
    }
}

impl VerifierBackend for SteLintBackend {
    fn tool_id(&self) -> &str {
        "srx-lint"
    }

    fn tool_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn lane(&self) -> VerifyLane {
        VerifyLane::Lane0
    }

    fn bucket(&self) -> Bucket {
        Bucket::Deterministic
    }

    fn run_liveness(&self) -> Result<LivenessReport, VerifyError> {
        let ext = ExternalDictPolicy::default();
        let clean = self
            .linter
            .lint_document("clean.md", "Run cargo test.", &self.glossary, &ext)
            .map_err(|e| VerifyError::InertDetector(e.to_string()))?;
        let planted = self
            .linter
            .lint_document(
                "planted.md",
                "We should utilize this tool.",
                &self.glossary,
                &ext,
            )
            .map_err(|e| VerifyError::InertDetector(e.to_string()))?;
        let clean_ok = clean.iter().all(|d| d.severity != LintSeverity::Error);
        let matched = planted.first().map(|d| d.rule_id.clone());
        let planted_ok = matched.is_some();
        Ok(LivenessReport {
            detector_id: self.tool_id().to_owned(),
            clean_twin_passed: clean_ok,
            planted_positive_caught: planted_ok,
            matched_rule_id: matched,
            inert_code: if clean_ok && planted_ok {
                None
            } else {
                Some("STANDALONE_INSTRUMENT_INERT".to_owned())
            },
        })
    }

    fn execute(&self, req: &VerifyRequest) -> Result<VerifyReport, VerifyError> {
        let root = ConfinedDir::open(Path::new(&req.worktree_root))
            .map_err(|e| VerifyError::SandboxViolation(e.to_string()))?;
        let fs = NativeFs;
        let ext = ExternalDictPolicy::default();
        let mut findings = Vec::new();
        let mut has_error = false;
        let mut digest_hasher = blake3::Hasher::new();

        let mut sorted_paths = req.changed_paths.clone();
        sorted_paths.sort();
        sorted_paths.dedup();
        for rel in &sorted_paths {
            if !Path::new(rel)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
            {
                continue;
            }
            let bytes = fs
                .read_capped_under(&root, rel, MAX_VERIFY_FILE_BYTES)
                .map_err(|e| VerifyError::SandboxViolation(e.to_string()))?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|e| VerifyError::InvalidInput(format!("{rel}: invalid UTF-8: {e}")))?;
            digest_hasher.update(rel.as_bytes());
            digest_hasher.update(&[0u8]);
            digest_hasher.update(&(bytes.len() as u64).to_le_bytes());
            digest_hasher.update(&bytes);
            digest_hasher.update(&[0u8]);
            let diags = self
                .linter
                .lint_document(rel, text, &self.glossary, &ext)
                .map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
            for d in diags {
                if d.severity == LintSeverity::Error {
                    has_error = true;
                }
                findings.push(VerificationFinding {
                    rule_id: d.rule_id,
                    bucket: Bucket::Deterministic,
                    evidence_tier: EvidenceTier::BoundedProof,
                    assurance_rank: if d.severity == LintSeverity::Error {
                        AssuranceRank::DeterministicProof
                    } else {
                        AssuranceRank::UnverifiedCandidate
                    },
                    attribution: FailureAttribution::SpecDefect,
                    path: d.rel_path,
                    span: ByteSpan {
                        start: d.start,
                        end: d.end,
                        rev: BufferRev(0),
                    },
                    message: d.message,
                    replay_token: None,
                });
            }
        }

        let status = if has_error {
            VerificationStatus::Violated
        } else {
            VerificationStatus::Verified
        };
        let verdict = status.to_verdict();
        let disposition = if has_error {
            Disposition::Block
        } else {
            Disposition::ShipEligible
        };
        let evidence_digest = ContentDigest(*digest_hasher.finalize().as_bytes());
        let envelope = VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: *Uuid::now_v7().as_bytes(),
            change_id: req.change_id,
            tree_oid: req.tree_oid,
            pre_tree_sha384: Sha384Digest([0u8; 48]),
            post_tree_sha384: Sha384Digest([0u8; 48]),
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::BoundedProof,
            status,
            verdict,
            verifier_id: self.tool_id().to_owned(),
            tool_version: self.tool_version().to_owned(),
            eval_utc: req.eval_utc.clone(),
            duration_ms: 0,
            evidence_digest,
            read_only_verified: true,
            summary: format!("srx-lint found {} diagnostic(s)", findings.len()),
        };

        Ok(VerifyReport {
            envelope,
            lane: VerifyLane::Lane0,
            assurance_rank: if has_error {
                AssuranceRank::DeterministicProof
            } else {
                AssuranceRank::ScopedExecutedClean
            },
            disposition,
            attribution: if has_error {
                FailureAttribution::SpecDefect
            } else {
                FailureAttribution::NotApplicable
            },
            cache_key: CacheKey {
                tree_sha384: Sha384Digest([0u8; 48]),
                tool_id: self.tool_id().to_owned(),
                tool_version: self.tool_version().to_owned(),
                rule_pack_sha256: [0u8; 32],
                lane_config_sha256: [0u8; 32],
            },
            recorded_ns: 0,
            replay_tokens: Vec::new(),
            findings,
            metadata: BTreeMap::new(),
        })
    }
}

/// Convenience helper returning a zero `ByteOffset` span.
pub const fn empty_span() -> ByteSpan {
    ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    }
}
