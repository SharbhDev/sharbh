//! Separate `srx-advisory.db` cache and conservative `ScaReachabilityCheck` (`V-TEST-33`, `V-TEST-34`).

use crate::VerifyError;
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_proto::{AssuranceRank, Disposition, Sha384Digest, UnknownReason, VerificationStatus};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn is_forbidden_advisory_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

fn validate_advisory_path(path: &Path) -> Result<(), VerifyError> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.trim().is_empty()
        || raw != raw.trim()
        || raw.chars().any(is_forbidden_advisory_char)
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(VerifyError::InvalidInput(
            "advisory db path is empty, padded, or contains traversal/invisible chars".to_owned(),
        ));
    }
    Ok(())
}

fn reject_if_symlink_or_nonfile(path: &Path) -> Result<(), VerifyError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(VerifyError::InvalidInput(format!(
            "advisory db path must be a regular non-symlink file: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Canonicalizes an existing parent directory (so OS symlinks like macOS `/var -> /private/var`
/// work under `SQLITE_OPEN_NOFOLLOW`) while keeping the leaf filename untouched.
fn resolve_nofollow_db_path(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            if let Ok(canon_parent) = std::fs::canonicalize(parent) {
                canon_parent.join(name)
            } else {
                path.to_path_buf()
            }
        }
        _ => path.to_path_buf(),
    }
}

/// Maximum cached advisory outcomes held inside [`AdvisoryCache`].
pub const MAX_ADVISORY_CACHE_ENTRIES: usize = 4_096;
/// Maximum number of `(package_name, version)` pairs accepted in one scan.
pub const MAX_ADVISORY_PACKAGES: usize = 16_384;
/// Maximum matched advisory records returned from one scan.
pub const MAX_MATCHED_ADVISORIES: usize = 4_096;

/// Single advisory entry stored in `srx-advisory.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryRecord {
    pub advisory_id: String,
    pub ecosystem: String,
    pub package_name: String,
    pub affected_version: String,
    pub severity: String,
    pub source_license: String,
    pub summary: String,
}

/// Separate advisory cache key combining tree digest and `advisory_db_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryCacheKey {
    pub tree_sha384: Sha384Digest,
    pub advisory_db_sha256: [u8; 32],
    pub tool_id: String,
    pub tool_version: String,
}

impl AdvisoryCacheKey {
    /// Computes canonical length-prefixed SHA-256 digest for this advisory cache key.
    pub fn digest_sha256(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"srx.verify.advisory_cache/v1\0");
        hasher.update((self.tree_sha384.0.len() as u32).to_be_bytes());
        hasher.update(self.tree_sha384.0);
        hasher.update(self.advisory_db_sha256);
        hasher.update((self.tool_id.len() as u32).to_be_bytes());
        hasher.update(self.tool_id.as_bytes());
        hasher.update((self.tool_version.len() as u32).to_be_bytes());
        hasher.update(self.tool_version.as_bytes());
        let digest = hasher.finalize();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }
}

/// Outcome of evaluating workspace dependencies against `srx-advisory.db`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryScanOutcome {
    pub status: VerificationStatus,
    pub disposition: Disposition,
    pub assurance_rank: AssuranceRank,
    pub detail_code: Option<String>,
    pub matched_advisories: Vec<AdvisoryRecord>,
    pub cache_hit: bool,
}

/// Bounded in-memory cache keyed by [`AdvisoryCacheKey`].
#[derive(Debug)]
pub struct AdvisoryCache {
    entries: HashMap<[u8; 32], AdvisoryScanOutcome>,
    order: VecDeque<[u8; 32]>,
    max_entries: usize,
}

impl Default for AdvisoryCache {
    fn default() -> Self {
        Self::with_capacity(MAX_ADVISORY_CACHE_ENTRIES)
    }
}

impl AdvisoryCache {
    /// Creates an empty advisory cache with [`MAX_ADVISORY_CACHE_ENTRIES`] capacity.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a bounded advisory cache clamped to at least one entry.
    pub fn with_capacity(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    /// Looks up a cached advisory outcome by key digest.
    pub fn get(&self, key: &AdvisoryCacheKey) -> Option<&AdvisoryScanOutcome> {
        self.entries.get(&key.digest_sha256())
    }

    /// Inserts a fresh non-stale advisory outcome with bounded FIFO eviction.
    pub fn insert(&mut self, key: &AdvisoryCacheKey, outcome: AdvisoryScanOutcome) {
        if matches!(
            outcome.status,
            VerificationStatus::Unknown { .. }
                | VerificationStatus::TimedOut
                | VerificationStatus::Error { .. }
        ) {
            return;
        }
        let digest = key.digest_sha256();
        if !self.entries.contains_key(&digest) {
            if self.entries.len() >= self.max_entries
                && let Some(oldest) = self.order.pop_front()
            {
                self.entries.remove(&oldest);
            }
            self.order.push_back(digest);
        }
        self.entries.insert(digest, outcome);
    }

    /// Returns the number of cached entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true when the cache has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Separate SQLite store backing `srx-advisory.db` (read-only at scan time).
#[derive(Debug)]
pub struct AdvisoryStore {
    conn: Connection,
}

const ADVISORY_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS advisory_meta (
    id                 INTEGER PRIMARY KEY CHECK (id = 1),
    advisory_db_sha256 BLOB NOT NULL CHECK (length(advisory_db_sha256) = 32),
    updated_ns         INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS advisories (
    advisory_id      TEXT NOT NULL,
    ecosystem        TEXT NOT NULL,
    package_name     TEXT NOT NULL,
    affected_version TEXT NOT NULL,
    severity         TEXT NOT NULL,
    source_license   TEXT NOT NULL,
    summary          TEXT NOT NULL,
    PRIMARY KEY (advisory_id, ecosystem, package_name, affected_version)
) STRICT;
";

impl AdvisoryStore {
    /// Opens an in-memory advisory store initialized with schema and metadata.
    pub fn open_in_memory(
        advisory_db_sha256: [u8; 32],
        updated_ns: i64,
        records: &[AdvisoryRecord],
    ) -> Result<Self, VerifyError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| VerifyError::Io(format!("open in-memory advisory db: {e}")))?;
        let store = Self { conn };
        store.init_with(advisory_db_sha256, updated_ns, records)?;
        Ok(store)
    }

    /// Creates or populates an on-disk `srx-advisory.db` fixture for testing or sync tools.
    pub fn create_for_test(
        path: &Path,
        advisory_db_sha256: [u8; 32],
        updated_ns: i64,
        records: &[AdvisoryRecord],
    ) -> Result<Self, VerifyError> {
        validate_advisory_path(path)?;
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        let journal_path = sidecar_path(path, "-journal");
        reject_if_symlink_or_nonfile(path)?;
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;
        reject_if_symlink_or_nonfile(&journal_path)?;

        let resolved = resolve_nofollow_db_path(path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| VerifyError::Io(format!("open advisory db {}: {e}", path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::symlink_metadata(&resolved)
                && meta.file_type().is_file()
            {
                std::fs::set_permissions(&resolved, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        VerifyError::Io(format!(
                            "set_permissions 0600 on advisory db {}: {e}",
                            path.display()
                        ))
                    })?;
            }
        }
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n",
        )
        .map_err(|e| VerifyError::Io(format!("advisory db pragma setup: {e}")))?;
        let store = Self { conn };
        store.init_with(advisory_db_sha256, updated_ns, records)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let resolved_wal = sidecar_path(&resolved, "-wal");
            let resolved_shm = sidecar_path(&resolved, "-shm");
            let resolved_journal = sidecar_path(&resolved, "-journal");
            for sidecar in [&resolved_wal, &resolved_shm, &resolved_journal] {
                if let Ok(meta) = std::fs::symlink_metadata(sidecar)
                    && meta.file_type().is_file()
                {
                    std::fs::set_permissions(sidecar, std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| {
                            VerifyError::Io(format!(
                                "set_permissions 0600 on {}: {e}",
                                sidecar.display()
                            ))
                        })?;
                }
            }
        }
        Ok(store)
    }

    /// Opens an existing `srx-advisory.db` strictly in read-only mode.
    pub fn open_read_only(path: &Path) -> Result<Self, VerifyError> {
        validate_advisory_path(path)?;
        let meta = std::fs::symlink_metadata(path)
            .map_err(|e| VerifyError::Io(format!("stat advisory db {}: {e}", path.display())))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(VerifyError::InvalidInput(
                "advisory db path must be a regular non-symlink file".to_owned(),
            ));
        }
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        let journal_path = sidecar_path(path, "-journal");
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;
        reject_if_symlink_or_nonfile(&journal_path)?;

        let resolved = resolve_nofollow_db_path(path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| VerifyError::Io(format!("open ro advisory db {}: {e}", path.display())))?;
        conn.execute_batch(
            "PRAGMA query_only = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n",
        )
        .map_err(|e| VerifyError::Io(format!("set advisory ro pragmas: {e}")))?;
        Ok(Self { conn })
    }

    fn init_with(
        &self,
        advisory_db_sha256: [u8; 32],
        updated_ns: i64,
        records: &[AdvisoryRecord],
    ) -> Result<(), VerifyError> {
        self.conn
            .execute_batch(ADVISORY_SCHEMA)
            .map_err(|e| VerifyError::Io(format!("init advisory schema: {e}")))?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO advisory_meta (id, advisory_db_sha256, updated_ns) VALUES (1, ?1, ?2)",
                params![advisory_db_sha256.as_slice(), updated_ns],
            )
            .map_err(|e| VerifyError::Io(format!("write advisory_meta: {e}")))?;
        self.conn
            .execute("DELETE FROM advisories", [])
            .map_err(|e| VerifyError::Io(format!("clear advisories: {e}")))?;
        let mut stmt = self
            .conn
            .prepare(
                "INSERT INTO advisories (advisory_id, ecosystem, package_name, affected_version, severity, source_license, summary)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )
            .map_err(|e| VerifyError::Io(format!("prepare advisory insert: {e}")))?;
        for r in records {
            stmt.execute(params![
                r.advisory_id,
                r.ecosystem,
                r.package_name,
                r.affected_version,
                r.severity,
                r.source_license,
                r.summary,
            ])
            .map_err(|e| VerifyError::Io(format!("insert advisory {}: {e}", r.advisory_id)))?;
        }
        Ok(())
    }

    /// Reads `(advisory_db_sha256, updated_ns)` metadata from `srx-advisory.db`.
    pub fn metadata(&self) -> Result<([u8; 32], i64), VerifyError> {
        let (blob, updated_ns): (Vec<u8>, i64) = self
            .conn
            .query_row(
                "SELECT advisory_db_sha256, updated_ns FROM advisory_meta WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|e| VerifyError::Io(format!("read advisory_meta: {e}")))?;
        let digest: [u8; 32] = blob.try_into().map_err(|_| {
            VerifyError::InvalidInput("advisory_db_sha256 length must equal 32".to_owned())
        })?;
        Ok((digest, updated_ns))
    }

    /// Evaluates `(package_name, version)` pairs against `srx-advisory.db`.
    ///
    /// Fails closed with `Unknown { AvailabilityHold }` (`StaleAdvisoryDb`) when stale.
    pub fn evaluate_packages(
        &self,
        cache: &mut AdvisoryCache,
        tree_sha384: Sha384Digest,
        packages: &[(String, String)],
        now_ns: i64,
        max_staleness_ns: i64,
    ) -> Result<AdvisoryScanOutcome, VerifyError> {
        if packages.len() > MAX_ADVISORY_PACKAGES {
            return Err(VerifyError::InvalidInput(format!(
                "package count {} exceeds limit {MAX_ADVISORY_PACKAGES}",
                packages.len()
            )));
        }
        let (advisory_db_sha256, updated_ns) = self.metadata()?;
        if max_staleness_ns < 0
            || now_ns < updated_ns
            || now_ns.saturating_sub(updated_ns) > max_staleness_ns
        {
            return Ok(AdvisoryScanOutcome {
                status: VerificationStatus::Unknown {
                    reason: UnknownReason::AvailabilityHold,
                },
                disposition: Disposition::Hold,
                assurance_rank: AssuranceRank::CoverageGap,
                detail_code: Some("StaleAdvisoryDb".to_owned()),
                matched_advisories: Vec::new(),
                cache_hit: false,
            });
        }

        let cache_key = AdvisoryCacheKey {
            tree_sha384,
            advisory_db_sha256,
            tool_id: "srx-advisory".to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        };
        if let Some(hit) = cache.get(&cache_key) {
            let mut out = hit.clone();
            out.cache_hit = true;
            return Ok(out);
        }

        let mut pkg_map: BTreeMap<(&str, &str), ()> = BTreeMap::new();
        for (name, version) in packages {
            pkg_map.insert((name.as_str(), version.as_str()), ());
        }

        let mut matched = Vec::new();
        let mut stmt = self
            .conn
            .prepare(
                "SELECT advisory_id, ecosystem, package_name, affected_version, severity, source_license, summary
                 FROM advisories WHERE package_name = ?1 AND affected_version = ?2
                 ORDER BY advisory_id ASC",
            )
            .map_err(|e| VerifyError::Io(format!("prepare advisory query: {e}")))?;

        'outer: for ((name, version), ()) in pkg_map {
            let rows = stmt
                .query_map(params![name, version], |row| {
                    Ok(AdvisoryRecord {
                        advisory_id: row.get(0)?,
                        ecosystem: row.get(1)?,
                        package_name: row.get(2)?,
                        affected_version: row.get(3)?,
                        severity: row.get(4)?,
                        source_license: row.get(5)?,
                        summary: row.get(6)?,
                    })
                })
                .map_err(|e| VerifyError::Io(format!("query advisory {name}@{version}: {e}")))?;
            for item in rows {
                let rec = item.map_err(|e| VerifyError::Io(format!("decode advisory row: {e}")))?;
                matched.push(rec);
                if matched.len() >= MAX_MATCHED_ADVISORIES {
                    break 'outer;
                }
            }
        }

        let outcome = if matched.is_empty() {
            AdvisoryScanOutcome {
                status: VerificationStatus::Verified,
                disposition: Disposition::ShipEligible,
                assurance_rank: AssuranceRank::ScopedExecutedClean,
                detail_code: None,
                matched_advisories: Vec::new(),
                cache_hit: false,
            }
        } else {
            AdvisoryScanOutcome {
                status: VerificationStatus::Violated,
                disposition: Disposition::Block,
                assurance_rank: AssuranceRank::DeterministicProof,
                detail_code: Some("AdvisoryMatched".to_owned()),
                matched_advisories: matched,
                cache_hit: false,
            }
        };

        cache.insert(&cache_key, outcome.clone());
        Ok(outcome)
    }
}

/// Reason why static SCA reachability cannot prove unreachability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ReachabilityGap {
    IncompleteCallGraph,
    EvictedLsp,
    MacroOrFfiBoundary,
}

/// Tri-state result returned by [`evaluate_sca_reachability`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ReachabilityState {
    ProvenReachable,
    DynamicUnknown { gap: ReachabilityGap },
    ProvenUnreachable,
}

/// Call-graph completeness inputs for `ScaReachabilityCheck` (`V-TEST-33`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallGraphEvidence {
    pub scip_edges_present: bool,
    pub lsp_evicted: bool,
    pub has_macro_or_ffi_call_site: bool,
    pub direct_call_path_found: bool,
    pub package_name: String,
    pub symbol: String,
}

/// Conservative reachability verdict preventing false `ProvenUnreachable` claims.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachabilityVerdict {
    pub status: VerificationStatus,
    pub disposition: Disposition,
    pub assurance_rank: AssuranceRank,
    pub state: ReachabilityState,
}

/// Evaluates SCA reachability conservatively (`V-TEST-33`).
///
/// Missing `scip_edges`, evicted LSP pools, or macro/FFI call sites always return
/// [`ReachabilityState::DynamicUnknown`] (`Hold`), never `ProvenUnreachable` or `Verified`.
pub fn evaluate_sca_reachability(evidence: &CallGraphEvidence) -> ReachabilityVerdict {
    if !evidence.scip_edges_present {
        return ReachabilityVerdict {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            },
            disposition: Disposition::Hold,
            assurance_rank: AssuranceRank::CoverageGap,
            state: ReachabilityState::DynamicUnknown {
                gap: ReachabilityGap::IncompleteCallGraph,
            },
        };
    }
    if evidence.lsp_evicted {
        return ReachabilityVerdict {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            },
            disposition: Disposition::Hold,
            assurance_rank: AssuranceRank::CoverageGap,
            state: ReachabilityState::DynamicUnknown {
                gap: ReachabilityGap::EvictedLsp,
            },
        };
    }
    if evidence.has_macro_or_ffi_call_site {
        return ReachabilityVerdict {
            status: VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            },
            disposition: Disposition::Hold,
            assurance_rank: AssuranceRank::CoverageGap,
            state: ReachabilityState::DynamicUnknown {
                gap: ReachabilityGap::MacroOrFfiBoundary,
            },
        };
    }
    if evidence.direct_call_path_found {
        ReachabilityVerdict {
            status: VerificationStatus::Violated,
            disposition: Disposition::Block,
            assurance_rank: AssuranceRank::DeterministicProof,
            state: ReachabilityState::ProvenReachable,
        }
    } else {
        ReachabilityVerdict {
            status: VerificationStatus::Verified,
            disposition: Disposition::ShipEligible,
            assurance_rank: AssuranceRank::DeterministicProof,
            state: ReachabilityState::ProvenUnreachable,
        }
    }
}

#[cfg(test)]
mod advisory_hardening_tests {
    use super::*;

    #[test]
    fn validate_advisory_path_blocks_padding_bidi_and_unicode_tags() {
        assert!(validate_advisory_path(Path::new("")).is_err());
        assert!(validate_advisory_path(Path::new(" advisory.db")).is_err());
        assert!(validate_advisory_path(Path::new("advisory.db ")).is_err());
        assert!(validate_advisory_path(Path::new("../advisory.db")).is_err());
        assert!(validate_advisory_path(Path::new("adv\u{202E}.db")).is_err());
        assert!(validate_advisory_path(Path::new("adv\u{E0041}.db")).is_err());
        assert!(validate_advisory_path(Path::new("adv\u{200B}.db")).is_err());
        assert!(validate_advisory_path(Path::new("/tmp/srx-advisory.db")).is_ok());
    }
}
