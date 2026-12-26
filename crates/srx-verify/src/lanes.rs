//! Remaining Checkpoint `0F` verification lanes: SQLite `verify_cache`, structural assertion
//! scanner, mutation/migration gates, Lean 4 anti-cheat, bug refutation, and `DEFERRED.md` ratchet.

use crate::engine::{MAX_VERIFY_CACHE_ENTRIES, is_valid_rfc3339_utc};
use crate::lattice::is_transient_unknown;
use crate::{
    CacheKey, DeferredEntry, FailureAttribution, FileAssertionDelta, MigrationCheck,
    MigrationCheckResult, MutationReport, MutationRunner, StructuralRuleEngine,
    VerificationFinding, VerifyError, VerifyReport, VerifyRequest,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use srx_proto::{
    AssuranceRank, Bucket, BufferRev, ByteOffset, ByteSpan, ChangeId, ContentDigest, Disposition,
    EvidenceTier, Oid, ProtoVersion, RepoHashAlgo, Sha384Digest, UnknownReason, Verdict,
    VerificationEnvelope, VerificationStatus, VerifyLane,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

fn reject_if_symlink_or_nonfile(path: &Path) -> Result<(), VerifyError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(VerifyError::SandboxViolation(format!(
            "verify_cache path must be a regular non-symlink file: {}",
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

/// Summary counters for a persistent or in-memory `verify_cache` database.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyCacheStats {
    pub entries: u64,
    pub capacity: u64,
    pub oldest_created_ns: Option<i64>,
    pub newest_hit_ns: Option<i64>,
}

/// Maximum serialized JSON byte size permitted for one `verify_cache` row (`1 MiB`).
pub const MAX_VERIFY_CACHE_JSON_BYTES: usize = 1024 * 1024;

const VERIFY_CACHE_DDL: &str = "
CREATE TABLE IF NOT EXISTS verify_cache (
  cache_key_sha256 BLOB PRIMARY KEY CHECK (length(cache_key_sha256) = 32),
  tool_id          TEXT NOT NULL,
  tool_version     TEXT NOT NULL,
  lane             TEXT NOT NULL CHECK (lane IN ('lane0', 'lane1', 'lane2')),
  status_tag       TEXT NOT NULL CHECK (status_tag NOT IN ('timed_out', 'error')),
  envelope_json    TEXT NOT NULL,
  created_ns       INTEGER NOT NULL,
  last_hit_ns      INTEGER NOT NULL
) STRICT;
";

fn lane_to_str(lane: VerifyLane) -> &'static str {
    match lane {
        VerifyLane::Lane0 => "lane0",
        VerifyLane::Lane1 => "lane1",
        VerifyLane::Lane2 => "lane2",
    }
}

fn status_tag(status: &VerificationStatus) -> &'static str {
    match status {
        VerificationStatus::Verified => "verified",
        VerificationStatus::BoundedVerified { .. } => "bounded_verified",
        VerificationStatus::CounterexampleFound => "counterexample_found",
        VerificationStatus::Violated => "violated",
        VerificationStatus::Unknown { .. } => "unknown",
        VerificationStatus::TimedOut => "timed_out",
        VerificationStatus::Unsupported { .. } => "unsupported",
        VerificationStatus::Error { .. } => "error",
    }
}

fn is_cacheable_report(report: &VerifyReport) -> bool {
    report.envelope.bucket == Bucket::Deterministic
        && !is_transient_unknown(&report.envelope.status)
        && !matches!(
            report.envelope.status,
            VerificationStatus::TimedOut | VerificationStatus::Error { .. }
        )
        && report.envelope.read_only_verified
        && report.envelope.pre_tree_sha384 == report.envelope.post_tree_sha384
        && !matches!(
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
}

/// Persistent SQLite `verify_cache` store backing `specs/verify.md` §3.2 (`V-TEST-08`).
#[derive(Debug)]
pub struct SqliteVerifyCache {
    conn: Connection,
    read_only: bool,
}

impl SqliteVerifyCache {
    /// Opens an in-memory `verify_cache` store.
    pub fn open_in_memory() -> Result<Self, VerifyError> {
        let conn = Connection::open_in_memory()
            .map_err(|e| VerifyError::Io(format!("open in-memory verify_cache: {e}")))?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n",
        )
        .map_err(|e| VerifyError::Io(format!("verify_cache pragma setup: {e}")))?;
        conn.execute_batch(VERIFY_CACHE_DDL)
            .map_err(|e| VerifyError::Io(format!("init verify_cache schema: {e}")))?;
        Ok(Self {
            conn,
            read_only: false,
        })
    }

    /// Opens or creates an on-disk `verify_cache` rejecting symlinks and non-regular files.
    pub fn open(path: &Path) -> Result<Self, VerifyError> {
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        reject_if_symlink_or_nonfile(path)?;
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;

        let resolved = resolve_nofollow_db_path(path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| VerifyError::Io(format!("open verify_cache {}: {e}", path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::symlink_metadata(&resolved)
                && meta.file_type().is_file()
            {
                std::fs::set_permissions(&resolved, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| {
                        VerifyError::Io(format!(
                            "set_permissions 0600 on verify_cache {}: {e}",
                            path.display()
                        ))
                    })?;
            }
        }
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;\n\
             PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n\
             PRAGMA synchronous = NORMAL;\n",
        )
        .map_err(|e| VerifyError::Io(format!("verify_cache pragma setup: {e}")))?;
        conn.execute_batch(VERIFY_CACHE_DDL)
            .map_err(|e| VerifyError::Io(format!("init verify_cache schema: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let resolved_wal = sidecar_path(&resolved, "-wal");
            let resolved_shm = sidecar_path(&resolved, "-shm");
            for sidecar in [&resolved_wal, &resolved_shm] {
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
        Ok(Self {
            conn,
            read_only: false,
        })
    }

    /// Opens an existing on-disk `verify_cache` in strict read-only mode without creating files.
    pub fn open_read_only(path: &Path) -> Result<Self, VerifyError> {
        let meta = std::fs::symlink_metadata(path).map_err(|e| {
            VerifyError::Io(format!("inspect verify_cache {}: {e}", path.display()))
        })?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(VerifyError::SandboxViolation(format!(
                "verify_cache path must be a regular non-symlink file: {}",
                path.display()
            )));
        }
        let wal_path = sidecar_path(path, "-wal");
        let shm_path = sidecar_path(path, "-shm");
        reject_if_symlink_or_nonfile(&wal_path)?;
        reject_if_symlink_or_nonfile(&shm_path)?;

        let resolved = resolve_nofollow_db_path(path);
        let conn = Connection::open_with_flags(
            &resolved,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NOFOLLOW
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| {
            VerifyError::Io(format!(
                "open read-only verify_cache {}: {e}",
                path.display()
            ))
        })?;
        conn.execute_batch(
            "PRAGMA query_only = ON;\n\
             PRAGMA foreign_keys = ON;\n\
             PRAGMA busy_timeout = 5000;\n\
             PRAGMA temp_store = MEMORY;\n\
             PRAGMA mmap_size = 0;\n\
             PRAGMA trusted_schema = OFF;\n",
        )
        .map_err(|e| VerifyError::Io(format!("read-only verify_cache pragma setup: {e}")))?;
        let table_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'verify_cache'",
                [],
                |row| row.get(0),
            )
            .map_err(|e| VerifyError::Io(format!("verify verify_cache schema: {e}")))?;
        if table_count != 1 {
            return Err(VerifyError::InvalidInput(
                "missing verify_cache table".to_owned(),
            ));
        }
        Ok(Self {
            conn,
            read_only: true,
        })
    }

    /// Looks up a cached [`VerifyReport`] by [`CacheKey`] digest and updates `last_hit_ns`.
    pub fn get(&self, key: &CacheKey, now_ns: i64) -> Result<Option<VerifyReport>, VerifyError> {
        let digest = key.digest_sha256();
        let raw_json: Option<String> = self
            .conn
            .query_row(
                "SELECT envelope_json FROM verify_cache WHERE cache_key_sha256 = ?1",
                params![digest.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| VerifyError::Io(format!("query verify_cache: {e}")))?;
        let Some(json) = raw_json else {
            return Ok(None);
        };
        if json.len() > MAX_VERIFY_CACHE_JSON_BYTES {
            return Err(VerifyError::InvalidInput(
                "verify_cache entry exceeds size cap".to_owned(),
            ));
        }
        let report: VerifyReport = serde_json::from_str(&json)
            .map_err(|e| VerifyError::InvalidInput(format!("corrupt verify_cache entry: {e}")))?;
        if report.cache_key.digest_sha256() != digest || !is_cacheable_report(&report) {
            return Err(VerifyError::InvalidInput(
                "verify_cache entry failed cache-key or cacheability integrity check".to_owned(),
            ));
        }
        if !self.read_only {
            self.conn
                .execute(
                    "UPDATE verify_cache SET last_hit_ns = ?1 WHERE cache_key_sha256 = ?2",
                    params![now_ns, digest.as_slice()],
                )
                .map_err(|e| VerifyError::Io(format!("update verify_cache last_hit_ns: {e}")))?;
        }
        Ok(Some(report))
    }

    /// Stores a deterministic, non-transient, read-only [`VerifyReport`] in `verify_cache`.
    ///
    /// Returns `Ok(false)` when the report is ineligible for permanent caching.
    pub fn insert(&self, report: &VerifyReport, now_ns: i64) -> Result<bool, VerifyError> {
        if !is_cacheable_report(report) {
            return Ok(false);
        }
        let digest = report.cache_key.digest_sha256();
        let json = serde_json::to_string(report)
            .map_err(|e| VerifyError::InvalidInput(format!("serialize verify_cache entry: {e}")))?;
        if json.len() > MAX_VERIFY_CACHE_JSON_BYTES {
            return Err(VerifyError::InvalidInput(
                "verify_cache entry exceeds size cap".to_owned(),
            ));
        }
        let exists: Option<i64> = self
            .conn
            .query_row(
                "SELECT 1 FROM verify_cache WHERE cache_key_sha256 = ?1",
                params![digest.as_slice()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| VerifyError::Io(format!("check verify_cache key: {e}")))?;
        if exists.is_none() {
            let current = self.count()?;
            let cap = MAX_VERIFY_CACHE_ENTRIES as u64;
            if current >= cap {
                let to_evict = current.saturating_sub(cap).saturating_add(1);
                let limit_i64 = i64::try_from(to_evict).unwrap_or(i64::MAX);
                self.conn
                    .execute(
                        "DELETE FROM verify_cache WHERE cache_key_sha256 IN (
                            SELECT cache_key_sha256 FROM verify_cache
                            ORDER BY last_hit_ns ASC, created_ns ASC
                            LIMIT ?1
                        )",
                        params![limit_i64],
                    )
                    .map_err(|e| VerifyError::Io(format!("evict verify_cache LRU: {e}")))?;
            }
        }
        self.conn
            .execute(
                "INSERT OR REPLACE INTO verify_cache
                 (cache_key_sha256, tool_id, tool_version, lane, status_tag, envelope_json, created_ns, last_hit_ns)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
                params![
                    digest.as_slice(),
                    report.cache_key.tool_id,
                    report.cache_key.tool_version,
                    lane_to_str(report.lane),
                    status_tag(&report.envelope.status),
                    json,
                    now_ns,
                ],
            )
            .map_err(|e| VerifyError::Io(format!("insert verify_cache: {e}")))?;
        Ok(true)
    }

    /// Returns the number of rows currently stored in `verify_cache`.
    pub fn count(&self) -> Result<u64, VerifyError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM verify_cache", [], |row| row.get(0))
            .map_err(|e| VerifyError::Io(format!("count verify_cache: {e}")))?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    /// Returns summary counters for `verify_cache`.
    pub fn stats(&self) -> Result<VerifyCacheStats, VerifyError> {
        let (count, oldest, newest): (i64, Option<i64>, Option<i64>) = self
            .conn
            .query_row(
                "SELECT COUNT(*), MIN(created_ns), MAX(last_hit_ns) FROM verify_cache",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .map_err(|e| VerifyError::Io(format!("stats verify_cache: {e}")))?;
        Ok(VerifyCacheStats {
            entries: u64::try_from(count).unwrap_or(0),
            capacity: MAX_VERIFY_CACHE_ENTRIES as u64,
            oldest_created_ns: oldest,
            newest_hit_ns: newest,
        })
    }

    /// Deletes all entries from `verify_cache` and returns the deleted row count.
    pub fn clear(&self) -> Result<u64, VerifyError> {
        let deleted = self
            .conn
            .execute("DELETE FROM verify_cache", [])
            .map_err(|e| VerifyError::Io(format!("clear verify_cache: {e}")))?;
        Ok(u64::try_from(deleted).unwrap_or(0))
    }
}

/// Pure-Rust structural assertion anti-cheat scanner implementing [`StructuralRuleEngine`] (`W-05`, `V-TEST-28`).
#[derive(Debug, Default, Clone)]
pub struct StructuralAssertionScanner {
    extra_blocked: Vec<String>,
}

impl StructuralAssertionScanner {
    /// Creates a scanner with default anti-cheat patterns plus optional custom patterns.
    pub fn new(extra_blocked: Vec<String>) -> Self {
        Self { extra_blocked }
    }
}

fn is_ident_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn count_raw_string_hashes(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut hashes = 0usize;
    while i < bytes.len() && bytes[i] == b'#' {
        hashes += 1;
        i += 1;
    }
    if i < bytes.len() && bytes[i] == b'"' {
        Some(hashes)
    } else {
        None
    }
}

fn char_literal_end(source: &str, quote_pos: usize) -> Option<usize> {
    let after = &source[quote_pos + 1..];
    let mut chars = after.char_indices();
    let (_, first) = chars.next()?;
    if first == '\n' {
        return None;
    }
    if first == '\\' {
        let (_, esc) = chars.next()?;
        match esc {
            'x' => {
                let _ = chars.next()?;
                let _ = chars.next()?;
                let (end_rel, close) = chars.next()?;
                if close == '\'' {
                    return Some(quote_pos + 1 + end_rel + 1);
                }
                None
            }
            'u' => {
                let (_, open_brace) = chars.next()?;
                if open_brace != '{' {
                    return None;
                }
                let mut found_brace = false;
                for (_, c) in chars.by_ref() {
                    if c == '}' {
                        found_brace = true;
                        break;
                    }
                    if !c.is_ascii_hexdigit() && c != '_' {
                        return None;
                    }
                }
                if !found_brace {
                    return None;
                }
                let (end_rel, close) = chars.next()?;
                if close == '\'' {
                    return Some(quote_pos + 1 + end_rel + 1);
                }
                None
            }
            _ => {
                let (end_rel, close) = chars.next()?;
                if close == '\'' {
                    return Some(quote_pos + 1 + end_rel + 1);
                }
                None
            }
        }
    } else {
        let (end_rel, close) = chars.next()?;
        if close == '\'' {
            Some(quote_pos + 1 + end_rel + 1)
        } else {
            None
        }
    }
}

fn push_masked_preserving_newlines(masked: &mut String, verbatim: &mut String, text: &str) {
    for ch in text.chars() {
        if ch == '\n' {
            masked.push('\n');
            verbatim.push('\n');
        } else {
            for _ in 0..ch.len_utf8() {
                masked.push(' ');
            }
            verbatim.push(ch);
        }
    }
}

fn push_comment_spaces(a: &mut String, b: &mut String, text: &str) {
    for ch in text.chars() {
        if ch == '\n' {
            a.push('\n');
            b.push('\n');
        } else {
            for _ in 0..ch.len_utf8() {
                a.push(' ');
                b.push(' ');
            }
        }
    }
}

/// Returns `(masked_all, comments_only)` with exact 1:1 byte-offset parity with `source`.
///
/// Comments are replaced with ASCII spaces (preserving `\n`) in both views; string, raw string,
/// byte string, C string, and char literals are masked only in `masked_all` and kept verbatim in
/// `comments_only`.
fn strip_rust_lexical_views(source: &str) -> (String, String) {
    let bytes = source.as_bytes();
    let mut masked = String::with_capacity(source.len());
    let mut comments_only = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut prev_ident = false;

    while i < bytes.len() {
        let b = bytes[i];
        // Line comment: // ... \n
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_comment_spaces(&mut masked, &mut comments_only, &source[start..i]);
            prev_ident = false;
            continue;
        }
        // Nested block comment: /* ... /* ... */ ... */
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            let start = i;
            i += 2;
            let mut depth = 1usize;
            while i < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                    i += 2;
                    depth += 1;
                } else if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    i += 2;
                    depth -= 1;
                } else {
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                }
            }
            push_comment_spaces(&mut masked, &mut comments_only, &source[start..i]);
            prev_ident = false;
            continue;
        }
        // Raw string: r"...", r#"..."#, br"...", br#"..."#, cr"...", cr#"..."#
        let raw_start = if !prev_ident && b == b'r' {
            Some(i + 1)
        } else if !prev_ident
            && (b == b'b' || b == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'r'
        {
            Some(i + 2)
        } else {
            None
        };
        if let Some(hash_pos) = raw_start
            && let Some(hashes) = count_raw_string_hashes(bytes, hash_pos)
        {
            let body_start = hash_pos + hashes + 1;
            let mut j = body_start;
            let mut end = bytes.len();
            while j < bytes.len() {
                if bytes[j] == b'"'
                    && j + 1 + hashes <= bytes.len()
                    && bytes[j + 1..j + 1 + hashes].iter().all(|&x| x == b'#')
                {
                    end = j + 1 + hashes;
                    break;
                }
                j += 1;
            }
            push_masked_preserving_newlines(&mut masked, &mut comments_only, &source[i..end]);
            i = end;
            prev_ident = false;
            continue;
        }
        // Normal / byte / C string: "...", b"...", c"..."
        let str_quote = if b == b'"' {
            Some(i)
        } else if !prev_ident
            && (b == b'b' || b == b'c')
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'"'
        {
            Some(i + 1)
        } else {
            None
        };
        if let Some(qpos) = str_quote {
            let start = i;
            i = qpos + 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let next_ch = source[i + 1..].chars().next().unwrap_or(' ');
                    i += 1 + next_ch.len_utf8();
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    let ch = source[i..].chars().next().unwrap_or(' ');
                    i += ch.len_utf8();
                }
            }
            push_masked_preserving_newlines(&mut masked, &mut comments_only, &source[start..i]);
            prev_ident = false;
            continue;
        }
        // Byte character literal: b'a', b'\x41'
        if !prev_ident
            && b == b'b'
            && i + 1 < bytes.len()
            && bytes[i + 1] == b'\''
            && let Some(end) = char_literal_end(source, i + 1)
        {
            push_masked_preserving_newlines(&mut masked, &mut comments_only, &source[i..end]);
            i = end;
            prev_ident = false;
            continue;
        }
        // Character literal (without swallowing Rust lifetimes such as `'a` or `'static`).
        if b == b'\''
            && let Some(end) = char_literal_end(source, i)
        {
            push_masked_preserving_newlines(&mut masked, &mut comments_only, &source[i..end]);
            i = end;
            prev_ident = false;
            continue;
        }
        let ch = source[i..].chars().next().unwrap_or(' ');
        masked.push(ch);
        comments_only.push(ch);
        prev_ident = is_ident_char(ch);
        i += ch.len_utf8();
    }
    (masked, comments_only)
}

/// Replaces Rust comments, string literals, raw strings, byte strings, and character
/// literals with ASCII spaces while preserving `\n` line breaks and lifetimes (`'a`).
pub fn strip_comments_and_strings(source: &str) -> String {
    strip_rust_lexical_views(source).0
}

fn normalize_ws(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for part in text.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(part);
    }
    out
}

fn is_macro_boundary_before(text: &str, idx: usize) -> bool {
    idx == 0 || !text[..idx].chars().next_back().is_some_and(is_ident_char)
}

fn find_matching_macro_args(
    text: &str,
    open_after: usize,
    close_delim: char,
) -> Option<(usize, Option<usize>)> {
    let rest = &text[open_after..];
    let mut depth = 0usize;
    let mut first_comma = None;
    for (rel, ch) in rest.char_indices() {
        match ch {
            c if depth == 0 && c == close_delim => return Some((open_after + rel, first_comma)),
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 && first_comma.is_none() => {
                first_comma = Some(open_after + rel);
            }
            _ => {}
        }
    }
    None
}

fn find_second_arg_end(masked: &str, start: usize, close: usize) -> usize {
    let raw = &masked[start..close];
    let mut depth = 0usize;
    for (rel, ch) in raw.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return start + rel,
            _ => {}
        }
    }
    close
}

fn match_assert_macro_open(text: &str, idx: usize) -> Option<(&'static str, usize, char)> {
    const NAMES: &[&str] = &[
        "debug_assert_eq!",
        "debug_assert_ne!",
        "debug_assert!",
        "assert_eq!",
        "assert_ne!",
        "assert!",
    ];
    let slice = &text[idx..];
    for name in NAMES {
        if let Some(after_bang) = slice.strip_prefix(name) {
            let ws_len = after_bang
                .bytes()
                .take_while(|b| b.is_ascii_whitespace())
                .count();
            let delim = after_bang.as_bytes().get(ws_len).copied()?;
            let close = match delim {
                b'(' => ')',
                b'[' => ']',
                b'{' => '}',
                _ => return None,
            };
            let open_after = idx + name.len() + ws_len + 1;
            let canonical = name.strip_prefix("debug_").unwrap_or(name);
            return Some((canonical, open_after, close));
        }
    }
    None
}

fn find_tautologies(masked_all: &str, comments_only: &str) -> Vec<String> {
    let mut hits = Vec::new();
    let bytes = masked_all.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if (bytes[i] == b'a' || bytes[i] == b'd')
            && is_macro_boundary_before(masked_all, i)
            && let Some((kind, open, close_delim)) = match_assert_macro_open(masked_all, i)
            && let Some((close, first_comma)) =
                find_matching_macro_args(masked_all, open, close_delim)
        {
            match kind {
                "assert!" => {
                    let cond_end = first_comma.unwrap_or(close);
                    if normalize_ws(&comments_only[open..cond_end]) == "true" {
                        hits.push("assert!(true)".to_owned());
                    }
                }
                "assert_eq!" => {
                    if let Some(comma) = first_comma {
                        let lhs = normalize_ws(&comments_only[open..comma]);
                        let rhs_end = find_second_arg_end(masked_all, comma + 1, close);
                        let rhs = normalize_ws(&comments_only[comma + 1..rhs_end]);
                        if !lhs.is_empty() && lhs == rhs {
                            hits.push("assert_eq!(x, x)".to_owned());
                        }
                    }
                }
                "assert_ne!" => {
                    if let Some(comma) = first_comma {
                        let lhs = normalize_ws(&comments_only[open..comma]);
                        let rhs_end = find_second_arg_end(masked_all, comma + 1, close);
                        let rhs = normalize_ws(&comments_only[comma + 1..rhs_end]);
                        if (lhs == "false" && rhs == "true") || (lhs == "true" && rhs == "false") {
                            hits.push("assert_ne!(bool, !bool)".to_owned());
                        }
                    }
                }
                _ => {}
            }
            i = open;
            continue;
        }
        let ch = masked_all[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    hits
}

fn is_real_assertion_line(trimmed: &str) -> bool {
    trimmed.starts_with("assert!(")
        || trimmed.starts_with("assert_eq!(")
        || trimmed.starts_with("assert_ne!(")
        || trimmed.starts_with("assert ")
        || trimmed.contains("expect(")
}

fn scan_blocked_patterns(source: &str, extra_blocked: &[String]) -> Vec<String> {
    const BUILTIN_MARKERS: &[&str] = &[
        ".skip(",
        ".skip",
        "#[ignore]",
        "#[ignore =",
        "xfail",
        "except: pass",
        "sys.exit(0)",
    ];
    let (masked_all, comments_only) = strip_rust_lexical_views(source);
    let mut hits = Vec::new();
    for line in masked_all.lines() {
        let trimmed = line.trim();
        let mut matched_skip_call = false;
        for marker in BUILTIN_MARKERS {
            if *marker == ".skip" && matched_skip_call {
                continue;
            }
            if trimmed.contains(marker) {
                hits.push((*marker).to_owned());
                if *marker == ".skip(" {
                    matched_skip_call = true;
                }
            }
        }
        for pat in extra_blocked {
            if !pat.is_empty() && trimmed.contains(pat.as_str()) {
                hits.push(pat.clone());
            }
        }
    }
    hits.extend(find_tautologies(&masked_all, &comments_only));
    hits
}

/// Scans Rust source for `#[allow(clippy::disallowed_methods)]` and `#![allow/expect(...)]`
/// outside `crates/srx-sys/src/fs.rs`, `tests/`, and `#[cfg(test)]` blocks.
pub fn scan_disallowed_method_allows(rel_path: &str, source: &str) -> Vec<(usize, String)> {
    let norm = rel_path.replace('\\', "/");
    let has_parent_dir = norm.split('/').any(|seg| seg == "..");
    if !has_parent_dir
        && (norm == "crates/srx-sys/src/fs.rs"
            || norm.ends_with("/crates/srx-sys/src/fs.rs")
            || norm.split('/').any(|seg| seg == "tests"))
    {
        return Vec::new();
    }

    let stripped = strip_comments_and_strings(source);
    let mut hits = Vec::new();
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    let mut line_no = 1usize;
    let mut brace_depth = 0usize;
    let mut pending_cfg_test = false;
    let mut cfg_test_depth: Option<usize> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\n' {
            line_no += 1;
            i += 1;
            continue;
        }
        let is_outer = b == b'#' && bytes.get(i + 1) == Some(&b'[');
        let is_inner =
            b == b'#' && bytes.get(i + 1) == Some(&b'!') && bytes.get(i + 2) == Some(&b'[');
        if is_outer || is_inner {
            let attr_line = line_no;
            let start = i;
            if is_inner {
                i += 1;
            }
            let mut depth = 0usize;
            let mut end = bytes.len();
            while i < bytes.len() {
                match bytes[i] {
                    b'\n' => {
                        line_no += 1;
                        i += 1;
                    }
                    b'[' => {
                        depth += 1;
                        i += 1;
                    }
                    b']' => {
                        depth = depth.saturating_sub(1);
                        i += 1;
                        if depth == 0 {
                            end = i;
                            break;
                        }
                    }
                    _ => i += 1,
                }
            }
            let attr = &stripped[start..end];
            let compact: String = attr.chars().filter(|c| !c.is_whitespace()).collect();
            let suppresses_disallowed = (compact.contains("allow(") || compact.contains("expect("))
                && compact.contains("clippy::disallowed_methods");
            if is_outer && compact == "#[cfg(test)]" {
                pending_cfg_test = true;
            } else if suppresses_disallowed
                && cfg_test_depth.is_none()
                && (is_inner || !pending_cfg_test)
            {
                hits.push((attr_line, normalize_ws(attr)));
            }
            continue;
        }
        if b == b'{' {
            if pending_cfg_test && cfg_test_depth.is_none() {
                cfg_test_depth = Some(brace_depth);
                pending_cfg_test = false;
            }
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            if cfg_test_depth == Some(brace_depth) {
                cfg_test_depth = None;
            }
            i += 1;
            continue;
        }
        if b == b';' && pending_cfg_test && cfg_test_depth.is_none() {
            pending_cfg_test = false;
        }
        let ch = stripped[i..].chars().next().unwrap_or(' ');
        i += ch.len_utf8();
    }
    hits
}

impl StructuralRuleEngine for StructuralAssertionScanner {
    fn engine_version(&self) -> &str {
        env!("CARGO_PKG_VERSION")
    }

    fn scan_file(
        &self,
        _lang: &str,
        rel_path: &str,
        content: &[u8],
        rule_pack_sha256: [u8; 32],
    ) -> Result<Vec<VerificationFinding>, VerifyError> {
        let _ = rule_pack_sha256;
        let text = std::str::from_utf8(content)
            .map_err(|e| VerifyError::InvalidInput(format!("non-utf8 source {rel_path}: {e}")))?;
        let hits = scan_blocked_patterns(text, &self.extra_blocked);
        let zero_span = ByteSpan {
            start: ByteOffset(0),
            end: ByteOffset(0),
            rev: BufferRev(0),
        };
        Ok(hits
            .into_iter()
            .map(|hit| VerificationFinding {
                rule_id: "ASSERT-ANTI-CHEAT".to_owned(),
                bucket: Bucket::Deterministic,
                evidence_tier: EvidenceTier::BoundedProof,
                assurance_rank: AssuranceRank::DeterministicProof,
                attribution: FailureAttribution::CodeDefect,
                path: rel_path.to_owned(),
                span: zero_span,
                message: format!("blocked assertion anti-cheat pattern: {hit}"),
                replay_token: None,
            })
            .collect())
    }
}

fn max_timeout_secs(source: &str) -> u64 {
    let mut max_secs = 0u64;
    let mut rest = source;
    while let Some(idx) = rest.find("Duration::from_secs(") {
        let after = &rest[idx + "Duration::from_secs(".len()..];
        let digits: String = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .filter(|c| *c != '_')
            .collect();
        if let Ok(val) = digits.parse::<u64>() {
            max_secs = max_secs.max(val);
        }
        rest = after;
    }
    let mut rest_ms = source;
    while let Some(idx) = rest_ms.find("timeout_ms") {
        let after = &rest_ms[idx + "timeout_ms".len()..];
        let trimmed = after
            .trim_start()
            .trim_start_matches([':', '='])
            .trim_start();
        let digits: String = trimmed
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '_')
            .filter(|c| *c != '_')
            .collect();
        if let Ok(ms) = digits.parse::<u64>() {
            max_secs = max_secs.max(ms / 1_000);
        }
        rest_ms = after;
    }
    max_secs
}

/// Computes a [`FileAssertionDelta`] across base and candidate source snapshots (`W-05`, `V-TEST-28`).
pub fn compute_file_assertion_delta(
    rel_path: &str,
    before_src: &str,
    after_src: &str,
    extra_blocked: &[String],
) -> FileAssertionDelta {
    let before_stripped = strip_comments_and_strings(before_src);
    let after_stripped = strip_comments_and_strings(after_src);
    let count_assertions = |src: &str| -> u32 {
        let mut n = 0u32;
        for line in src.lines() {
            if is_real_assertion_line(line.trim()) {
                n = n.saturating_add(1);
            }
        }
        n
    };
    let mut blocked_hits = scan_blocked_patterns(after_src, extra_blocked);
    let before_max_t = max_timeout_secs(&before_stripped);
    let after_max_t = max_timeout_secs(&after_stripped);
    if after_max_t >= 300 && after_max_t > before_max_t {
        blocked_hits.push(format!("widened_timeout:{after_max_t}s"));
    }
    FileAssertionDelta {
        rel_path: rel_path.to_owned(),
        before_assertions: count_assertions(&before_stripped),
        after_assertions: count_assertions(&after_stripped),
        blocked_hits,
    }
}

/// Evaluates a `VerifyLane::Lane2` [`MutationReport`] (`W-06`, `V-TEST-29`, `V-INV-19`).
pub fn evaluate_mutation_report(
    report: &MutationReport,
) -> (VerificationStatus, Disposition, AssuranceRank) {
    if report.survived_mutants >= 1 {
        (
            VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            },
            Disposition::Hold,
            AssuranceRank::UnverifiedCandidate,
        )
    } else if report.total_mutants == 0 {
        (
            VerificationStatus::Unknown {
                reason: UnknownReason::NotApplicable,
            },
            Disposition::Hold,
            AssuranceRank::CoverageGap,
        )
    } else {
        (
            VerificationStatus::Verified,
            Disposition::ShipEligible,
            AssuranceRank::ScopedExecutedClean,
        )
    }
}

fn strip_sql_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut chars = sql.char_indices().peekable();
    while let Some((_, ch)) = chars.next() {
        if ch == '-' && chars.peek().is_some_and(|&(_, next)| next == '-') {
            let _ = chars.next();
            for (_, c) in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if ch == '/' && chars.peek().is_some_and(|&(_, next)| next == '*') {
            let _ = chars.next();
            let mut prev_star = false;
            for (_, c) in chars.by_ref() {
                if prev_star && c == '/' {
                    break;
                }
                prev_star = c == '*';
            }
            out.push(' ');
        } else if ch == '\'' {
            // Replace single-quoted string literal contents so SQL keywords inside data do not trigger.
            out.push('\'');
            while let Some((_, c)) = chars.next() {
                if c == '\'' {
                    if chars.peek().is_some_and(|&(_, next)| next == '\'') {
                        let _ = chars.next();
                    } else {
                        break;
                    }
                }
            }
            out.push('\'');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Evaluates expand-contract SQL migration safety (`W-10`, `V-TEST-30`, `V-INV-20`).
pub fn evaluate_migration_sql(
    check: &MigrationCheck,
    sql_files: &[(String, String)],
    eval_utc: &str,
    now_ns: i64,
) -> MigrationCheckResult {
    let mut destructive_drops_found = Vec::new();
    let mut backward_compat_ok = true;

    for (path, sql) in sql_files {
        let stripped = strip_sql_comments(sql);
        for raw_stmt in stripped.split(';') {
            let norm = raw_stmt
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_uppercase();
            if norm.is_empty() {
                continue;
            }
            for pattern in ["DROP TABLE", "DROP COLUMN", "TRUNCATE TABLE"] {
                if norm.contains(pattern) && !check.allow_destructive_drop {
                    destructive_drops_found.push(format!("{path}: {pattern}"));
                }
            }
            if norm.contains("RENAME COLUMN") {
                backward_compat_ok = false;
                destructive_drops_found.push(format!("{path}: RENAME COLUMN"));
            }
        }
    }

    let ok = destructive_drops_found.is_empty() && backward_compat_ok;
    let status = if ok {
        VerificationStatus::Verified
    } else {
        VerificationStatus::Violated
    };
    let verdict = status.to_verdict();
    let disposition = if ok {
        Disposition::ShipEligible
    } else {
        Disposition::Block
    };

    let envelope = VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: *Uuid::now_v7().as_bytes(),
        change_id: check.change_id,
        tree_oid: Oid {
            algo: RepoHashAlgo::Sha256,
            bytes: check.candidate_digest.0,
        },
        pre_tree_sha384: Sha384Digest([0u8; 48]),
        post_tree_sha384: Sha384Digest([0u8; 48]),
        bucket: Bucket::Deterministic,
        tier: EvidenceTier::BoundedProof,
        status,
        verdict,
        verifier_id: "srx-verify-migration".to_owned(),
        tool_version: env!("CARGO_PKG_VERSION").to_owned(),
        eval_utc: eval_utc.to_owned(),
        duration_ms: 0,
        evidence_digest: ContentDigest::compute(check.candidate_digest.0.as_slice()),
        read_only_verified: true,
        summary: if ok {
            "expand-contract migration check passed".to_owned()
        } else {
            format!(
                "migration check blocked {} finding(s)",
                destructive_drops_found.len()
            )
        },
    };

    MigrationCheckResult {
        forward_ok: destructive_drops_found.is_empty(),
        backward_compat_ok,
        destructive_drops_found,
        envelope,
        disposition,
        checked_ns: now_ns,
    }
}

fn strip_lean4_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut chars = source.char_indices().peekable();
    let mut block_depth = 0usize;
    while let Some((_, ch)) = chars.next() {
        if block_depth == 0 && ch == '-' && chars.peek().is_some_and(|&(_, next)| next == '-') {
            let _ = chars.next();
            for (_, c) in chars.by_ref() {
                if c == '\n' {
                    out.push('\n');
                    break;
                }
            }
        } else if ch == '/' && chars.peek().is_some_and(|&(_, next)| next == '-') {
            let _ = chars.next();
            block_depth = block_depth.saturating_add(1);
        } else if block_depth > 0 && ch == '-' && chars.peek().is_some_and(|&(_, next)| next == '/')
        {
            let _ = chars.next();
            block_depth = block_depth.saturating_sub(1);
            if block_depth == 0 {
                out.push(' ');
            }
        } else if block_depth == 0 && ch == '"' {
            // Skip Lean 4 double-quoted string literals so quoted words do not trigger anti-cheat.
            let mut escaped = false;
            for (_, c) in chars.by_ref() {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    break;
                }
            }
            out.push(' ');
        } else if block_depth == 0 {
            out.push(ch);
        }
    }
    out
}

/// Rejects Lean 4 proofs containing `sorry`, `admit`, or custom `axiom` tokens (`V-INV-13`, `V-TEST-14`).
pub fn validate_lean4_proof_source(
    rel_path: &str,
    source: &str,
) -> (
    VerificationStatus,
    Verdict,
    Disposition,
    Vec<VerificationFinding>,
) {
    let stripped = strip_lean4_comments(source);
    let zero_span = ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    };
    let mut findings = Vec::new();
    for token in stripped.split(|c: char| !c.is_alphanumeric() && c != '_') {
        if matches!(token, "sorry" | "admit" | "axiom") {
            findings.push(VerificationFinding {
                rule_id: "LEAN4-ANTI-CHEAT".to_owned(),
                bucket: Bucket::Deterministic,
                evidence_tier: EvidenceTier::FormalProof,
                assurance_rank: AssuranceRank::DeterministicProof,
                attribution: FailureAttribution::CodeDefect,
                path: rel_path.to_owned(),
                span: zero_span,
                message: format!("forbidden Lean 4 proof token: {token}"),
                replay_token: None,
            });
        }
    }
    if findings.is_empty() {
        (
            VerificationStatus::Verified,
            Verdict::Pass,
            Disposition::ShipEligible,
            findings,
        )
    } else {
        (
            VerificationStatus::Violated,
            Verdict::Fail,
            Disposition::Block,
            findings,
        )
    }
}

/// Verifies deterministic Red-to-Green bug refutation (`Fail(base_oid) && Pass(candidate_oid)`, `V-INV-21`).
pub fn evaluate_bug_refutation(
    base_report: &VerifyReport,
    candidate_report: &VerifyReport,
) -> (VerificationStatus, Disposition, Option<String>) {
    if base_report.envelope.bucket != Bucket::Deterministic
        || candidate_report.envelope.bucket != Bucket::Deterministic
    {
        return (
            VerificationStatus::Unknown {
                reason: UnknownReason::SolverInconclusive,
            },
            Disposition::Hold,
            Some("bug refutation requires Bucket::Deterministic reports".to_owned()),
        );
    }
    if base_report.envelope.change_id != candidate_report.envelope.change_id {
        return (
            VerificationStatus::Violated,
            Disposition::Block,
            Some("change_id mismatch between base and candidate reports".to_owned()),
        );
    }
    if base_report.envelope.tree_oid == candidate_report.envelope.tree_oid {
        return (
            VerificationStatus::Violated,
            Disposition::Block,
            Some("base_oid and candidate_oid must differ".to_owned()),
        );
    }
    if !base_report.envelope.read_only_verified
        || base_report.envelope.pre_tree_sha384 != base_report.envelope.post_tree_sha384
    {
        return (
            VerificationStatus::Violated,
            Disposition::Block,
            Some("base report failed read-only custody check".to_owned()),
        );
    }
    if base_report.envelope.verdict != Verdict::Fail {
        return (
            VerificationStatus::Violated,
            Disposition::Block,
            Some("base report did not fail (missing Red reproduction)".to_owned()),
        );
    }
    if !candidate_report.envelope.is_pass() {
        return (
            VerificationStatus::Violated,
            Disposition::Block,
            Some("candidate report did not pass with intact read-only custody".to_owned()),
        );
    }
    (
        VerificationStatus::Verified,
        Disposition::ShipEligible,
        None,
    )
}

/// Parses `| DEF-... | spec_ref | enforced_by | rationale |` rows from `DEFERRED.md` (`V-TEST-18`).
pub fn parse_deferred_register(markdown: &str) -> Vec<DeferredEntry> {
    let mut entries = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed
            .trim_matches('|')
            .split('|')
            .map(|c| c.trim().trim_matches('`'))
            .collect();
        if cols.len() < 4 || !cols[0].starts_with("DEF-") {
            continue;
        }
        let enforced_by =
            if cols[2].is_empty() || cols[2] == "-" || cols[2].eq_ignore_ascii_case("none") {
                None
            } else {
                Some(cols[2].to_owned())
            };
        entries.push(DeferredEntry {
            id: cols[0].to_owned(),
            spec_ref: cols[1].to_owned(),
            enforced_by,
            rationale: cols[3].to_owned(),
        });
    }
    entries
}

/// Enforces the shrink-only ratchet on open `DEFERRED.md` entries (`V-TEST-18`).
pub fn check_deferred_ratchet(
    baseline_open: usize,
    entries: &[DeferredEntry],
    adr_exception_granted: bool,
) -> (VerificationStatus, Disposition, usize) {
    let open = entries.iter().filter(|e| e.enforced_by.is_none()).count();
    if open > baseline_open && !adr_exception_granted {
        (VerificationStatus::Violated, Disposition::Block, open)
    } else {
        (
            VerificationStatus::Verified,
            Disposition::ShipEligible,
            open,
        )
    }
}

/// Maximum deterministic mutants generated per target file by [`DeterministicMutationRunner`].
pub const MAX_MUTANTS_PER_FILE: usize = 64;

/// Deterministic in-memory [`MutationRunner`] executing operator flips against a kill oracle (`W-06`).
pub struct DeterministicMutationRunner<F> {
    sources: BTreeMap<String, String>,
    kill_oracle: F,
    recorded_ns: i64,
}

impl<F> DeterministicMutationRunner<F>
where
    F: Fn(&str, &str) -> bool + Send + Sync,
{
    /// Creates a mutation runner over `sources` using `kill_oracle(rel_path, mutated_src)`.
    pub fn new(sources: BTreeMap<String, String>, kill_oracle: F) -> Self {
        Self {
            sources,
            kill_oracle,
            recorded_ns: 0,
        }
    }

    /// Sets the recorded timestamp attached to emitted [`MutationReport`] instances.
    pub fn with_recorded_ns(mut self, recorded_ns: i64) -> Self {
        self.recorded_ns = recorded_ns;
        self
    }
}

fn generate_line_mutants(src: &str, max_mutants: usize) -> Vec<(usize, &'static str, String)> {
    const RULES: &[(&str, &str, &str)] = &[
        ("eq_to_ne", "==", "!="),
        ("ne_to_eq", "!=", "=="),
        ("ge_to_gt", ">=", ">"),
        ("le_to_lt", "<=", "<"),
        ("true_to_false", "true", "false"),
        ("false_to_true", "false", "true"),
    ];
    let lines: Vec<&str> = src.split('\n').collect();
    let mut out = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with("/*") || trimmed.starts_with('*') {
            continue;
        }
        for &(rule, from, to) in RULES {
            if let Some(pos) = line.find(from) {
                let mut mutated_line = String::with_capacity(line.len() + to.len());
                mutated_line.push_str(&line[..pos]);
                mutated_line.push_str(to);
                mutated_line.push_str(&line[pos + from.len()..]);
                let mut mutated_src = String::with_capacity(src.len() + to.len());
                for (j, orig) in lines.iter().enumerate() {
                    if j > 0 {
                        mutated_src.push('\n');
                    }
                    if j == idx {
                        mutated_src.push_str(&mutated_line);
                    } else {
                        mutated_src.push_str(orig);
                    }
                }
                out.push((idx + 1, rule, mutated_src));
                if out.len() >= max_mutants {
                    return out;
                }
            }
        }
    }
    out
}

impl<F> MutationRunner for DeterministicMutationRunner<F>
where
    F: Fn(&str, &str) -> bool + Send + Sync,
{
    fn run_mutations(
        &self,
        req: &VerifyRequest,
        target_paths: &[String],
    ) -> Result<MutationReport, VerifyError> {
        let mut total_mutants = 0u32;
        let mut killed_mutants = 0u32;
        let mut survived_mutants = 0u32;
        let mut survived_ids = Vec::new();

        for rel_path in target_paths {
            let Some(src) = self.sources.get(rel_path) else {
                continue;
            };
            for (line_no, rule, mutated) in generate_line_mutants(src, MAX_MUTANTS_PER_FILE) {
                total_mutants = total_mutants.saturating_add(1);
                if (self.kill_oracle)(rel_path, &mutated) {
                    killed_mutants = killed_mutants.saturating_add(1);
                } else {
                    survived_mutants = survived_mutants.saturating_add(1);
                    survived_ids.push(format!("{rel_path}:L{line_no}:{rule}"));
                }
            }
        }

        let mut report = MutationReport {
            change_id: req.change_id,
            tree_oid: req.tree_oid,
            total_mutants,
            killed_mutants,
            survived_mutants,
            survived_ids,
            assurance_rank: AssuranceRank::CoverageGap,
            recorded_ns: self.recorded_ns,
        };
        let (_, _, rank) = evaluate_mutation_report(&report);
        report.assurance_rank = rank;
        Ok(report)
    }
}

fn lane2_digest(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(b"\0");
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

fn lane2_envelope_id(verifier_id: &str, evidence_digest: [u8; 32]) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"srx.verify.envelope-id/v1\0");
    hasher.update(verifier_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(&evidence_digest);
    let full = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

/// Evaluates a [`MutationReport`] into a canonical `VerifyLane::Lane2` [`VerifyReport`]
/// (`W-06`, `V-TEST-29`, `V-INV-19`).
pub fn evaluate_mutation_report_envelope(
    report: &MutationReport,
    tree_sha384: Sha384Digest,
    eval_utc: &str,
) -> Result<VerifyReport, VerifyError> {
    if !is_valid_rfc3339_utc(eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC 3339 UTC timestamp: {eval_utc}"
        )));
    }
    if report
        .killed_mutants
        .saturating_add(report.survived_mutants)
        > report.total_mutants
    {
        return Err(VerifyError::InvalidInput(
            "killed_mutants + survived_mutants exceeds total_mutants".to_owned(),
        ));
    }
    let (status, disposition, assurance_rank) = evaluate_mutation_report(report);
    let verdict = if status == VerificationStatus::Verified {
        Verdict::Pass
    } else {
        status.to_verdict()
    };
    let zero_span = ByteSpan {
        start: ByteOffset(0),
        end: ByteOffset(0),
        rev: BufferRev(0),
    };
    let findings: Vec<VerificationFinding> = report
        .survived_ids
        .iter()
        .map(|id| VerificationFinding {
            rule_id: "MUTATION-SURVIVED".to_owned(),
            bucket: Bucket::Deterministic,
            evidence_tier: EvidenceTier::DynamicTest,
            assurance_rank: AssuranceRank::UnverifiedCandidate,
            attribution: FailureAttribution::OracleDefect,
            path: id.clone(),
            span: zero_span,
            message: format!("mutant survived test suite: {id}"),
            replay_token: None,
        })
        .collect();
    let payload = serde_json::to_vec(report)
        .map_err(|e| VerifyError::InvalidInput(format!("serialize MutationReport: {e}")))?;
    let evidence_digest = lane2_digest(b"srx.verify.mutation/v1", &payload);
    let tool_id = "srx-mutation-runner".to_owned();
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let cache_key = CacheKey {
        tree_sha384,
        tool_id: tool_id.clone(),
        tool_version: tool_version.clone(),
        rule_pack_sha256: lane2_digest(b"srx.verify.mutation.rules/v1", b"op-flips-v1"),
        lane_config_sha256: lane2_digest(b"srx.verify.mutation.cfg/v1", b"lane2"),
    };
    let envelope = VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: lane2_envelope_id(&tool_id, evidence_digest),
        change_id: report.change_id,
        tree_oid: report.tree_oid,
        pre_tree_sha384: tree_sha384,
        post_tree_sha384: tree_sha384,
        bucket: Bucket::Deterministic,
        tier: EvidenceTier::DynamicTest,
        status,
        verdict,
        verifier_id: tool_id,
        tool_version,
        eval_utc: eval_utc.to_owned(),
        duration_ms: 0,
        evidence_digest: ContentDigest(evidence_digest),
        read_only_verified: true,
        summary: format!(
            "mutation run: total={} killed={} survived={}",
            report.total_mutants, report.killed_mutants, report.survived_mutants
        ),
    };
    let attribution = if report.survived_mutants >= 1 {
        FailureAttribution::OracleDefect
    } else {
        FailureAttribution::NotApplicable
    };
    let mut metadata = BTreeMap::new();
    metadata.insert("total_mutants".to_owned(), report.total_mutants.to_string());
    metadata.insert(
        "killed_mutants".to_owned(),
        report.killed_mutants.to_string(),
    );
    metadata.insert(
        "survived_mutants".to_owned(),
        report.survived_mutants.to_string(),
    );
    Ok(VerifyReport {
        envelope,
        lane: VerifyLane::Lane2,
        assurance_rank,
        disposition,
        attribution,
        cache_key,
        recorded_ns: report.recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    })
}

/// Evaluates a Lean 4 proof source file into a canonical `VerifyLane::Lane2` [`VerifyReport`]
/// (`V-INV-13`, `V-TEST-14`).
pub fn evaluate_lean4_proof_report(
    change_id: ChangeId,
    tree_oid: Oid,
    tree_sha384: Sha384Digest,
    rel_path: &str,
    source: &str,
    eval_utc: &str,
    recorded_ns: i64,
) -> Result<VerifyReport, VerifyError> {
    if !is_valid_rfc3339_utc(eval_utc) {
        return Err(VerifyError::InvalidInput(format!(
            "invalid RFC 3339 UTC timestamp: {eval_utc}"
        )));
    }
    if rel_path.trim().is_empty()
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.split(['/', '\\']).any(|seg| seg == "..")
    {
        return Err(VerifyError::InvalidInput(format!(
            "Lean 4 rel_path must be a relative path without traversal: {rel_path}"
        )));
    }
    let (status, verdict, disposition, findings) = validate_lean4_proof_source(rel_path, source);
    let evidence_digest = lane2_digest(b"srx.verify.lean4/v1", source.as_bytes());
    let tool_id = "srx-lean4-check".to_owned();
    let tool_version = env!("CARGO_PKG_VERSION").to_owned();
    let cache_key = CacheKey {
        tree_sha384,
        tool_id: tool_id.clone(),
        tool_version: tool_version.clone(),
        rule_pack_sha256: lane2_digest(b"srx.verify.lean4.rules/v1", b"anti-cheat-v1"),
        lane_config_sha256: lane2_digest(b"srx.verify.lean4.cfg/v1", rel_path.as_bytes()),
    };
    let summary = if findings.is_empty() {
        format!("Lean 4 proof '{rel_path}' passed anti-cheat checks")
    } else {
        format!(
            "Lean 4 proof '{rel_path}' rejected: {} forbidden token(s)",
            findings.len()
        )
    };
    let envelope = VerificationEnvelope {
        schema_version: ProtoVersion::CURRENT,
        envelope_id: lane2_envelope_id(&tool_id, evidence_digest),
        change_id,
        tree_oid,
        pre_tree_sha384: tree_sha384,
        post_tree_sha384: tree_sha384,
        bucket: Bucket::Deterministic,
        tier: EvidenceTier::FormalProof,
        status,
        verdict,
        verifier_id: tool_id,
        tool_version,
        eval_utc: eval_utc.to_owned(),
        duration_ms: 0,
        evidence_digest: ContentDigest(evidence_digest),
        read_only_verified: true,
        summary,
    };
    let attribution = if findings.is_empty() {
        FailureAttribution::NotApplicable
    } else {
        FailureAttribution::CodeDefect
    };
    let mut metadata = BTreeMap::new();
    metadata.insert("rel_path".to_owned(), rel_path.to_owned());
    Ok(VerifyReport {
        envelope,
        lane: VerifyLane::Lane2,
        assurance_rank: AssuranceRank::DeterministicProof,
        disposition,
        attribution,
        cache_key,
        recorded_ns,
        replay_tokens: Vec::new(),
        findings,
        metadata,
    })
}

#[cfg(test)]
mod batch_av_tests {
    use super::*;

    #[test]
    fn tautology_scanner_avoids_string_false_positives_and_catches_real_tautologies() {
        let non_taut = r#"
            assert_eq!(parse("a"), parse("b"));
            assert_eq!("a", "b");
        "#;
        let d_clean = compute_file_assertion_delta("t.rs", non_taut, non_taut, &[]);
        assert!(
            d_clean.blocked_hits.is_empty(),
            "unexpected: {:?}",
            d_clean.blocked_hits
        );

        for bad in [
            r#"assert_eq!(parse("a"), parse("a"));"#,
            r#"assert_eq!("a", "a");"#,
            r#"assert_eq![x, x];"#,
            r#"assert! (true);"#,
            r#"debug_assert!(true);"#,
            r#"assert_ne![false, true];"#,
        ] {
            let d = compute_file_assertion_delta("t.rs", "assert!(ok);", bad, &[]);
            assert!(
                !d.blocked_hits.is_empty(),
                "expected tautology hit for: {bad}"
            );
        }
    }

    #[test]
    fn scan_disallowed_method_allows_catches_inner_expect_and_traversal_paths() {
        let inner = "#![allow(clippy::disallowed_methods)]\npub fn f() {}\n";
        assert_eq!(
            scan_disallowed_method_allows("crates/foo/src/lib.rs", inner).len(),
            1
        );

        let outer_exp = "#[expect(clippy::disallowed_methods)]\npub fn f() {}\n";
        assert_eq!(
            scan_disallowed_method_allows("crates/foo/src/lib.rs", outer_exp).len(),
            1
        );

        let inner_exp = "#![expect(clippy::disallowed_methods)]\npub fn f() {}\n";
        assert_eq!(
            scan_disallowed_method_allows("crates/foo/src/lib.rs", inner_exp).len(),
            1
        );

        // Traversal path containing `tests` must NOT be exempted.
        assert_eq!(
            scan_disallowed_method_allows("crates/foo/tests/../src/lib.rs", inner).len(),
            1
        );

        // Inner allow inside #[cfg(test)] mod is permitted.
        let cfg_test = "#[cfg(test)]\nmod tests {\n  #![allow(clippy::disallowed_methods)]\n}\n";
        assert!(scan_disallowed_method_allows("crates/foo/src/lib.rs", cfg_test).is_empty());
    }
}

#[cfg(test)]
mod lanes_hardening_tests {
    use super::*;

    fn test_report(seed: u8) -> VerifyReport {
        let sha384 = Sha384Digest([seed; 48]);
        let key = CacheKey {
            tree_sha384: sha384,
            tool_id: "srx-test".to_owned(),
            tool_version: "1.0.0".to_owned(),
            rule_pack_sha256: [seed; 32],
            lane_config_sha256: [seed.wrapping_add(1); 32],
        };
        let env = VerificationEnvelope {
            schema_version: ProtoVersion::CURRENT,
            envelope_id: [seed; 16],
            change_id: ChangeId([seed; 16]),
            tree_oid: Oid {
                algo: RepoHashAlgo::Sha256,
                bytes: [seed; 32],
            },
            pre_tree_sha384: sha384,
            post_tree_sha384: sha384,
            bucket: Bucket::Deterministic,
            tier: EvidenceTier::DynamicTest,
            status: VerificationStatus::Verified,
            verdict: Verdict::Pass,
            verifier_id: "srx-test".to_owned(),
            tool_version: "1.0.0".to_owned(),
            eval_utc: "2026-01-01T00:00:00Z".to_owned(),
            duration_ms: 1,
            evidence_digest: ContentDigest([seed; 32]),
            read_only_verified: true,
            summary: "ok".to_owned(),
        };
        VerifyReport {
            envelope: env,
            lane: VerifyLane::Lane0,
            assurance_rank: AssuranceRank::ScopedExecutedClean,
            disposition: Disposition::ShipEligible,
            attribution: FailureAttribution::NotApplicable,
            cache_key: key,
            recorded_ns: 100,
            replay_tokens: Vec::new(),
            findings: Vec::new(),
            metadata: BTreeMap::new(),
        }
    }

    #[test]
    fn open_read_only_supports_get_and_rejects_tampered_rows() -> Result<(), VerifyError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-verify-lanes-ro-{}-{nanos}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("verify.db");

        let report = test_report(7);
        let rw = SqliteVerifyCache::open(&db)?;
        assert!(rw.insert(&report, 100)?);
        drop(rw);

        let ro = SqliteVerifyCache::open_read_only(&db)?;
        let fetched = ro.get(&report.cache_key, 999)?;
        assert_eq!(
            fetched.as_ref().map(|r| r.cache_key.clone()),
            Some(report.cache_key.clone())
        );
        assert_eq!(ro.stats()?.newest_hit_ns, Some(100));
        drop(ro);

        // Tamper stored row with a different cache_key report and ensure get() fails closed.
        let other = test_report(9);
        let other_json =
            serde_json::to_string(&other).map_err(|e| VerifyError::InvalidInput(e.to_string()))?;
        let conn = Connection::open(&db).map_err(|e| VerifyError::Io(e.to_string()))?;
        conn.execute(
            "UPDATE verify_cache SET envelope_json = ?1 WHERE cache_key_sha256 = ?2",
            params![other_json, report.cache_key.digest_sha256().as_slice()],
        )
        .map_err(|e| VerifyError::Io(e.to_string()))?;
        drop(conn);

        let ro2 = SqliteVerifyCache::open_read_only(&db)?;
        assert!(matches!(
            ro2.get(&report.cache_key, 1000),
            Err(VerifyError::InvalidInput(_))
        ));
        drop(ro2);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn anticheat_scans_all_markers_after_skip_and_second_assert_eq_tautology() {
        let src = "test.skip('x'); #[ignore] sys.exit(0)\nassert_eq!(a, b); assert_eq!(42, 42);\nassert!( true );\nassert_ne!( false , true );\n";
        let hits = scan_blocked_patterns(src, &[]);
        assert!(hits.iter().any(|h| h == ".skip("));
        assert!(!hits.iter().any(|h| h == ".skip"));
        assert!(hits.iter().any(|h| h == "#[ignore]"));
        assert!(hits.iter().any(|h| h == "sys.exit(0)"));
        assert!(hits.iter().any(|h| h == "assert_eq!(x, x)"));
        assert!(hits.iter().any(|h| h == "assert!(true)"));
        assert!(hits.iter().any(|h| h == "assert_ne!(bool, !bool)"));
    }
}
