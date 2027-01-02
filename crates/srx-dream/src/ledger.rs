//! Durable crash-safe JSONL journal and idempotent receipt recovery for `srx-dream`.

use crate::budget::{DreamError, StopReason};
use crate::redact::MAX_CANDIDATE_ID_BYTES;
use serde::{Deserialize, Serialize};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::{Disposition, Sha256Digest, Sha384Digest, TrustRank, Verdict};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

/// Maximum readable size of the durable JSONL ledger (`16 MiB`).
pub const MAX_DREAM_LEDGER_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
use srx_sys::{UNIX_O_NOFOLLOW, UNIX_O_NONBLOCK};

const fn default_source_trust_rank() -> TrustRank {
    TrustRank::UntrustedExternal
}

/// One append-only ledger entry recording round outcome and oracle receipt metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DreamJournalRecord {
    pub round: u32,
    pub candidate_id: String,
    pub tree_sha384: Sha384Digest,
    pub prompt_sha256: Sha256Digest,
    pub disposition: Disposition,
    pub oracle_receipt_id: Option<[u8; 16]>,
    pub oracle_verdict: Option<Verdict>,
    pub stop_reason: Option<StopReason>,
    pub eval_utc: String,
    #[serde(default = "default_source_trust_rank")]
    pub source_trust_rank: TrustRank,
}

impl DreamJournalRecord {
    /// Clamps `source_trust_rank` to `min(prompt_input_ranks)` (`SRX-ASSURE-04`).
    pub fn clamp_trust_rank(&mut self, prompt_input_ranks: &[TrustRank]) -> TrustRank {
        let input_min = TrustRank::propagate_min(prompt_input_ranks);
        self.source_trust_rank = TrustRank::clamp_non_amplifying(self.source_trust_rank, input_min);
        self.source_trust_rank
    }
}

/// Recovered journal summary after loading a possibly crash-truncated JSONL file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DreamRecoveryState {
    pub completed_rounds: u32,
    pub mirrored_receipt_ids: BTreeSet<[u8; 16]>,
    pub last_admitted_candidate: Option<String>,
    pub truncated_tail_discarded: bool,
    pub records: Vec<DreamJournalRecord>,
}

/// Append-only durable JSONL journal rejecting symlinks and secrets (`0o600` on Unix).
pub struct DreamLedger {
    path: PathBuf,
    matcher: LinearSecretMatcher,
}

impl DreamLedger {
    /// Opens or creates a symlink-free JSONL journal file with `0o600` mode on Unix.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, DreamError> {
        let path = path.into();
        validate_ledger_path(&path)?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| DreamError::Ledger(format!("create ledger dir failed: {e}")))?;
            if let Ok(meta) = fs::symlink_metadata(parent)
                && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
            {
                return Err(DreamError::Ledger(format!(
                    "refusing symlink or non-directory ledger parent: {}",
                    parent.display()
                )));
            }
        }
        let file = open_append_private(&path)?;
        drop(file);
        Ok(Self {
            path,
            matcher: LinearSecretMatcher::new(),
        })
    }

    /// Returns the filesystem path of this ledger.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Validates secret hygiene, repairs a truncated trailing crash line, appends one JSON line, and fsyncs.
    pub fn append(&self, record: &DreamJournalRecord) -> Result<(), DreamError> {
        if record.candidate_id.trim().is_empty()
            || record.candidate_id.trim() != record.candidate_id
            || record.candidate_id.len() > MAX_CANDIDATE_ID_BYTES
            || record
                .candidate_id
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(DreamError::Ledger(
                "record candidate_id failed bounds or control-char check".to_owned(),
            ));
        }
        if record.eval_utc.trim().is_empty()
            || record.eval_utc.trim() != record.eval_utc
            || record.eval_utc.len() > 64
            || record
                .eval_utc
                .chars()
                .any(|c| c.is_control() || crate::is_invisible_format(c))
        {
            return Err(DreamError::Ledger(
                "record eval_utc failed bounds or control-char check".to_owned(),
            ));
        }
        let line = serde_json::to_string(record)
            .map_err(|e| DreamError::Ledger(format!("serialize ledger record: {e}")))?;
        let scan_line: String = line
            .chars()
            .filter(|c| !crate::is_invisible_format(*c))
            .collect();
        if matches!(
            self.matcher.scan(line.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) || matches!(
            self.matcher.scan(scan_line.as_bytes()),
            ScrubStatus::SecretFound { .. }
        ) {
            return Err(DreamError::PromptOrSecretLeakDetected(
                "secret detected in serialized dream ledger record".to_owned(),
            ));
        }
        self.repair_truncated_tail_before_append()?;
        let mut file = open_append_private(&self.path)?;
        let current_len = file
            .metadata()
            .map_err(|e| DreamError::Ledger(format!("stat ledger failed: {e}")))?
            .len();
        if current_len
            .saturating_add(line.len() as u64)
            .saturating_add(1)
            > MAX_DREAM_LEDGER_BYTES
        {
            return Err(DreamError::Ledger(format!(
                "appending record would exceed {MAX_DREAM_LEDGER_BYTES} byte ledger limit"
            )));
        }
        let framed = format!("{line}\n");
        file.write_all(framed.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| DreamError::Ledger(format!("append ledger record failed: {e}")))?;
        Ok(())
    }

    /// Parses committed JSONL entries and discards at most one truncated trailing crash line.
    pub fn recover(&self) -> Result<DreamRecoveryState, DreamError> {
        let file = open_read_nofollow(&self.path)?;
        let meta = file
            .metadata()
            .map_err(|e| DreamError::Ledger(format!("stat ledger failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(DreamError::Ledger(format!(
                "refusing non-regular ledger path: {}",
                self.path.display()
            )));
        }
        if meta.len() > MAX_DREAM_LEDGER_BYTES {
            return Err(DreamError::Ledger(format!(
                "ledger exceeds {MAX_DREAM_LEDGER_BYTES} byte limit: {}",
                self.path.display()
            )));
        }
        let mut buf = Vec::new();
        file.take(MAX_DREAM_LEDGER_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| DreamError::Ledger(format!("read ledger failed: {e}")))?;
        if (buf.len() as u64) > MAX_DREAM_LEDGER_BYTES {
            return Err(DreamError::Ledger(format!(
                "ledger grew beyond {MAX_DREAM_LEDGER_BYTES} byte limit: {}",
                self.path.display()
            )));
        }
        // Split on bytes so a crash inside a multi-byte UTF-8 char only tears the last line.
        let lines: Vec<&[u8]> = buf
            .split(|b| *b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .filter(|l| !std::str::from_utf8(l).is_ok_and(|s| s.trim().is_empty()))
            .collect();
        let mut state = DreamRecoveryState::default();

        for (idx, line) in lines.iter().enumerate() {
            match serde_json::from_slice::<DreamJournalRecord>(line) {
                Ok(record) => {
                    if record.round > state.completed_rounds {
                        state.completed_rounds = record.round;
                    }
                    if let Some(id) = record.oracle_receipt_id {
                        state.mirrored_receipt_ids.insert(id);
                    }
                    if record.stop_reason == Some(StopReason::Admitted) {
                        state.last_admitted_candidate = Some(record.candidate_id.clone());
                    }
                    state.records.push(record);
                }
                Err(err) => {
                    if idx + 1 == lines.len() {
                        state.truncated_tail_discarded = true;
                    } else {
                        return Err(DreamError::Ledger(format!(
                            "corrupt non-trailing ledger line {}: {err}",
                            idx + 1
                        )));
                    }
                }
            }
        }
        Ok(state)
    }

    fn repair_truncated_tail_before_append(&self) -> Result<(), DreamError> {
        validate_ledger_path(&self.path)?;
        let pre_meta = match fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(DreamError::Ledger(format!(
                    "stat ledger {} failed: {e}",
                    self.path.display()
                )));
            }
        };
        if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
            return Err(DreamError::Ledger(format!(
                "refusing non-regular ledger path: {}",
                self.path.display()
            )));
        }
        let file = open_read_nofollow(&self.path)?;
        let meta = file
            .metadata()
            .map_err(|e| DreamError::Ledger(format!("stat ledger failed: {e}")))?;
        if meta.len() > MAX_DREAM_LEDGER_BYTES {
            return Err(DreamError::Ledger(format!(
                "ledger exceeds {MAX_DREAM_LEDGER_BYTES} byte limit: {}",
                self.path.display()
            )));
        }
        let mut buf = Vec::new();
        file.take(MAX_DREAM_LEDGER_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| DreamError::Ledger(format!("read ledger failed: {e}")))?;
        if (buf.len() as u64) > MAX_DREAM_LEDGER_BYTES {
            return Err(DreamError::Ledger(format!(
                "ledger grew beyond {MAX_DREAM_LEDGER_BYTES} byte limit: {}",
                self.path.display()
            )));
        }
        if buf.is_empty() {
            return Ok(());
        }

        let mut spans: Vec<(usize, bool, &[u8])> = Vec::new();
        let mut start = 0usize;
        while start < buf.len() {
            let (end, content_end, has_nl) = match buf[start..].iter().position(|b| *b == b'\n') {
                Some(rel) => {
                    let nl = start + rel;
                    (nl + 1, nl, true)
                }
                None => (buf.len(), buf.len(), false),
            };
            let mut slice = &buf[start..content_end];
            if slice.ends_with(b"\r") {
                slice = &slice[..slice.len() - 1];
            }
            if !slice.iter().all(|b| b.is_ascii_whitespace()) {
                spans.push((end, has_nl, slice));
            }
            start = end;
        }

        let mut valid_end = 0usize;
        let mut append_missing_nl = false;
        let mut needs_repair = !buf.ends_with(b"\n");
        for (idx, (end, has_nl, slice)) in spans.iter().enumerate() {
            match serde_json::from_slice::<DreamJournalRecord>(slice) {
                Ok(_) => {
                    valid_end = *end;
                    if !*has_nl {
                        append_missing_nl = true;
                        needs_repair = true;
                    }
                }
                Err(err) => {
                    if idx + 1 == spans.len() {
                        needs_repair = true;
                    } else {
                        return Err(DreamError::Ledger(format!(
                            "corrupt non-trailing ledger line {}: {err}",
                            idx + 1
                        )));
                    }
                }
            }
        }

        if needs_repair {
            use std::io::Seek;
            let mut opts = OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
            }
            let mut write_file = opts.open(&self.path).map_err(|e| {
                DreamError::Ledger(format!(
                    "open ledger {} for tail repair failed: {e}",
                    self.path.display()
                ))
            })?;
            let write_meta = write_file
                .metadata()
                .map_err(|e| DreamError::Ledger(format!("stat ledger failed: {e}")))?;
            if !write_meta.file_type().is_file() {
                return Err(DreamError::Ledger(format!(
                    "refusing non-regular ledger path: {}",
                    self.path.display()
                )));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if write_meta.dev() != meta.dev() || write_meta.ino() != meta.ino() {
                    return Err(DreamError::Ledger(format!(
                        "ledger path {} changed during tail repair",
                        self.path.display()
                    )));
                }
            }
            write_file
                .set_len(valid_end as u64)
                .and_then(|()| {
                    if append_missing_nl {
                        write_file.seek(std::io::SeekFrom::End(0))?;
                        write_file.write_all(b"\n")?;
                    }
                    write_file.sync_all()
                })
                .map_err(|e| DreamError::Ledger(format!("repair truncated tail failed: {e}")))?;
        }
        Ok(())
    }
}

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn validate_ledger_path(path: &Path) -> Result<(), DreamError> {
    if path.as_os_str().is_empty() {
        return Err(DreamError::Ledger("ledger path cannot be empty".to_owned()));
    }
    let lossy = path.to_string_lossy();
    if lossy
        .chars()
        .any(|c| c.is_control() || crate::is_invisible_format(c))
    {
        return Err(DreamError::Ledger(
            "ledger path contains control or bidi characters".to_owned(),
        ));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(DreamError::Ledger(format!(
            "refusing parent traversal in ledger path: {}",
            path.display()
        )));
    }
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(DreamError::Ledger(format!(
                    "refusing symlink in ledger path: {}",
                    ancestor.display()
                )));
            }
            if ancestor == path && !meta.file_type().is_file() {
                return Err(DreamError::Ledger(format!(
                    "refusing non-regular ledger path: {}",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

fn open_read_nofollow(path: &Path) -> Result<std::fs::File, DreamError> {
    validate_ledger_path(path)?;
    let pre_meta = fs::symlink_metadata(path)
        .map_err(|e| DreamError::Ledger(format!("stat ledger {} failed: {e}", path.display())))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(DreamError::Ledger(format!(
            "refusing non-regular ledger path: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| DreamError::Ledger(format!("open ledger {} failed: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| DreamError::Ledger(format!("stat ledger {} failed: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(DreamError::Ledger(format!(
            "refusing non-regular ledger path: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err(DreamError::Ledger(format!(
                "ledger path {} changed during open",
                path.display()
            )));
        }
    }
    Ok(file)
}

fn open_append_private(path: &Path) -> Result<std::fs::File, DreamError> {
    validate_ledger_path(path)?;
    let pre_meta = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(DreamError::Ledger(format!(
                    "refusing non-regular ledger path: {}",
                    path.display()
                )));
            }
            Some(meta)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            return Err(DreamError::Ledger(format!(
                "stat ledger {} failed: {e}",
                path.display()
            )));
        }
    };
    let mut opts = OpenOptions::new();
    opts.create(true).append(true).read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| DreamError::Ledger(format!("open ledger {} failed: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| DreamError::Ledger(format!("stat ledger {} failed: {e}", path.display())))?;
    if !meta.file_type().is_file() {
        return Err(DreamError::Ledger(format!(
            "refusing non-regular ledger path: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if let Some(ref pre) = pre_meta
            && (meta.dev() != pre.dev() || meta.ino() != pre.ino())
        {
            return Err(DreamError::Ledger(format!(
                "ledger path {} changed during open",
                path.display()
            )));
        }
        if (meta.permissions().mode() & 0o077) != 0 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    DreamError::Ledger(format!(
                        "tighten ledger mode {} failed: {e}",
                        path.display()
                    ))
                })?;
        }
    }
    let _ = &pre_meta;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_record(round: u32, cand: &str) -> DreamJournalRecord {
        DreamJournalRecord {
            round,
            candidate_id: cand.to_owned(),
            tree_sha384: Sha384Digest([1u8; 48]),
            prompt_sha256: Sha256Digest([2u8; 32]),
            disposition: Disposition::Hold,
            oracle_receipt_id: None,
            oracle_verdict: None,
            stop_reason: None,
            eval_utc: "2026-12-25T00:00:00Z".to_owned(),
            source_trust_rank: TrustRank::UntrustedExternal,
        }
    }

    #[test]
    fn srx_assure_04_dream_journal_legacy_jsonl_defaults_untrusted_and_clamps()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut legacy_val = serde_json::to_value(sample_record(1, "legacy-1"))?;
        if let Some(obj) = legacy_val.as_object_mut() {
            let _ = obj.remove("source_trust_rank");
        }
        let legacy_json = serde_json::to_string(&legacy_val)?;
        let mut rec: DreamJournalRecord = serde_json::from_str(&legacy_json)?;
        assert_eq!(rec.source_trust_rank, TrustRank::UntrustedExternal);

        rec.source_trust_rank = TrustRank::OperatorSigned;
        assert_eq!(
            rec.clamp_trust_rank(&[TrustRank::VerifiedArtifact, TrustRank::RepoUnverified]),
            TrustRank::RepoUnverified
        );
        assert_eq!(rec.source_trust_rank, TrustRank::RepoUnverified);

        assert_eq!(rec.clamp_trust_rank(&[]), TrustRank::UntrustedExternal);
        assert_eq!(rec.source_trust_rank, TrustRank::UntrustedExternal);
        Ok(())
    }

    #[test]
    fn append_preserves_valid_trailing_record_missing_newline_and_rejects_zwsp_path() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-dream-ledger-unit-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        // ZWSP in ledger path must fail closed.
        assert!(DreamLedger::open(dir.join("led\u{200B}ger.jsonl")).is_err());

        // Seed a complete valid JSON record with NO trailing newline (crash before newline flush).
        let path = dir.join("valid-no-nl.jsonl");
        let ledger = DreamLedger::open(&path).unwrap_or_else(|e| panic!("open: {e}"));
        let first = sample_record(1, "cand-1");
        let raw_no_nl = serde_json::to_string(&first).unwrap_or_else(|e| panic!("ser: {e}"));
        fs::write(&path, raw_no_nl.as_bytes()).unwrap_or_else(|e| panic!("seed: {e}"));

        // Appending a second record must preserve record 1 rather than truncating it.
        let second = sample_record(2, "cand-2");
        ledger
            .append(&second)
            .unwrap_or_else(|e| panic!("append: {e}"));
        let recovered = ledger.recover().unwrap_or_else(|e| panic!("recover: {e}"));
        assert_eq!(recovered.records.len(), 2);
        assert_eq!(recovered.records[0].candidate_id, "cand-1");
        assert_eq!(recovered.records[1].candidate_id, "cand-2");

        // Untrimmed candidate_id and eval_utc must be rejected.
        assert!(ledger.append(&sample_record(3, " padded")).is_err());
        let mut bad_utc = sample_record(3, "cand-3");
        bad_utc.eval_utc = " 2026-12-25T00:00:00Z ".to_owned();
        assert!(ledger.append(&bad_utc).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
