//! Durable `srx-kernel.db` debug controller, reversible source markers, orphan reaper,
//! and `collapsed-stacks` profiler CAS (`V-DBG-01`, `V-DBG-02`, `V-DBG-03`, `W-12`).

use crate::disasm::{scrub_debug_secrets, strip_all_escapes_and_controls};
use crate::types::{
    DebugController, DebugError, DebugHypothesis, EngineClock, ProbeRecord, ProfilerCapture,
    SystemDebugClock,
};
use async_trait::async_trait;
use srx_policy::LinearSecretMatcher;
use srx_proto::{ContentDigest, SessionId};
use srx_store::{DebugHypothesisRecord, DebugProbeRecord, KernelStore};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

/// Reversible comment marker prefix written when a target runtime lacks DAP logpoints.
pub const SOURCE_MARKER_PREFIX: &str = "// SRX-DEBUG-PROBE:";
/// Maximum permitted workspace source file size for reversible markers (`4 MiB`).
pub const MAX_SOURCE_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum permitted `collapsed-stacks` profiler payload size (`8 MiB`).
pub const MAX_PROFILER_STACKS_BYTES: usize = 8 * 1024 * 1024;
/// Maximum UTF-8 byte length stored for one source-marker expression comment.
const MAX_MARKER_EXPR_BYTES: usize = 256;
/// Maximum hypotheses accepted per `register_hypotheses` batch.
pub const MAX_HYPOTHESES_PER_BATCH: usize = 256;
const MAX_HYPOTHESIS_ID_BYTES: usize = 128;
const MAX_HYPOTHESIS_SUMMARY_BYTES: usize = 4_096;
const MAX_PROFILER_UNIQUE_FRAMES: usize = 65_536;

fn is_sensitive_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".git" | ".srx" | ".env" | ".ssh" | ".aws" | ".gnupg" | ".netrc" | ".npmrc" | ".pypirc"
    ) || lower.starts_with(".env.")
}

fn session_to_uuid(session: SessionId) -> Uuid {
    Uuid::from_bytes(session.0)
}

fn hypothesis_id_to_uuid(id: &str) -> Uuid {
    if let Ok(parsed) = Uuid::parse_str(id) {
        return parsed;
    }
    let digest = blake3::hash(id.as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    Uuid::from_bytes(bytes)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

pub(crate) fn read_bounded_nofollow_file(
    abs_path: &Path,
    max_bytes: u64,
) -> Result<(String, Option<u32>), DebugError> {
    let pre_meta = fs::symlink_metadata(abs_path)
        .map_err(|e| DebugError::Storage(format!("stat source file failed: {e}")))?;
    if pre_meta.file_type().is_symlink() || !pre_meta.file_type().is_file() {
        return Err(DebugError::WorkspaceEscape(format!(
            "source file must be regular non-symlink file: {}",
            abs_path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(abs_path)
        .map_err(|e| DebugError::Storage(format!("open source file failed: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| DebugError::Storage(format!("stat open source file failed: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(DebugError::WorkspaceEscape(format!(
            "source path must be regular file: {}",
            abs_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.dev() != pre_meta.dev() || meta.ino() != pre_meta.ino() {
            return Err(DebugError::WorkspaceEscape(format!(
                "source file changed during open: {}",
                abs_path.display()
            )));
        }
    }
    if meta.len() > max_bytes {
        return Err(DebugError::Storage(format!(
            "source file exceeds {max_bytes} byte limit"
        )));
    }
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(meta.permissions().mode() & 0o777)
    };
    #[cfg(not(unix))]
    let mode = None;

    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| DebugError::Storage(format!("read source file failed: {e}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(DebugError::Storage(format!(
            "source file grew beyond {max_bytes} byte limit"
        )));
    }
    let content = String::from_utf8(bytes)
        .map_err(|_| DebugError::Storage("source file must be valid UTF-8".to_owned()))?;
    Ok((content, mode))
}

pub(crate) fn atomic_write_nofollow(
    target: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), DebugError> {
    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(DebugError::WorkspaceEscape(format!(
                    "refusing to overwrite symlink or non-file: {}",
                    target.display()
                )));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(DebugError::Storage(format!("stat target failed: {e}"))),
    }
    let Some(parent) = target.parent() else {
        return Err(DebugError::Storage(format!(
            "target missing parent directory: {}",
            target.display()
        )));
    };
    if !parent.as_os_str().is_empty() {
        let parent_meta = fs::symlink_metadata(parent)
            .map_err(|e| DebugError::Storage(format!("stat target parent failed: {e}")))?;
        if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
            return Err(DebugError::WorkspaceEscape(format!(
                "refusing symlink or non-directory parent: {}",
                parent.display()
            )));
        }
    }
    let tmp_path = parent.join(format!(".srx-debug-tmp-{}", Uuid::now_v7()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    let mut tmp = opts
        .open(&tmp_path)
        .map_err(|e| DebugError::Storage(format!("create temp file failed: {e}")))?;
    let tmp_meta = tmp
        .metadata()
        .map_err(|e| DebugError::Storage(format!("stat temp file failed: {e}")))?;
    if !tmp_meta.file_type().is_file() {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Err(DebugError::WorkspaceEscape(format!(
            "temp file is not regular: {}",
            tmp_path.display()
        )));
    }
    if let Err(e) = tmp.write_all(bytes).and_then(|()| tmp.sync_all()) {
        drop(tmp);
        let _ = fs::remove_file(&tmp_path);
        return Err(DebugError::Storage(format!("write temp file failed: {e}")));
    }
    drop(tmp);
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(DebugError::Storage(format!("atomic rename failed: {e}")));
    }
    Ok(())
}

/// Durable [`DebugController`] backed by `srx-kernel.db` (`user_version = 4`).
pub struct StoredDebugController {
    store: Arc<KernelStore>,
    workspace_root: PathBuf,
    cas_dir: PathBuf,
    matcher: LinearSecretMatcher,
    clock: Arc<dyn EngineClock>,
}

impl StoredDebugController {
    /// Creates a durable debug controller confined to `workspace_root` and `cas_dir`.
    pub fn new(
        store: Arc<KernelStore>,
        workspace_root: PathBuf,
        cas_dir: PathBuf,
    ) -> Result<Self, DebugError> {
        let ws_meta = fs::symlink_metadata(&workspace_root).map_err(|e| {
            DebugError::WorkspaceEscape(format!(
                "workspace root invalid {}: {e}",
                workspace_root.display()
            ))
        })?;
        if ws_meta.file_type().is_symlink() || !ws_meta.file_type().is_dir() {
            return Err(DebugError::WorkspaceEscape(format!(
                "workspace root must be a non-symlink directory: {}",
                workspace_root.display()
            )));
        }
        let canon_ws = fs::canonicalize(&workspace_root).map_err(|e| {
            DebugError::WorkspaceEscape(format!(
                "workspace root invalid {}: {e}",
                workspace_root.display()
            ))
        })?;
        match fs::symlink_metadata(&cas_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(DebugError::ProfilerError(format!(
                        "cas_dir must be a non-symlink directory: {}",
                        cas_dir.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(&cas_dir).map_err(|err| {
                    DebugError::ProfilerError(format!(
                        "create cas_dir {} failed: {err}",
                        cas_dir.display()
                    ))
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cas_dir, fs::Permissions::from_mode(0o700));
                }
            }
            Err(e) => {
                return Err(DebugError::ProfilerError(format!(
                    "stat cas_dir {} failed: {e}",
                    cas_dir.display()
                )));
            }
        }
        let cas_meta = fs::symlink_metadata(&cas_dir).map_err(|e| {
            DebugError::ProfilerError(format!("stat cas_dir {} failed: {e}", cas_dir.display()))
        })?;
        if cas_meta.file_type().is_symlink() || !cas_meta.file_type().is_dir() {
            return Err(DebugError::ProfilerError(format!(
                "cas_dir must be a non-symlink directory: {}",
                cas_dir.display()
            )));
        }
        let canon_cas = fs::canonicalize(&cas_dir).map_err(|e| {
            DebugError::ProfilerError(format!(
                "canonicalize cas_dir {} failed: {e}",
                cas_dir.display()
            ))
        })?;
        Ok(Self {
            store,
            workspace_root: canon_ws,
            cas_dir: canon_cas,
            matcher: LinearSecretMatcher::new(),
            clock: Arc::new(SystemDebugClock),
        })
    }

    /// Overrides the clock used for persisted hypothesis and probe timestamps.
    pub fn with_clock(mut self, clock: Arc<dyn EngineClock>) -> Self {
        self.clock = clock;
        self
    }

    /// Confines a workspace-relative path, rejecting traversal and symlink escapes.
    pub fn confine_workspace_file(&self, rel_path: &str) -> Result<PathBuf, DebugError> {
        if rel_path.is_empty()
            || rel_path.contains('\0')
            || rel_path.contains('\\')
            || rel_path.contains(':')
            || rel_path.starts_with('/')
            || rel_path
                .chars()
                .any(|c| c.is_control() || crate::disasm::is_invisible_format(c))
        {
            return Err(DebugError::WorkspaceEscape(format!(
                "invalid workspace-relative path: {rel_path}"
            )));
        }
        let path = Path::new(rel_path);
        let mut current = self.workspace_root.clone();
        for comp in path.components() {
            match comp {
                Component::Normal(seg) => {
                    let seg_str = seg.to_string_lossy();
                    if seg_str.ends_with('.')
                        || seg_str.ends_with(' ')
                        || is_sensitive_segment(&seg_str)
                    {
                        return Err(DebugError::WorkspaceEscape(format!(
                            "sensitive or invalid workspace segment rejected: {rel_path}"
                        )));
                    }
                    current.push(seg);
                    let meta = fs::symlink_metadata(&current).map_err(|e| {
                        DebugError::WorkspaceEscape(format!(
                            "missing or unreadable path {}: {e}",
                            current.display()
                        ))
                    })?;
                    if meta.file_type().is_symlink() {
                        return Err(DebugError::WorkspaceEscape(format!(
                            "symlink rejected inside workspace: {}",
                            current.display()
                        )));
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(DebugError::WorkspaceEscape(format!(
                        "path escapes workspace root: {rel_path}"
                    )));
                }
            }
        }
        let meta = fs::symlink_metadata(&current)
            .map_err(|e| DebugError::WorkspaceEscape(format!("stat file failed: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(DebugError::WorkspaceEscape(format!(
                "target is not a regular file: {rel_path}"
            )));
        }
        let canon = fs::canonicalize(&current)
            .map_err(|e| DebugError::WorkspaceEscape(format!("canonicalize failed: {e}")))?;
        if !canon.starts_with(&self.workspace_root) {
            return Err(DebugError::WorkspaceEscape(format!(
                "canonical path escapes workspace root: {rel_path}"
            )));
        }
        Ok(canon)
    }

    pub fn list_hypotheses(
        &self,
        session: SessionId,
    ) -> Result<Vec<DebugHypothesisRecord>, DebugError> {
        self.store
            .list_debug_hypotheses(session_to_uuid(session))
            .map_err(|e| DebugError::Storage(e.to_string()))
    }

    pub fn list_probes(&self, session: SessionId) -> Result<Vec<DebugProbeRecord>, DebugError> {
        self.store
            .list_debug_probes(session_to_uuid(session))
            .map_err(|e| DebugError::Storage(e.to_string()))
    }

    /// Persists a scrubbed `collapsed-stacks` profiler capture in CAS (`V-DBG-03`, `W-12`).
    pub fn capture_collapsed_stacks_profile(
        &self,
        collapsed_stacks: &str,
        duration_ms: u64,
        alloc_delta_bytes: i64,
        captured_ns: i64,
    ) -> Result<ProfilerCapture, DebugError> {
        if collapsed_stacks.len() > MAX_PROFILER_STACKS_BYTES {
            return Err(DebugError::ProfilerError(format!(
                "collapsed-stacks payload exceeds {MAX_PROFILER_STACKS_BYTES} bytes"
            )));
        }
        if collapsed_stacks.trim().is_empty() {
            return Err(DebugError::ProfilerError(
                "collapsed-stacks payload must be non-empty".to_owned(),
            ));
        }
        let (scrubbed, _) = scrub_debug_secrets(&self.matcher, collapsed_stacks);

        // Parse and validate samples BEFORE writing any CAS artifact to disk.
        let mut frame_counts: BTreeMap<String, u64> = BTreeMap::new();
        for line in scrubbed.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((stack, count_str)) = trimmed.rsplit_once(' ')
                && let Ok(count) = count_str.parse::<u64>()
                && let Some(raw_leaf) = stack.rsplit(';').next()
            {
                let leaf = strip_all_escapes_and_controls(raw_leaf);
                if !leaf.is_empty() {
                    if !frame_counts.contains_key(&leaf)
                        && frame_counts.len() >= MAX_PROFILER_UNIQUE_FRAMES
                    {
                        return Err(DebugError::ProfilerError(format!(
                            "collapsed-stacks exceeded {MAX_PROFILER_UNIQUE_FRAMES} unique frames"
                        )));
                    }
                    let entry = frame_counts.entry(leaf).or_insert(0);
                    *entry = entry.saturating_add(count);
                }
            }
        }
        let mut ranked: Vec<(u64, String)> = frame_counts
            .into_iter()
            .map(|(frame, count)| (count, frame))
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        let top_frames: Vec<String> = ranked
            .into_iter()
            .take(10)
            .map(|(count, frame)| format!("{frame} ({count})"))
            .collect();
        if top_frames.is_empty() {
            return Err(DebugError::ProfilerError(
                "collapsed-stacks payload contained no valid stack samples".to_owned(),
            ));
        }

        let digest = blake3::hash(scrubbed.as_bytes());
        let mut capture_bytes = [0u8; 32];
        capture_bytes.copy_from_slice(digest.as_bytes());
        let cas_path = self
            .cas_dir
            .join(format!("{}.collapsed", hex_encode(&capture_bytes)));
        match fs::symlink_metadata(&cas_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(DebugError::ProfilerError(format!(
                        "existing CAS path is symlink or non-file: {}",
                        cas_path.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                atomic_write_nofollow(&cas_path, scrubbed.as_bytes(), 0o600)
                    .map_err(|err| DebugError::ProfilerError(err.to_string()))?;
            }
            Err(e) => {
                return Err(DebugError::ProfilerError(format!(
                    "stat CAS profile failed: {e}"
                )));
            }
        }

        Ok(ProfilerCapture {
            capture_id: ContentDigest(capture_bytes),
            format: ProfilerCapture::COLLAPSED_STACKS.to_owned(),
            duration_ms,
            top_frames,
            alloc_delta_bytes,
            captured_ns,
        })
    }

    fn insert_source_marker(
        &self,
        abs_path: &Path,
        probe_id_hex: &str,
        line_1based: u32,
        scrubbed_expr: &str,
    ) -> Result<[u8; 32], DebugError> {
        let (content, original_mode) = read_bounded_nofollow_file(abs_path, MAX_SOURCE_FILE_BYTES)?;
        let eol = if content.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let had_trailing_nl = content.ends_with('\n');
        let mut lines: Vec<&str> = content.lines().collect();
        let insert_idx = usize::try_from(line_1based.saturating_sub(1))
            .unwrap_or(0)
            .min(lines.len());
        let clean_expr = strip_all_escapes_and_controls(scrubbed_expr);
        let bounded_expr = truncate_utf8(&clean_expr, MAX_MARKER_EXPR_BYTES);
        let marker_line = format!("{SOURCE_MARKER_PREFIX}{probe_id_hex} {bounded_expr}");
        lines.insert(insert_idx, &marker_line);
        let mut updated = lines.join(eol);
        if had_trailing_nl {
            updated.push_str(eol);
        }
        atomic_write_nofollow(abs_path, updated.as_bytes(), original_mode.unwrap_or(0o644))?;
        let hash = blake3::hash(marker_line.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(hash.as_bytes());
        Ok(out)
    }

    fn remove_source_marker(&self, abs_path: &Path, probe_id_hex: &str) -> Result<(), DebugError> {
        let (content, original_mode) = read_bounded_nofollow_file(abs_path, MAX_SOURCE_FILE_BYTES)?;
        let eol = if content.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let needle = format!("{SOURCE_MARKER_PREFIX}{probe_id_hex}");
        let had_trailing_nl = content.ends_with('\n');
        let kept: Vec<&str> = content
            .lines()
            .filter(|line| !line.starts_with(&needle))
            .collect();
        let mut updated = kept.join(eol);
        if had_trailing_nl && !updated.is_empty() {
            updated.push_str(eol);
        }
        atomic_write_nofollow(abs_path, updated.as_bytes(), original_mode.unwrap_or(0o644))?;
        Ok(())
    }
}

#[async_trait]
impl DebugController for StoredDebugController {
    async fn register_hypotheses(
        &self,
        session: SessionId,
        items: Vec<DebugHypothesis>,
    ) -> Result<(), DebugError> {
        if items.len() > MAX_HYPOTHESES_PER_BATCH {
            return Err(DebugError::Storage(format!(
                "hypothesis batch size {} exceeds {MAX_HYPOTHESES_PER_BATCH}",
                items.len()
            )));
        }
        let sid = session_to_uuid(session);
        let now_ns = i64::try_from(self.clock.now_ns()).unwrap_or(i64::MAX);
        for item in items {
            if item.id.trim().is_empty() || item.id.len() > MAX_HYPOTHESIS_ID_BYTES {
                return Err(DebugError::Storage(format!(
                    "hypothesis id must be 1..={MAX_HYPOTHESIS_ID_BYTES} bytes"
                )));
            }
            if item.summary.len() > MAX_HYPOTHESIS_SUMMARY_BYTES {
                return Err(DebugError::Storage(format!(
                    "hypothesis summary exceeds {MAX_HYPOTHESIS_SUMMARY_BYTES} bytes"
                )));
            }
            let clean_summary = strip_all_escapes_and_controls(&item.summary);
            let (scrubbed_summary, _) = scrub_debug_secrets(&self.matcher, &clean_summary);
            let rec = DebugHypothesisRecord {
                hypothesis_id: hypothesis_id_to_uuid(&item.id),
                session_id: sid,
                statement: scrubbed_summary,
                status: item.state.as_db_status().to_owned(),
                updated_ns: now_ns,
            };
            self.store
                .upsert_debug_hypothesis(&rec)
                .map_err(|e| DebugError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    async fn attach_probe(&self, probe: ProbeRecord) -> Result<(), DebugError> {
        if probe.line == 0 {
            return Err(DebugError::Storage("probe line must be >= 1".to_owned()));
        }
        let abs_path = self.confine_workspace_file(&probe.file_id)?;
        let (scrubbed_expr, _) = scrub_debug_secrets(&self.matcher, &probe.expression);
        let probe_hex = hex_encode(&probe.probe_id);
        let marker_digest = if probe.is_source_marker {
            Some(self.insert_source_marker(&abs_path, &probe_hex, probe.line, &scrubbed_expr)?)
        } else {
            None
        };
        let rec = DebugProbeRecord {
            probe_id: Uuid::from_bytes(probe.probe_id),
            session_id: session_to_uuid(probe.session),
            file_id: probe.file_id,
            line_no: probe.line,
            is_source_marker: probe.is_source_marker,
            marker_digest,
            removed: false,
            created_ns: i64::try_from(self.clock.now_ns()).unwrap_or(i64::MAX),
        };
        if let Err(e) = self.store.insert_debug_probe(&rec) {
            if probe.is_source_marker {
                let _ = self.remove_source_marker(&abs_path, &probe_hex);
            }
            return Err(DebugError::Storage(e.to_string()));
        }
        Ok(())
    }

    async fn cleanup_session_probes(&self, session: SessionId) -> Result<u32, DebugError> {
        let probes = self.list_probes(session)?;
        let mut removed_count: u32 = 0;
        for probe in probes {
            if probe.removed {
                continue;
            }
            if probe.is_source_marker {
                let abs_path = self.confine_workspace_file(&probe.file_id)?;
                let probe_hex = hex_encode(probe.probe_id.as_bytes());
                self.remove_source_marker(&abs_path, &probe_hex)?;
            }
            if self
                .store
                .mark_debug_probe_removed(probe.probe_id)
                .map_err(|e| DebugError::Storage(e.to_string()))?
            {
                removed_count = removed_count.saturating_add(1);
            }
        }
        Ok(removed_count)
    }

    async fn verify_zero_active_probes(&self, session: SessionId) -> Result<(), DebugError> {
        let probes = self.list_probes(session)?;
        let active = probes.iter().filter(|p| !p.removed).count();
        if active > 0 {
            return Err(DebugError::ActiveProbesRemain {
                count: u32::try_from(active).unwrap_or(u32::MAX),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_nofollow_writes_regular_and_rejects_symlinks() {
        let dir = std::env::temp_dir().join(format!("srx-debug-atomic-{}", Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("sample.rs");
        if let Err(e) = atomic_write_nofollow(&target, b"fn ok() {}\n", 0o600) {
            panic!("atomic write failed: {e}");
        }
        assert_eq!(
            fs::read(&target).ok().as_deref(),
            Some(&b"fn ok() {}\n"[..])
        );

        #[cfg(unix)]
        {
            let link_file = dir.join("link.rs");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link_file) {
                panic!("symlink file failed: {e}");
            }
            assert!(matches!(
                atomic_write_nofollow(&link_file, b"x", 0o600),
                Err(DebugError::WorkspaceEscape(_))
            ));

            let link_dir = dir.join("link-dir");
            if let Err(e) = std::os::unix::fs::symlink(&dir, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(matches!(
                atomic_write_nofollow(&link_dir.join("out.rs"), b"x", 0o600),
                Err(DebugError::WorkspaceEscape(_))
            ));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
