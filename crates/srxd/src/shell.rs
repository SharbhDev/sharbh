//! Wave 3 default-shell drawer RPC handlers (`0x00C2..=0x00C5`, `0x00CA..=0x00CD`).
//!
//! Honors `ADR-0001`: `v0.1.0` ships zero embedded WebViews and performs zero DNS resolution in `srxd`.
//! All file and media operations enforce confined roots, `O_NOFOLLOW` regular-file opens,
//! sensitive-path denial, and `MAX_SHELL_RPC_INLINE_BYTES` (`64 KiB`) inline bounds.

use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{
    BgTaskRollupEntry, BgTaskRollupKind, BgTasksSummaryReq, BgTasksSummaryResp,
    MAX_BG_TASK_ROLLUP_ENTRIES, MAX_INLINE_MEDIA_BYTES, MAX_SHELL_RPC_INLINE_BYTES,
    MediaStatRangeReq, MediaStatRangeResp, OrchTaskStatus, WebviewHealthResp, WebviewHealthState,
    WebviewRestartReq, WebviewRestartResp, WorkspaceFileEntry, WorkspaceFileListReq,
    WorkspaceFileListResp, WorkspaceFileReadReq, WorkspaceFileReadResp, WorktreeDiffFileReq,
    WorktreeDiffFileResp, WorktreeDiffFileSummary, WorktreeDiffHunk, WorktreeDiffReq,
    WorktreeDiffSummaryReq, WorktreeDiffSummaryResp,
};
use srx_sys::{ConfinedDir, NativeFs};

use crate::{DaemonError, DaemonRuntime};

const MAX_FILE_LIST_LIMIT: u16 = 256;
const MAX_DIFF_SUMMARY_FILES: usize = 256;
const MAX_DIFF_HUNKS_PER_FILE: usize = 128;

fn is_bidi_or_control(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
        )
}

fn is_sensitive_segment(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    lower == ".env"
        || lower.starts_with(".env.")
        || matches!(
            lower.as_str(),
            ".ssh" | ".aws" | ".gnupg" | ".git" | "id_rsa" | "id_ed25519" | "id_ecdsa"
        )
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
}

fn validate_safe_rel_path(raw: &str, allow_empty: bool) -> Result<String, DaemonError> {
    if raw.is_empty() {
        return if allow_empty {
            Ok(String::new())
        } else {
            Err(DaemonError::BadRequest(
                "relative path cannot be empty".to_owned(),
            ))
        };
    }
    if raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(DaemonError::BadRequest(
            "relative path contains forbidden prefix or separator".to_owned(),
        ));
    }
    if raw.chars().any(is_bidi_or_control) {
        return Err(DaemonError::BadRequest(
            "relative path contains control or BiDi characters".to_owned(),
        ));
    }
    let mut parts = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    DaemonError::BadRequest("path segment is not UTF-8".to_owned())
                })?;
                if is_sensitive_segment(s) {
                    return Err(DaemonError::BadRequest(format!(
                        "access to sensitive path segment denied: {s}"
                    )));
                }
                parts.push(s);
            }
            Component::CurDir => {
                return Err(DaemonError::BadRequest(
                    "relative path cannot contain '.' segments".to_owned(),
                ));
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DaemonError::BadRequest(
                    "relative path escapes confined worktree".to_owned(),
                ));
            }
        }
    }
    Ok(parts.join("/"))
}

fn classify_media_mime(rel_path: &str, magic: &[u8]) -> (&'static str, bool) {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".svg") || lower.ends_with(".svgz") {
        // Untrusted SVGs never render inline as rasters in `v0.1.0`.
        return ("image/svg+xml", false);
    }
    if magic.len() >= 8 && &magic[..8] == b"\x89PNG\r\n\x1a\n" {
        return ("image/png", true);
    }
    if magic.len() >= 3 && &magic[..3] == b"\xFF\xD8\xFF" {
        return ("image/jpeg", true);
    }
    if magic.len() >= 12 && &magic[..4] == b"RIFF" && &magic[8..12] == b"WEBP" {
        return ("image/webp", true);
    }
    if magic.len() >= 4 && &magic[..4] == b"%PDF" {
        return ("application/pdf", false);
    }
    if lower.ends_with(".mp3") {
        return ("audio/mpeg", false);
    }
    if lower.ends_with(".wav") {
        return ("audio/wav", false);
    }
    if lower.ends_with(".mp4") || lower.ends_with(".m4v") {
        return ("video/mp4", false);
    }
    if lower.ends_with(".webm") {
        return ("video/webm", false);
    }
    ("application/octet-stream", false)
}

#[derive(Default)]
struct ParsedFileDiff {
    rel_path: String,
    added_lines: u32,
    removed_lines: u32,
    binary: bool,
    hunks: Vec<WorktreeDiffHunk>,
}

fn parse_hunk_header(line: &str) -> (u32, u32, u32, u32) {
    let body = line
        .strip_prefix("@@ ")
        .and_then(|s| s.split(" @@").next())
        .unwrap_or("");
    let mut old_start = 0u32;
    let mut old_lines = 1u32;
    let mut new_start = 0u32;
    let mut new_lines = 1u32;
    for part in body.split_whitespace() {
        if let Some(old_spec) = part.strip_prefix('-') {
            let mut it = old_spec.split(',');
            old_start = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            old_lines = it.next().and_then(|v| v.parse().ok()).unwrap_or(1);
        } else if let Some(new_spec) = part.strip_prefix('+') {
            let mut it = new_spec.split(',');
            new_start = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            new_lines = it.next().and_then(|v| v.parse().ok()).unwrap_or(1);
        }
    }
    (old_start, old_lines, new_start, new_lines)
}

fn finalize_hunk(current_file: &mut ParsedFileDiff, header: &str, lines: &mut Vec<String>) {
    if header.is_empty() {
        return;
    }
    let (old_start, old_lines, new_start, new_lines) = parse_hunk_header(header);
    let mut patch = String::new();
    patch.push_str(header);
    for l in lines.drain(..) {
        patch.push('\n');
        patch.push_str(&l);
    }
    let hunk_hash = blake3::hash(patch.as_bytes()).to_hex().to_string();
    current_file.hunks.push(WorktreeDiffHunk {
        hunk_hash,
        old_start,
        old_lines,
        new_start,
        new_lines,
        unified_patch: patch,
    });
}

fn parse_unified_diff(diff_utf8: &str) -> Vec<ParsedFileDiff> {
    let mut files: Vec<ParsedFileDiff> = Vec::new();
    let mut current: Option<ParsedFileDiff> = None;
    let mut hunk_header = String::new();
    let mut hunk_lines: Vec<String> = Vec::new();

    for line in diff_utf8.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(mut prev) = current.take() {
                finalize_hunk(&mut prev, &hunk_header, &mut hunk_lines);
                hunk_header.clear();
                files.push(prev);
            }
            let rel_path = rest
                .split_whitespace()
                .nth(1)
                .map(|p| p.strip_prefix("b/").unwrap_or(p))
                .unwrap_or("")
                .to_owned();
            current = Some(ParsedFileDiff {
                rel_path,
                ..ParsedFileDiff::default()
            });
            continue;
        }
        let Some(file) = current.as_mut() else {
            continue;
        };
        if line.starts_with("Binary files ") || line.starts_with("GIT binary patch") {
            file.binary = true;
            continue;
        }
        if line.starts_with("@@ ") {
            finalize_hunk(file, &hunk_header, &mut hunk_lines);
            hunk_header.clear();
            hunk_header.push_str(line);
            continue;
        }
        if !hunk_header.is_empty() {
            if line.starts_with('+') {
                file.added_lines = file.added_lines.saturating_add(1);
            } else if line.starts_with('-') {
                file.removed_lines = file.removed_lines.saturating_add(1);
            }
            hunk_lines.push(line.to_owned());
        }
    }
    if let Some(mut last) = current.take() {
        finalize_hunk(&mut last, &hunk_header, &mut hunk_lines);
        files.push(last);
    }
    files
}

fn trim_utf8_boundary(bytes: &[u8]) -> Result<String, DaemonError> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Ok(s.to_owned()),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if err.error_len().is_none() && valid_up_to > 0 {
                // Multi-byte UTF-8 sequence split cleanly at page cap boundary.
                Ok(String::from_utf8_lossy(&bytes[..valid_up_to]).into_owned())
            } else {
                Err(DaemonError::BadRequest(
                    "binary or invalid UTF-8 file".to_owned(),
                ))
            }
        }
    }
}

impl DaemonRuntime {
    fn resolve_shell_worktree_root(&self, worktree_id: &str) -> Result<PathBuf, DaemonError> {
        let trimmed = worktree_id.trim();
        if trimmed.is_empty() || trimmed == "default" {
            return Ok(self.config.workspace_root.clone());
        }
        let worktrees = self.orch.worktree_list()?;
        let found = worktrees
            .into_iter()
            .find(|w| w.id == trimmed || w.slug == trimmed)
            .ok_or_else(|| DaemonError::BadRequest(format!("unknown worktree_id: {trimmed}")))?;
        Ok(PathBuf::from(found.path))
    }

    /// Confined immediate directory listing for Wave 3 drawers (`CMD_WORKSPACE_FILE_LIST`, `0x00C2`).
    pub fn handle_workspace_file_list(
        &self,
        req: &WorkspaceFileListReq,
    ) -> Result<WorkspaceFileListResp, DaemonError> {
        let root = self.resolve_shell_worktree_root(&req.worktree_id)?;
        let rel_dir = validate_safe_rel_path(&req.rel_dir, true)?;
        let _confined = ConfinedDir::open(&root)
            .map_err(|e| DaemonError::BadRequest(format!("cannot open worktree root: {e}")))?;

        let mut target = root.clone();
        if !rel_dir.is_empty() {
            for seg in rel_dir.split('/') {
                target.push(seg);
                let meta = std::fs::symlink_metadata(&target).map_err(|e| {
                    DaemonError::BadRequest(format!("cannot stat directory '{rel_dir}': {e}"))
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(DaemonError::BadRequest(
                        "refusing symlink or non-directory path".to_owned(),
                    ));
                }
            }
        }

        let mut entries = Vec::new();
        let read_dir = std::fs::read_dir(&target)
            .map_err(|e| DaemonError::BadRequest(format!("cannot list directory: {e}")))?;
        for item in read_dir {
            let Ok(entry) = item else {
                continue;
            };
            let Ok(file_name) = entry.file_name().into_string() else {
                continue;
            };
            if is_sensitive_segment(&file_name) || file_name.chars().any(is_bidi_or_control) {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let Ok(sym_meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if sym_meta.file_type().is_symlink() {
                continue;
            }
            let rel_path = if rel_dir.is_empty() {
                file_name
            } else {
                format!("{rel_dir}/{file_name}")
            };
            entries.push(WorkspaceFileEntry {
                rel_path,
                is_dir: meta.is_dir(),
                size_bytes: if meta.is_file() { meta.len() } else { 0 },
            });
        }
        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        if let Some(cursor) = req.cursor.as_deref() {
            entries.retain(|e| e.rel_path.as_str() > cursor);
        }

        let limit = usize::from(req.limit.clamp(1, MAX_FILE_LIST_LIMIT));
        let truncated = entries.len() > limit;
        if truncated {
            entries.truncate(limit);
        }
        let next_cursor = if truncated {
            entries.last().map(|e| e.rel_path.clone())
        } else {
            None
        };

        Ok(WorkspaceFileListResp {
            entries,
            next_cursor,
            truncated,
        })
    }

    /// Confined paged UTF-8 file read (`CMD_WORKSPACE_FILE_READ`, `0x00C3`).
    pub fn handle_workspace_file_read(
        &self,
        req: &WorkspaceFileReadReq,
    ) -> Result<WorkspaceFileReadResp, DaemonError> {
        let root = self.resolve_shell_worktree_root(&req.worktree_id)?;
        let rel_path = validate_safe_rel_path(&req.rel_path, false)?;
        let confined = ConfinedDir::open(&root)
            .map_err(|e| DaemonError::BadRequest(format!("cannot open worktree root: {e}")))?;
        let mut file = NativeFs
            .open_read_nofollow_under(&confined, &rel_path)
            .map_err(|e| DaemonError::BadRequest(format!("cannot open file '{rel_path}': {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| DaemonError::BadRequest(format!("cannot stat file: {e}")))?;
        if !meta.is_file() {
            return Err(DaemonError::BadRequest(
                "target path is not a regular file".to_owned(),
            ));
        }

        let total_bytes = meta.len();
        let max_bytes = (req.max_bytes as usize).clamp(1, MAX_SHELL_RPC_INLINE_BYTES);
        if req.offset >= total_bytes {
            return Ok(WorkspaceFileReadResp {
                rel_path,
                offset: req.offset,
                total_bytes,
                eof: true,
                content_utf8: String::new(),
            });
        }
        file.seek(SeekFrom::Start(req.offset))
            .map_err(|e| DaemonError::BadRequest(format!("seek failed: {e}")))?;
        let mut buf = Vec::with_capacity(max_bytes.min((total_bytes - req.offset) as usize));
        file.take(max_bytes as u64)
            .read_to_end(&mut buf)
            .map_err(|e| DaemonError::BadRequest(format!("read failed: {e}")))?;
        let raw_utf8 = trim_utf8_boundary(&buf)?;
        let eof = req.offset.saturating_add(raw_utf8.len() as u64) >= total_bytes;
        let (content_utf8, _) = LinearSecretMatcher::new().redact(&raw_utf8);

        Ok(WorkspaceFileReadResp {
            rel_path,
            offset: req.offset,
            total_bytes,
            eof,
            content_utf8,
        })
    }

    /// Lazy per-file diff summary (`CMD_WORKTREE_DIFF_SUMMARY`, `0x00C4`).
    pub fn handle_worktree_diff_summary(
        &self,
        req: &WorktreeDiffSummaryReq,
    ) -> Result<WorktreeDiffSummaryResp, DaemonError> {
        let diff = self.orch.worktree_diff(&WorktreeDiffReq {
            id: req.worktree_id.clone(),
            cached: false,
        })?;
        let mut files = Vec::new();
        let mut truncated = diff.truncated;
        for parsed in parse_unified_diff(&diff.diff_utf8) {
            if files.len() >= MAX_DIFF_SUMMARY_FILES {
                truncated = true;
                break;
            }
            files.push(WorktreeDiffFileSummary {
                rel_path: parsed.rel_path,
                added_lines: parsed.added_lines,
                removed_lines: parsed.removed_lines,
                hunk_count: u16::try_from(parsed.hunks.len()).unwrap_or(u16::MAX),
                binary: parsed.binary,
            });
        }
        Ok(WorktreeDiffSummaryResp {
            worktree_id: diff.worktree_id,
            files,
            truncated,
        })
    }

    /// Per-file diff hunks with canonical BLAKE3 hunk hashes (`CMD_WORKTREE_DIFF_FILE`, `0x00C5`).
    pub fn handle_worktree_diff_file(
        &self,
        req: &WorktreeDiffFileReq,
    ) -> Result<WorktreeDiffFileResp, DaemonError> {
        let rel_path = validate_safe_rel_path(&req.rel_path, false)?;
        let diff = self.orch.worktree_diff(&WorktreeDiffReq {
            id: req.worktree_id.clone(),
            cached: false,
        })?;
        let mut hunks = Vec::new();
        let mut truncated = diff.truncated;
        let mut total_bytes = 0usize;
        if let Some(parsed) = parse_unified_diff(&diff.diff_utf8)
            .into_iter()
            .find(|f| f.rel_path == rel_path)
        {
            for hunk in parsed.hunks {
                if hunks.len() >= MAX_DIFF_HUNKS_PER_FILE
                    || total_bytes.saturating_add(hunk.unified_patch.len())
                        > MAX_SHELL_RPC_INLINE_BYTES
                {
                    truncated = true;
                    break;
                }
                total_bytes = total_bytes.saturating_add(hunk.unified_patch.len());
                hunks.push(hunk);
            }
        }
        Ok(WorktreeDiffFileResp {
            worktree_id: diff.worktree_id,
            rel_path,
            hunks,
            truncated,
        })
    }

    /// Confined magic-byte media metadata check (`CMD_MEDIA_STAT_RANGE`, `0x00CA`).
    pub fn handle_media_stat_range(
        &self,
        req: &MediaStatRangeReq,
    ) -> Result<MediaStatRangeResp, DaemonError> {
        let root = self.resolve_shell_worktree_root(&req.worktree_id)?;
        let rel_path = validate_safe_rel_path(&req.rel_path, false)?;
        let confined = ConfinedDir::open(&root)
            .map_err(|e| DaemonError::BadRequest(format!("cannot open worktree root: {e}")))?;
        let mut file = NativeFs
            .open_read_nofollow_under(&confined, &rel_path)
            .map_err(|e| DaemonError::BadRequest(format!("cannot open media '{rel_path}': {e}")))?;
        let meta = file
            .metadata()
            .map_err(|e| DaemonError::BadRequest(format!("cannot stat media: {e}")))?;
        if !meta.is_file() {
            return Err(DaemonError::BadRequest(
                "target path is not a regular file".to_owned(),
            ));
        }
        let size_bytes = meta.len();
        let mut magic = [0u8; 16];
        let n = file.read(&mut magic).unwrap_or(0);
        let (mime_type, is_safe_raster) = classify_media_mime(&rel_path, &magic[..n]);
        let inline_preview_allowed = is_safe_raster && size_bytes <= MAX_INLINE_MEDIA_BYTES;
        Ok(MediaStatRangeResp {
            rel_path,
            mime_type: mime_type.to_owned(),
            size_bytes,
            inline_preview_allowed,
            os_handoff_required: !inline_preview_allowed,
            token_id: None,
        })
    }

    /// Unified read-only background-task rollup (`CMD_BG_TASKS_SUMMARY`, `0x00CB`).
    pub fn handle_bg_tasks_summary(
        &self,
        req: &BgTasksSummaryReq,
    ) -> Result<BgTasksSummaryResp, DaemonError> {
        let mut entries = Vec::new();
        let mut active_count = 0u16;
        let mut failed_count = 0u16;

        for run in self.orch.run_list()? {
            let failed = run.status.eq_ignore_ascii_case("failed");
            let active = matches!(run.status.as_str(), "active" | "running");
            if active {
                active_count = active_count.saturating_add(1);
            }
            if failed {
                failed_count = failed_count.saturating_add(1);
            }
            if !req.include_completed && run.status.eq_ignore_ascii_case("completed") {
                continue;
            }
            entries.push(BgTaskRollupEntry {
                id: run.id.clone(),
                kind: BgTaskRollupKind::Run,
                label: run.name,
                state: run.status,
                failed,
            });
            for task in self
                .orch
                .task_list(&srx_proto::TaskListReq { run_id: run.id })?
            {
                let t_failed = matches!(task.status, OrchTaskStatus::Failed);
                let t_active = matches!(
                    task.status,
                    OrchTaskStatus::Pending | OrchTaskStatus::Ready | OrchTaskStatus::Dispatched
                );
                if t_active {
                    active_count = active_count.saturating_add(1);
                }
                if t_failed {
                    failed_count = failed_count.saturating_add(1);
                }
                if !req.include_completed && matches!(task.status, OrchTaskStatus::Completed) {
                    continue;
                }
                entries.push(BgTaskRollupEntry {
                    id: task.id,
                    kind: BgTaskRollupKind::Task,
                    label: task.title,
                    state: format!("{:?}", task.status).to_ascii_lowercase(),
                    failed: t_failed,
                });
            }
        }

        if let Ok(schedules) = self.handle_schedule_list() {
            for sched in schedules {
                if sched.enabled {
                    active_count = active_count.saturating_add(1);
                } else if !req.include_completed {
                    continue;
                }
                entries.push(BgTaskRollupEntry {
                    id: sched.automation_id,
                    kind: BgTaskRollupKind::Schedule,
                    label: sched.cron_expr,
                    state: if sched.enabled { "enabled" } else { "disabled" }.to_owned(),
                    failed: false,
                });
            }
        }

        if let Ok(subagents) = self.handle_subagent_list() {
            for agent in subagents {
                let failed = agent.state.eq_ignore_ascii_case("failed");
                let active = matches!(agent.state.as_str(), "running" | "active" | "working");
                if active {
                    active_count = active_count.saturating_add(1);
                }
                if failed {
                    failed_count = failed_count.saturating_add(1);
                }
                if !req.include_completed
                    && matches!(agent.state.as_str(), "completed" | "stopped" | "killed")
                {
                    continue;
                }
                entries.push(BgTaskRollupEntry {
                    id: agent.conversation_id,
                    kind: BgTaskRollupKind::Subagent,
                    label: agent.role,
                    state: agent.state,
                    failed,
                });
            }
        }

        if let Ok(sessions) = self.pty_mgr.list() {
            for session in sessions {
                let failed = !session.alive && session.exit_code.unwrap_or(0) != 0;
                if session.alive {
                    active_count = active_count.saturating_add(1);
                }
                if failed {
                    failed_count = failed_count.saturating_add(1);
                }
                if !req.include_completed && !session.alive && !failed {
                    continue;
                }
                entries.push(BgTaskRollupEntry {
                    id: session.session_id,
                    kind: BgTaskRollupKind::Process,
                    label: session.program,
                    state: if session.alive { "alive" } else { "exited" }.to_owned(),
                    failed,
                });
            }
        }

        let limit = usize::from(req.limit.clamp(1, MAX_BG_TASK_ROLLUP_ENTRIES as u16));
        let truncated = entries.len() > limit;
        if truncated {
            entries.truncate(limit);
        }

        Ok(BgTasksSummaryResp {
            active_count,
            failed_count,
            entries,
            truncated,
        })
    }

    /// Reports supervised `srx-webview` health and `ADR-0001` posture (`CMD_WEBVIEW_HEALTH`, `0x00CC`).
    pub fn handle_webview_health(&self) -> Result<WebviewHealthResp, DaemonError> {
        let now = std::time::Instant::now();
        let (state, pid, crash_trips, has_live_worker) = match self.webview_sup.lock() {
            Ok(mut sup) => {
                let _ = sup.reap_if_idle(now);
                sup.health_snapshot(now)
            }
            Err(_) => (WebviewHealthState::Dormant, None, 0, false),
        };
        Ok(WebviewHealthResp {
            state,
            pid,
            last_heartbeat_ms: 0,
            crash_trips: u8::try_from(crash_trips).unwrap_or(u8::MAX),
            pss_kib: 0,
            available_in_build: has_live_worker,
        })
    }

    /// Audits `srx-webview` restart and resets its circuit breaker when active/tripped (`CMD_WEBVIEW_RESTART`, `0x00CD`).
    pub fn handle_webview_restart(
        &self,
        req: &WebviewRestartReq,
    ) -> Result<WebviewRestartResp, DaemonError> {
        let (browser_relevant, browser_state) = match self.webview_sup.lock() {
            Ok(mut sup) => {
                let was_relevant = sup.has_child_or_trip();
                if req.reset_circuit_breaker {
                    sup.reset_circuit_breaker();
                }
                if was_relevant {
                    sup.kill_child();
                }
                let (st, _, _, _) = sup.health_snapshot(std::time::Instant::now());
                (was_relevant, st)
            }
            Err(_) => (false, WebviewHealthState::Dormant),
        };
        let media_relevant = match self.media_webview_sup.lock() {
            Ok(mut sup) => {
                let was_relevant = sup.has_child_or_trip();
                if req.reset_circuit_breaker {
                    sup.reset_circuit_breaker();
                }
                if was_relevant {
                    sup.kill_child();
                }
                was_relevant
            }
            Err(_) => false,
        };
        let had_active_or_tripped = browser_relevant || media_relevant;
        let state = browser_state;
        if !had_active_or_tripped {
            self.record_t3_audit(
                "operator",
                "webview_restart_denied_adr0001",
                &serde_json::json!({
                    "reset_circuit_breaker": req.reset_circuit_breaker,
                    "available_in_build": false
                })
                .to_string(),
            );
            return Ok(WebviewRestartResp {
                accepted: false,
                state: WebviewHealthState::Dormant,
            });
        }
        self.record_t3_audit(
            "operator",
            "webview_restart_reset",
            &serde_json::json!({
                "reset_circuit_breaker": req.reset_circuit_breaker,
            })
            .to_string(),
        );
        Ok(WebviewRestartResp {
            accepted: true,
            state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DaemonConfig;
    use srx_proto::{
        CMD_BG_TASKS_SUMMARY, CMD_MEDIA_STAT_RANGE, CMD_WEBVIEW_HEALTH, CMD_WEBVIEW_RESTART,
        CMD_WORKSPACE_FILE_LIST, CMD_WORKSPACE_FILE_READ, CMD_WORKTREE_DIFF_FILE,
        CMD_WORKTREE_DIFF_SUMMARY, CapFlags, RpcEnvelope, SocketPlane,
    };

    fn test_runtime(name: &str) -> (PathBuf, DaemonRuntime) {
        let root = std::env::temp_dir().join(format!(
            "srxd-shell-stage1-{name}-{}-{}",
            std::process::id(),
            uuid::Uuid::now_v7()
        ));
        let state = root.join(".srx-state");
        let _ = std::fs::create_dir_all(&state);
        let cfg = DaemonConfig::zero_config(state, root.clone());
        let rt = DaemonRuntime::open(cfg).unwrap_or_else(|e| panic!("DaemonRuntime::open: {e}"));
        (root, rt)
    }

    #[test]
    fn shell_drawer_v1_advertised_and_worker_plane_denied() {
        assert!(DaemonRuntime::DAEMON_SUPPORTED_CAPS.contains(CapFlags::SHELL_DRAWER_V1));
        let (root, rt) = test_runtime("plane");
        let opcodes = [
            CMD_WORKSPACE_FILE_LIST,
            CMD_WORKSPACE_FILE_READ,
            CMD_WORKTREE_DIFF_SUMMARY,
            CMD_WORKTREE_DIFF_FILE,
            CMD_MEDIA_STAT_RANGE,
            CMD_BG_TASKS_SUMMARY,
            CMD_WEBVIEW_HEALTH,
            CMD_WEBVIEW_RESTART,
        ];
        for op in opcodes {
            let env = RpcEnvelope {
                proto_version: srx_proto::ProtoVersion::CURRENT,
                kind: op,
                body_bytes: b"{}".to_vec(),
                ext_bytes: Vec::new(),
            };
            assert!(matches!(
                rt.handle_rpc(SocketPlane::Worker, &env),
                Err(DaemonError::UnauthorizedPlane(code)) if code == op
            ));
        }
        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn file_list_read_and_media_enforce_confinement_and_magic_bytes() {
        let (root, rt) = test_runtime("files-media");
        let _ = std::fs::create_dir_all(root.join("src"));
        let _ = std::fs::write(root.join("src/main.rs"), "fn main() {}\n");
        let _ = std::fs::write(root.join(".env"), "SECRET=1\n");
        let _ = std::fs::write(root.join("pic.png"), b"\x89PNG\r\n\x1a\n00000000");
        let _ = std::fs::write(root.join("doc.pdf"), b"%PDF-1.7\n");
        let _ = std::fs::write(root.join("vec.svg"), b"<svg></svg>");

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(root.join("src/main.rs"), root.join("link.rs"));
        }

        let listed = rt
            .handle_workspace_file_list(&WorkspaceFileListReq {
                worktree_id: String::new(),
                rel_dir: String::new(),
                limit: 10,
                cursor: None,
            })
            .unwrap_or_else(|e| panic!("list failed: {e}"));
        let names: Vec<&str> = listed.entries.iter().map(|e| e.rel_path.as_str()).collect();
        assert!(!names.contains(&".env"));
        assert!(!names.contains(&"link.rs"));
        assert!(names.contains(&"src"));
        assert!(names.contains(&"pic.png"));

        let read_ok = rt
            .handle_workspace_file_read(&WorkspaceFileReadReq {
                worktree_id: "default".to_owned(),
                rel_path: "src/main.rs".to_owned(),
                offset: 0,
                max_bytes: 1024,
            })
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert_eq!(read_ok.content_utf8, "fn main() {}\n");
        assert!(read_ok.eof);

        let _ = std::fs::write(
            root.join("src/secret.rs"),
            "let tok = \"ghp_1234567890abcdefghijklmnopqrstuvwxyz\";\n",
        );
        let read_secret = rt
            .handle_workspace_file_read(&WorkspaceFileReadReq {
                worktree_id: "default".to_owned(),
                rel_path: "src/secret.rs".to_owned(),
                offset: 0,
                max_bytes: 1024,
            })
            .unwrap_or_else(|e| panic!("secret read failed: {e}"));
        assert!(
            !read_secret.content_utf8.contains("ghp_1234567890"),
            "expected LinearSecretMatcher redaction, got: {}",
            read_secret.content_utf8
        );

        assert!(
            rt.handle_workspace_file_read(&WorkspaceFileReadReq {
                worktree_id: String::new(),
                rel_path: "../escape.txt".to_owned(),
                offset: 0,
                max_bytes: 64,
            })
            .is_err()
        );
        assert!(
            rt.handle_workspace_file_read(&WorkspaceFileReadReq {
                worktree_id: String::new(),
                rel_path: ".env".to_owned(),
                offset: 0,
                max_bytes: 64,
            })
            .is_err()
        );

        let png = rt
            .handle_media_stat_range(&MediaStatRangeReq {
                worktree_id: String::new(),
                rel_path: "pic.png".to_owned(),
            })
            .unwrap_or_else(|e| panic!("png stat: {e}"));
        assert_eq!(png.mime_type, "image/png");
        assert!(png.inline_preview_allowed);
        assert!(!png.os_handoff_required);

        let pdf = rt
            .handle_media_stat_range(&MediaStatRangeReq {
                worktree_id: String::new(),
                rel_path: "doc.pdf".to_owned(),
            })
            .unwrap_or_else(|e| panic!("pdf stat: {e}"));
        assert_eq!(pdf.mime_type, "application/pdf");
        assert!(!pdf.inline_preview_allowed);
        assert!(pdf.os_handoff_required);

        let svg = rt
            .handle_media_stat_range(&MediaStatRangeReq {
                worktree_id: String::new(),
                rel_path: "vec.svg".to_owned(),
            })
            .unwrap_or_else(|e| panic!("svg stat: {e}"));
        assert_eq!(svg.mime_type, "image/svg+xml");
        assert!(!svg.inline_preview_allowed);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_parser_tasks_rollup_and_adr0001_webview_posture() {
        let sample = "diff --git a/src/a.rs b/src/a.rs\n@@ -1,2 +1,3 @@\n fn a() {}\n+let x = 1;\n";
        let parsed = parse_unified_diff(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].rel_path, "src/a.rs");
        assert_eq!(parsed[0].added_lines, 1);
        assert_eq!(parsed[0].removed_lines, 0);
        assert_eq!(parsed[0].hunks.len(), 1);
        assert_eq!(parsed[0].hunks[0].hunk_hash.len(), 64);

        let (root, rt) = test_runtime("health");
        let summary = rt
            .handle_bg_tasks_summary(&BgTasksSummaryReq {
                include_completed: true,
                limit: 32,
            })
            .unwrap_or_else(|e| panic!("summary: {e}"));
        assert!(!summary.truncated);

        let health = rt
            .handle_webview_health()
            .unwrap_or_else(|e| panic!("health: {e}"));
        assert!(!health.available_in_build);
        assert_eq!(health.state, WebviewHealthState::Dormant);

        let restart = rt
            .handle_webview_restart(&WebviewRestartReq {
                reset_circuit_breaker: true,
            })
            .unwrap_or_else(|e| panic!("restart: {e}"));
        assert!(!restart.accepted);
        assert_eq!(restart.state, WebviewHealthState::Dormant);

        drop(rt);
        let _ = std::fs::remove_dir_all(&root);
    }
}
