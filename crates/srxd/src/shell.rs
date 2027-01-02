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
    MediaRenderPreviewReq, MediaRenderPreviewResp, MediaStatRangeReq, MediaStatRangeResp,
    OrchTaskStatus, WebviewHealthResp, WebviewHealthState, WebviewRestartReq, WebviewRestartResp,
    WorkspaceFileEntry, WorkspaceFileListReq, WorkspaceFileListResp, WorkspaceFileReadReq,
    WorkspaceFileReadResp, WorktreeDiffFileReq, WorktreeDiffFileResp, WorktreeDiffFileSummary,
    WorktreeDiffHunk, WorktreeDiffReq, WorktreeDiffSummaryReq, WorktreeDiffSummaryResp,
};
use srx_sys::{ConfinedDir, NativeFs};

use crate::{DaemonError, DaemonRuntime};

const MAX_FILE_LIST_LIMIT: u16 = 256;
const MAX_DIFF_SUMMARY_FILES: usize = 256;
const MAX_DIFF_HUNKS_PER_FILE: usize = 128;

fn is_bidi_or_control(c: char) -> bool {
    srx_proto::is_invisible_or_control(c)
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
    pub(crate) fn resolve_shell_worktree_root(
        &self,
        worktree_id: &str,
    ) -> Result<PathBuf, DaemonError> {
        if worktree_id.chars().any(is_bidi_or_control) {
            return Err(DaemonError::BadRequest(
                "worktree_id contains control or BiDi characters".to_owned(),
            ));
        }
        let trimmed = worktree_id.trim();
        if trimmed.len() > 128
            || trimmed == ".."
            || trimmed.contains(['/', '\\'])
            || trimmed.chars().any(char::is_whitespace)
        {
            return Err(DaemonError::BadRequest("worktree_id is invalid".to_owned()));
        }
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

    /// Rasterizes a confined SVG, raster image, or PDF metadata preview via `srx-webview --mode media` (`CMD_MEDIA_RENDER_PREVIEW`, `0x00D8`).
    pub fn handle_media_render_preview(
        &self,
        req: &MediaRenderPreviewReq,
    ) -> Result<MediaRenderPreviewResp, DaemonError> {
        const MAX_PREVIEW_DIM: u32 = 2048;
        const MAX_SVG_BYTES: u64 = 1024 * 1024;
        const MAX_INLINE_B64_PNG_BYTES: usize = 32 * 1024;

        if req.max_width == 0
            || req.max_height == 0
            || req.max_width > MAX_PREVIEW_DIM
            || req.max_height > MAX_PREVIEW_DIM
        {
            return Err(DaemonError::BadRequest(format!(
                "preview dimensions {}x{} must be in 1..={MAX_PREVIEW_DIM}",
                req.max_width, req.max_height
            )));
        }
        if req.page_index > 4096 {
            return Err(DaemonError::BadRequest(
                "preview page_index must be <= 4096".to_owned(),
            ));
        }
        let root = self.resolve_shell_worktree_root(&req.worktree_id)?;
        let rel_path = validate_safe_rel_path(&req.rel_path, false)?;
        if rel_path.to_ascii_lowercase().ends_with(".svgz") {
            return Err(DaemonError::BadRequest(
                "compressed SVGZ previews are not supported".to_owned(),
            ));
        }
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
        let (mime_type, _is_safe_raster) = classify_media_mime(&rel_path, &magic[..n]);
        let max_bytes = match mime_type {
            "image/svg+xml" => MAX_SVG_BYTES,
            "image/png" | "image/jpeg" | "image/webp" | "application/pdf" => MAX_INLINE_MEDIA_BYTES,
            other => {
                return Err(DaemonError::BadRequest(format!(
                    "media preview rendering unsupported for MIME '{other}'"
                )));
            }
        };
        if size_bytes == 0 || size_bytes > max_bytes {
            return Err(DaemonError::BadRequest(format!(
                "media file size {size_bytes} outside 1..={max_bytes}"
            )));
        }
        file.seek(SeekFrom::Start(0))
            .map_err(|e| DaemonError::Io(format!("rewind media file failed: {e}")))?;
        let mut bytes = Vec::new();
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| DaemonError::Io(format!("read media file failed: {e}")))?;
        if (bytes.len() as u64) > max_bytes {
            return Err(DaemonError::BadRequest(
                "media file grew past allowed cap during read".to_owned(),
            ));
        }

        let ipc = match mime_type {
            "image/svg+xml" => serde_json::json!({
                "op": "RenderSvgPreview",
                "svg_bytes": bytes,
                "max_width": req.max_width,
                "max_height": req.max_height,
            }),
            "image/png" | "image/jpeg" | "image/webp" => serde_json::json!({
                "op": "DecodeRasterPreview",
                "image_bytes": bytes,
            }),
            "application/pdf" => serde_json::json!({
                "op": "RenderPdfPreview",
                "pdf_bytes": bytes,
                "page_index": req.page_index,
                "width": req.max_width,
                "height": req.max_height,
            }),
            _ => unreachable!(),
        };

        let Some((payload, binary_opt)) = self.forward_media_webview_tagged(&ipc)? else {
            return Err(DaemonError::Io(
                "srx-webview media worker is unavailable".to_owned(),
            ));
        };

        let page_count = payload
            .get("page_count")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok());

        if mime_type == "application/pdf" && binary_opt.is_none() {
            let width = payload
                .get("width")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(req.max_width);
            let height = payload
                .get("height")
                .and_then(serde_json::Value::as_u64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(req.max_height);
            return Ok(MediaRenderPreviewResp {
                rel_path,
                format: "pdf".to_owned(),
                width,
                height,
                png_bytes: 0,
                png_base64: None,
                blake3_hex: blake3::hash(&bytes).to_hex().to_string(),
                os_handoff_required: true,
                page_count,
            });
        }

        let Some(png_bytes) = binary_opt else {
            return Err(DaemonError::Io(
                "srx-webview media worker omitted 0x02 binary PNG frame".to_owned(),
            ));
        };
        let format = payload
            .get("format")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("png")
            .to_owned();
        let width = payload
            .get("width")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let height = payload
            .get("height")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(0);
        let png_len = u32::try_from(png_bytes.len())
            .map_err(|_| DaemonError::Io("PNG payload length overflow".to_owned()))?;
        let png_base64 = if png_bytes.len() <= MAX_INLINE_B64_PNG_BYTES {
            Some(encode_base64_std(&png_bytes))
        } else {
            None
        };
        Ok(MediaRenderPreviewResp {
            rel_path,
            format,
            width,
            height,
            png_bytes: png_len,
            png_base64,
            blake3_hex: blake3::hash(&png_bytes).to_hex().to_string(),
            os_handoff_required: false,
            page_count,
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
            pss_kib: pid.and_then(srx_sys::detect_pid_pss_kib).unwrap_or(0),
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

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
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

    #[cfg(unix)]
    #[test]
    fn cmd_media_render_preview_live_tagged_0x01_0x02_svg_and_png_roundtrip()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::FileTypeExt;
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};

        let exe = std::env::current_exe()?;
        let webview_bin = exe
            .ancestors()
            .map(|dir| dir.join("srx-webview"))
            .find(|p| p.is_file())
            .ok_or("missing srx-webview binary near test exe; run `cargo build -p srx-webview --bin srx-webview`")?;

        let short = &uuid::Uuid::now_v7().simple().to_string()[..12];
        let base = PathBuf::from(format!("/tmp/srxd-mrp-{short}"));
        let state_dir = base.join("s");
        let ws_dir = base.join("w");
        std::fs::create_dir_all(&state_dir)?;
        std::fs::create_dir_all(&ws_dir)?;
        std::fs::write(
            ws_dir.join("ok.svg"),
            br##"<svg width="16" height="16"><rect width="16" height="16" fill="#00aa55"/></svg>"##,
        )?;
        std::fs::write(
            ws_dir.join("evil.svg"),
            b"<svg width=\"8\" height=\"8\"><script>alert(1)</script></svg>",
        )?;
        let sock = state_dir.join("srx-webview-media.sock");

        let mut child = Command::new(webview_bin)
            .args([
                "serve",
                "--sock",
                &sock.to_string_lossy(),
                "--mode",
                "media",
                "--egress",
                "airgap",
                "--requests",
                "0",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;

        let mut ready = false;
        for _ in 0..40 {
            if std::fs::symlink_metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
                ready = true;
                break;
            }
            if let Some(status) = child.try_wait()? {
                let _ = std::fs::remove_dir_all(&base);
                return Err(format!("srx-webview media exited early ({status})").into());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_dir_all(&base);
            return Err("timed out waiting for srx-webview-media.sock".into());
        }

        let rt = DaemonRuntime::open(DaemonConfig::zero_config(state_dir, ws_dir))?;
        if let Ok(mut sup) = rt.media_webview_sup.lock() {
            sup.set_child(child, Instant::now());
        }

        // Valid SVG renders via 0x01/0x02 binary PNG framing.
        let ok = rt.handle_media_render_preview(&MediaRenderPreviewReq {
            worktree_id: String::new(),
            rel_path: "ok.svg".to_owned(),
            max_width: 16,
            max_height: 16,
            page_index: 0,
        })?;
        assert_eq!(ok.format, "svg");
        assert_eq!(ok.width, 16);
        assert_eq!(ok.height, 16);
        assert!(ok.png_bytes > 0);
        assert!(ok.png_base64.is_some());
        assert_eq!(ok.blake3_hex.len(), 64);
        assert!(!ok.os_handoff_required);

        // Malicious SVG fails closed.
        assert!(
            rt.handle_media_render_preview(&MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "evil.svg".to_owned(),
                max_width: 16,
                max_height: 16,
                page_index: 0,
            })
            .is_err()
        );

        // Valid PDF renders via hayro into 0x01/0x02 binary PNG framing.
        let mut valid_pdf = Vec::new();
        valid_pdf.extend_from_slice(b"%PDF-1.4\n");
        let mut offs = vec![0usize];
        let stream_body = b"0 0 1 rg 10 10 80 80 re f\n";
        let pdf_objs = [
            "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n".to_owned(),
            "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n".to_owned(),
            "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] /Contents 4 0 R >>\nendobj\n".to_owned(),
            format!(
                "4 0 obj\n<< /Length {} >>\nstream\n{}endstream\nendobj\n",
                stream_body.len(),
                String::from_utf8_lossy(stream_body)
            ),
        ];
        for obj in &pdf_objs {
            offs.push(valid_pdf.len());
            valid_pdf.extend_from_slice(obj.as_bytes());
        }
        let xref_pos = valid_pdf.len();
        valid_pdf
            .extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", offs.len()).as_bytes());
        for &off in &offs[1..] {
            valid_pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        valid_pdf.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n",
                offs.len()
            )
            .as_bytes(),
        );
        std::fs::write(rt.config.workspace_root.join("sample.pdf"), &valid_pdf)?;
        let pdf_ok = rt.handle_media_render_preview(&MediaRenderPreviewReq {
            worktree_id: String::new(),
            rel_path: "sample.pdf".to_owned(),
            max_width: 64,
            max_height: 64,
            page_index: 0,
        })?;
        assert_eq!(pdf_ok.format, "pdf");
        assert!(!pdf_ok.os_handoff_required);
        assert!(pdf_ok.width > 0 && pdf_ok.height > 0);
        assert!(pdf_ok.png_bytes > 0);
        assert!(pdf_ok.png_base64.is_some());
        assert_eq!(pdf_ok.blake3_hex.len(), 64);

        // Traversal fails closed before worker IPC.
        assert!(
            rt.handle_media_render_preview(&MediaRenderPreviewReq {
                worktree_id: String::new(),
                rel_path: "../evil.svg".to_owned(),
                max_width: 16,
                max_height: 16,
                page_index: 0,
            })
            .is_err()
        );

        // Health reports live child PSS > 0 when a child is attached.
        let sleeper = Command::new("sleep").arg("60").spawn()?;
        if let Ok(mut sup) = rt.webview_sup.lock() {
            sup.set_child(sleeper, Instant::now());
        }
        let health = rt.handle_webview_health()?;
        assert!(health.available_in_build);
        assert!(health.pss_kib > 0, "expected live child pss_kib > 0");
        if let Ok(mut sup) = rt.webview_sup.lock() {
            sup.kill_child();
        }
        if let Ok(mut sup) = rt.media_webview_sup.lock() {
            sup.kill_child();
        }
        let _ = std::fs::remove_dir_all(&base);
        Ok(())
    }

    #[test]
    fn adr0034_shell_guard_rejects_fillers_and_tag_chars() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{2028}',
            '\u{3164}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{E0001}',
        ] {
            assert!(
                is_bidi_or_control(ch),
                "shell guard missed U+{:04X}",
                ch as u32
            );
        }
        assert!(!is_bidi_or_control('a'));
    }
}
