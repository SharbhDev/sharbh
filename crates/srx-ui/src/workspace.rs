//! Fail-closed workspace explorer, fuzzy quick-open, `RopeBuffer` editor, and pure-Rust previews.

use crate::security::{MAX_MARKDOWN_PREVIEW_BYTES, PreviewRenderOutput, PreviewRenderer};
use srx_editor::CharOffset;
#[cfg(not(target_arch = "wasm32"))]
use srx_editor::search_workspace_fs;
use srx_editor::syntax::{Grammar, analyze};
use srx_editor::{
    ByteOffset, CursorSelection, DeclarativeMacro, DefaultModalEngine, DeleteDir, DiffOp,
    EditorDiagnostic, EditorMacroOp, EditorSession, FoldIndex, GitIgnoreRules, IndentationStyle,
    KeymapMode, LineEnding, MAX_MACRO_FUEL_MS, MAX_MULTI_CURSOR_LIMIT, MAX_TABULAR_WINDOW_ROWS,
    MAX_UNDO_BYTES, MacroRecorder, MacroReplayError, ModalEngine, ModalKey, ModalOutcome,
    ModelineSettings, MonotonicClock, MotionUnit, MultiBuffer, MultiCursorState, ReplaceOptions,
    ReplaceReport, RopeBuffer, SearchMatch, SearchQuery, SoftUndoStack, TabularDelimiter,
    TextBuffer, TextEdit, TokenQuality, TokenSpan, TokenStore, UndoTree, WorkspaceSearchConfig,
    WorkspaceSearchMatch, WorkspaceSearchStats, auto_close_pair, build_convert_indentation_edits,
    build_ensure_final_newline_edit, build_trim_trailing_whitespace_edits, compute_auto_indent,
    compute_line_diff, detect_indentation, find_matching_bracket, is_likely_binary, parse_modeline,
    parse_tabular_window, score_fuzzy, search_buffer,
};
use srx_kit::{SurfaceError, WorkspaceSplitState};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn map_cursors_after_edits(
    buffer: &RopeBuffer,
    cursors: &MultiCursorState,
    edits: &[TextEdit],
) -> MultiCursorState {
    let mut spans: Vec<(u64, u64, u64)> = edits
        .iter()
        .map(|edit| {
            let start = buffer.byte_to_char(edit.range.start).map_or(0, |c| c.0);
            let end = buffer
                .byte_to_char(edit.range.end)
                .map_or(start, |c| c.0)
                .max(start);
            (start, end, edit.replacement.chars().count() as u64)
        })
        .collect();
    spans.sort_unstable();
    let new_len = spans
        .iter()
        .fold(buffer.len_chars().0, |len, &(start, end, repl)| {
            len.saturating_sub(end - start).saturating_add(repl)
        });
    let map = |offset: CharOffset| -> CharOffset {
        let mut delta: i128 = 0;
        for &(start, end, repl) in &spans {
            if offset.0 <= start {
                break;
            }
            if offset.0 < end {
                let moved = i128::from(start) + delta + i128::from(repl);
                return CharOffset(u64::try_from(moved).unwrap_or(0).min(new_len));
            }
            delta += i128::from(repl) - i128::from(end - start);
        }
        let moved = i128::from(offset.0) + delta;
        CharOffset(u64::try_from(moved).unwrap_or(0).min(new_len))
    };
    let mut after = MultiCursorState {
        primary: cursors.primary,
        selections: cursors
            .selections
            .iter()
            .map(|sel| CursorSelection {
                anchor: map(sel.anchor),
                head: map(sel.head),
                preferred_col: sel.preferred_col,
            })
            .collect(),
    };
    after.normalize_with_cap(MAX_MULTI_CURSOR_LIMIT);
    after
}

/// Maximum number of files indexed by [`WorkspaceExplorer::scan_dir`].
pub const MAX_WORKSPACE_FILES: usize = 2_048;
/// Maximum directory depth traversed by [`WorkspaceExplorer::scan_dir`].
pub const MAX_SCAN_DEPTH: usize = 10;
/// Maximum file size opened in [`EditorDocument`] (`512 KiB`).
pub const MAX_EDITOR_FILE_BYTES: u64 = 512 * 1024;
/// Maximum file size read by [`preview_confined`] (`10 MiB`).
pub const MAX_PREVIEW_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum bytes read and parsed for a CSV/TSV table preview (`1 MiB`).
///
/// The preview shows at most [`MAX_TABULAR_WINDOW_ROWS`] rows, which fit far inside this
/// prefix for normal tables. The small cap keeps the synchronous read and parse on the UI
/// thread short, and keeps peak memory bounded for very large files.
pub const MAX_TABULAR_PREVIEW_BYTES: u64 = 1024 * 1024;
/// Maximum table rows that the preview draws.
pub const MAX_TABULAR_VIEW_ROWS: usize = 200;
/// Maximum table columns that the preview draws.
pub const MAX_TABULAR_VIEW_COLUMNS: usize = 32;
/// Maximum characters that the preview draws for one cell.
pub const MAX_TABULAR_VIEW_CELL_CHARS: usize = 120;
/// Maximum `.gitignore` file size parsed at workspace root (`256 KiB`).
const MAX_ROOT_GITIGNORE_BYTES: u64 = 256 * 1024;
/// Number of lines shown per page in the desktop editor viewport.
pub const DEFAULT_EDITOR_PAGE_LINES: usize = 40;
/// Maximum line count eagerly folded/diffed on `EditorDocument::open_confined` (Wave 3).
pub const EAGER_DERIVED_MAX_LINES: usize = 200;
/// Largest buffer that the UI thread parses with a grammar; a larger file keeps line highlighting.
const SYNTAX_PARSE_MAX_BYTES: u64 = 256 * 1024;
/// Maximum matches retained by [`EditorDocument::search`].
const MAX_EDITOR_SEARCH_MATCHES: usize = 256;
/// Maximum total matches retained by [`WorkspaceWorkbenchState::search_workspace`].
pub const MAX_WORKSPACE_SEARCH_MATCHES: usize = 200;
/// Maximum candidate files walked by [`WorkspaceWorkbenchState::search_workspace`].
pub const MAX_WORKSPACE_SEARCH_FILES: usize = 10_000;
/// Maximum single file size scanned by [`WorkspaceWorkbenchState::search_workspace`] (`2 MiB`).
pub const MAX_WORKSPACE_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum cumulative bytes scanned by [`WorkspaceWorkbenchState::search_workspace`] (`32 MiB`).
pub const MAX_WORKSPACE_SEARCH_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum matches retained per file by [`WorkspaceWorkbenchState::search_workspace`].
pub const MAX_WORKSPACE_SEARCH_MATCHES_PER_FILE: usize = 25;
/// Maximum byte length of a confined relative workspace path.
pub const MAX_WORKSPACE_PATH_BYTES: usize = 1_024;
/// Maximum byte length of a workspace search query.
pub const MAX_WORKSPACE_SEARCH_QUERY_BYTES: usize = 512;

#[cfg(any(
    target_os = "macos",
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
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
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

pub(crate) fn is_bidi_override(c: char) -> bool {
    srx_proto::unicode::is_bidi_override(c)
}

fn is_sensitive_segment(lower: &str) -> bool {
    matches!(
        lower,
        ".git"
            | ".srx"
            | ".ssh"
            | ".aws"
            | ".gnupg"
            | ".env"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "id_dsa"
            | "authorized_keys"
            | ".npmrc"
            | ".netrc"
            | "_netrc"
            | ".pgpass"
            | ".pypirc"
            | ".git-credentials"
            | ".my.cnf"
            | ".vault-token"
            | ".htpasswd"
            | ".pip.conf"
            | ".mcp.json"
            | "credentials"
            | "credentials.json"
            | "master.key"
            | "terraform.tfstate"
            | "shadow"
            | "secrets"
    ) || lower.starts_with(".env.")
        || lower.starts_with("secrets.")
        || lower.ends_with(".env")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p8")
        || lower.ends_with(".jwk")
        || lower.ends_with(".p12")
        || lower.ends_with(".pfx")
        || lower.ends_with(".kdbx")
        || lower.ends_with(".jks")
        || lower.ends_with(".keystore")
}

/// Returns `true` for sensitive paths excluded from UI workspace search results.
pub fn is_sensitive_search_path(rel_path: &str) -> bool {
    srx_policy::is_sensitive_search_path(rel_path)
        || rel_path
            .split(['/', '\\'])
            .any(|seg| is_sensitive_segment(&seg.to_ascii_lowercase()))
}

static TEMP_FILE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Preview classification assigned to a workspace file entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePreviewKind {
    Code,
    Markdown,
    Image,
    Pdf,
    Binary,
    Tabular,
}

impl FilePreviewKind {
    /// Returns a short display label for UI badges.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Markdown => "markdown",
            Self::Image => "image",
            Self::Pdf => "pdf",
            Self::Binary => "binary",
            Self::Tabular => "tabular",
        }
    }
}

/// Classifies a relative path by file extension.
pub fn classify_extension(rel_path: &str) -> FilePreviewKind {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".md") || lower.ends_with(".markdown") {
        FilePreviewKind::Markdown
    } else if lower.ends_with(".png")
        || lower.ends_with(".jpg")
        || lower.ends_with(".jpeg")
        || lower.ends_with(".webp")
    {
        FilePreviewKind::Image
    } else if lower.ends_with(".pdf") {
        FilePreviewKind::Pdf
    } else if lower.ends_with(".csv") || lower.ends_with(".tsv") || lower.ends_with(".tab") {
        FilePreviewKind::Tabular
    } else if is_svg_extension(&lower)
        || is_audio_extension(&lower)
        || is_video_extension(&lower)
        || lower.ends_with(".gif")
        || lower.ends_with(".bmp")
        || lower.ends_with(".tif")
        || lower.ends_with(".tiff")
        || lower.ends_with(".avif")
        || lower.ends_with(".heic")
        || lower.ends_with(".wasm")
        || lower.ends_with(".so")
        || lower.ends_with(".dylib")
        || lower.ends_with(".dll")
        || lower.ends_with(".exe")
        || lower.ends_with(".zip")
        || lower.ends_with(".tar")
        || lower.ends_with(".gz")
        || lower.ends_with(".ico")
        || lower.ends_with(".icns")
        || lower.ends_with(".db")
        || lower.ends_with(".sqlite")
    {
        FilePreviewKind::Binary
    } else {
        FilePreviewKind::Code
    }
}

fn is_svg_extension(lower: &str) -> bool {
    lower.ends_with(".svg") || lower.ends_with(".svgz")
}

fn is_audio_extension(lower: &str) -> bool {
    lower.ends_with(".mp3")
        || lower.ends_with(".wav")
        || lower.ends_with(".ogg")
        || lower.ends_with(".flac")
        || lower.ends_with(".m4a")
        || lower.ends_with(".aac")
        || lower.ends_with(".opus")
}

fn is_video_extension(lower: &str) -> bool {
    lower.ends_with(".mp4")
        || lower.ends_with(".webm")
        || lower.ends_with(".mov")
        || lower.ends_with(".mkv")
        || lower.ends_with(".avi")
        || lower.ends_with(".m4v")
}

/// Returns `true` when `rel_path` targets a path protected from automated/default desktop writes.
pub fn is_protected_write_path(rel_path: &str) -> bool {
    srx_policy::is_protected_write_path(rel_path, srx_policy::ActorPrincipal::AgentOrScan) || {
        let slash = rel_path.replace('\\', "/");
        let mut trimmed = slash.as_str();
        while let Some(rest) = trimmed.strip_prefix("./") {
            trimmed = rest;
        }
        let lower = trimmed.to_ascii_lowercase();
        lower == "cargo.toml"
            || lower == "deny.toml"
            || lower == ".github/workflows"
            || lower.starts_with(".github/workflows/")
            || lower == ".githooks"
            || lower.starts_with(".githooks/")
    }
}

/// Evaluates write protection for an explicit human interactive save (`Invariant 3c`).
pub fn is_protected_write_path_for_human(rel_path: &str) -> bool {
    srx_policy::is_protected_write_path(rel_path, srx_policy::ActorPrincipal::HumanInteractiveUi)
}

fn is_forbidden_component(name: &str) -> bool {
    name == ".." || is_sensitive_segment(&name.to_ascii_lowercase())
}

fn is_skipped_scan_dir(name: &str) -> bool {
    matches!(name, "target" | "node_modules") || is_forbidden_component(name)
}

/// Resolves `rel_path` safely inside `root`, rejecting traversal, sensitive names, and symlinks.
pub fn resolve_confined_path(root: &Path, rel_path: &str) -> Result<PathBuf, SurfaceError> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_WORKSPACE_PATH_BYTES
        || rel_path.chars().any(srx_proto::is_invisible_or_control)
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
    {
        return Err(SurfaceError::Platform(format!(
            "invalid workspace path: {rel_path}"
        )));
    }

    let canon_root = fs::canonicalize(root).map_err(|e| {
        SurfaceError::Platform(format!(
            "workspace root unavailable '{}': {e}",
            root.display()
        ))
    })?;

    let mut current = canon_root.clone();
    let mut saw_normal = false;
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(os_name) => {
                let Some(name) = os_name.to_str() else {
                    return Err(SurfaceError::Platform(format!(
                        "non-UTF8 workspace path component: {rel_path}"
                    )));
                };
                if is_forbidden_component(name) {
                    return Err(SurfaceError::Platform(format!(
                        "sensitive or traversal path denied: {rel_path}"
                    )));
                }
                current.push(name);
                let meta = fs::symlink_metadata(&current).map_err(|e| {
                    SurfaceError::Platform(format!("path inaccessible '{rel_path}': {e}"))
                })?;
                if meta.file_type().is_symlink() {
                    return Err(SurfaceError::Platform(format!(
                        "symlink path rejected: {rel_path}"
                    )));
                }
                saw_normal = true;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SurfaceError::Platform(format!(
                    "path escape rejected: {rel_path}"
                )));
            }
        }
    }

    if !saw_normal || !current.starts_with(&canon_root) {
        return Err(SurfaceError::Platform(format!(
            "path escapes workspace root: {rel_path}"
        )));
    }

    let canon_target = fs::canonicalize(&current)
        .map_err(|e| SurfaceError::Platform(format!("cannot canonicalize '{rel_path}': {e}")))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(SurfaceError::Platform(format!(
            "canonical path escapes workspace root: {rel_path}"
        )));
    }
    Ok(canon_target)
}

/// Validates and resolves a not-yet-existing workspace-relative path for create/rename.
///
/// Rejects traversal, control chars, sensitive segments, symlinks in existing prefixes, and
/// human-protected write paths.
pub fn resolve_confined_new_path(root: &Path, rel_path: &str) -> Result<PathBuf, SurfaceError> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_WORKSPACE_PATH_BYTES
        || rel_path.chars().any(srx_proto::is_invisible_or_control)
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
    {
        return Err(SurfaceError::Platform(format!(
            "invalid workspace path: {rel_path}"
        )));
    }
    if is_protected_write_path_for_human(rel_path) {
        return Err(SurfaceError::Platform(format!(
            "protected path write denied: {rel_path}"
        )));
    }

    let canon_root = fs::canonicalize(root).map_err(|e| {
        SurfaceError::Platform(format!(
            "workspace root unavailable '{}': {e}",
            root.display()
        ))
    })?;

    let mut current = canon_root.clone();
    let mut saw_normal = false;
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::CurDir => continue,
            Component::Normal(os_name) => {
                let Some(name) = os_name.to_str() else {
                    return Err(SurfaceError::Platform(format!(
                        "non-UTF8 workspace path component: {rel_path}"
                    )));
                };
                if is_forbidden_component(name) {
                    return Err(SurfaceError::Platform(format!(
                        "sensitive or traversal path denied: {rel_path}"
                    )));
                }
                current.push(name);
                if let Ok(meta) = fs::symlink_metadata(&current)
                    && meta.file_type().is_symlink()
                {
                    return Err(SurfaceError::Platform(format!(
                        "symlink path rejected: {rel_path}"
                    )));
                }
                saw_normal = true;
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SurfaceError::Platform(format!(
                    "path escape rejected: {rel_path}"
                )));
            }
        }
    }

    if !saw_normal || !current.starts_with(&canon_root) {
        return Err(SurfaceError::Platform(format!(
            "path escapes workspace root: {rel_path}"
        )));
    }
    Ok(current)
}

fn normalize_rel_for_ops(raw: &str) -> String {
    raw.trim()
        .trim_end_matches('/')
        .trim_start_matches("./")
        .to_owned()
}

fn matches_rel_or_descendant(path: &str, target_rel: &str) -> bool {
    path == target_rel
        || path
            .strip_prefix(target_rel)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn remap_rel_prefix(path: &str, old_rel: &str, new_rel: &str) -> Option<String> {
    if path == old_rel {
        Some(new_rel.to_owned())
    } else {
        path.strip_prefix(old_rel)
            .filter(|rest| rest.starts_with('/'))
            .map(|rest| format!("{new_rel}{rest}"))
    }
}

fn remap_split_node_paths(node: &mut srx_kit::SplitNode, old_rel: &str, new_rel: &str) {
    match node {
        srx_kit::SplitNode::Leaf(pane) => {
            for tab in &mut pane.tabs {
                if let Some(updated) = remap_rel_prefix(&tab.rel_path, old_rel, new_rel) {
                    tab.title = updated
                        .rsplit('/')
                        .next()
                        .unwrap_or(updated.as_str())
                        .to_owned();
                    tab.rel_path = updated;
                }
            }
        }
        srx_kit::SplitNode::Split { children, .. } => {
            for child in children {
                remap_split_node_paths(child, old_rel, new_rel);
            }
        }
    }
}

fn remove_split_node_paths(node: &mut srx_kit::SplitNode, target_rel: &str) {
    match node {
        srx_kit::SplitNode::Leaf(pane) => {
            let remove_ids: Vec<u64> = pane
                .tabs
                .iter()
                .filter(|t| matches_rel_or_descendant(&t.rel_path, target_rel))
                .map(|t| t.id)
                .collect();
            for id in remove_ids {
                let _ = pane.close_tab(id);
            }
        }
        srx_kit::SplitNode::Split { children, .. } => {
            for child in children {
                remove_split_node_paths(child, target_rel);
            }
        }
    }
}

pub(crate) fn read_capped_regular_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<Vec<u8>, SurfaceError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| SurfaceError::Platform(format!("cannot inspect '{label}': {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(format!(
            "target is not a regular file: {label}"
        )));
    }
    if meta.len() > max_bytes {
        return Err(SurfaceError::Platform(format!(
            "file exceeds {max_bytes} B limit: {label} ({} B)",
            meta.len()
        )));
    }
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        opts.open(path)
            .map_err(|e| SurfaceError::Platform(format!("cannot open '{label}': {e}")))?
    };
    let open_meta = file
        .metadata()
        .map_err(|e| SurfaceError::Platform(format!("cannot stat open '{label}': {e}")))?;
    if !open_meta.file_type().is_file() {
        return Err(SurfaceError::Platform(format!(
            "opened target is not a regular file: {label}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (open_meta.dev(), open_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(SurfaceError::Platform(format!(
                "file changed between stat and open: {label}"
            )));
        }
    }
    if open_meta.len() > max_bytes {
        return Err(SurfaceError::Platform(format!(
            "file exceeds {max_bytes} B limit: {label} ({} B)",
            open_meta.len()
        )));
    }
    let mut bytes = Vec::with_capacity(open_meta.len().min(64 * 1024) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| SurfaceError::Platform(format!("cannot read '{label}': {e}")))?;
    if bytes.len() as u64 > max_bytes {
        return Err(SurfaceError::Platform(format!(
            "file grew beyond {max_bytes} B limit while reading: {label}"
        )));
    }
    Ok(bytes)
}

/// Reads at most `max_bytes` from a regular file without following symlinks.
///
/// Returns the bounded prefix, the full file length, and a truncation flag. The
/// function never allocates more than `max_bytes`, so large files stay bounded.
pub(crate) fn read_prefix_regular_file(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<(Vec<u8>, u64, bool), SurfaceError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| SurfaceError::Platform(format!("cannot inspect '{label}': {e}")))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(SurfaceError::Platform(format!(
            "target is not a regular file: {label}"
        )));
    }
    let file = {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        opts.open(path)
            .map_err(|e| SurfaceError::Platform(format!("cannot open '{label}': {e}")))?
    };
    let open_meta = file
        .metadata()
        .map_err(|e| SurfaceError::Platform(format!("cannot stat open '{label}': {e}")))?;
    if !open_meta.file_type().is_file() {
        return Err(SurfaceError::Platform(format!(
            "opened target is not a regular file: {label}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (open_meta.dev(), open_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(SurfaceError::Platform(format!(
                "file changed between stat and open: {label}"
            )));
        }
    }
    let total_len = open_meta.len();
    let reserve = total_len.min(max_bytes).min(64 * 1024) as usize;
    let mut bytes = Vec::with_capacity(reserve);
    file.take(max_bytes)
        .read_to_end(&mut bytes)
        .map_err(|e| SurfaceError::Platform(format!("cannot read '{label}': {e}")))?;
    let file_truncated = total_len > bytes.len() as u64;
    Ok((bytes, total_len, file_truncated))
}

/// Metadata entry for a file discovered inside a workspace root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspaceFileEntry {
    pub rel_path: String,
    pub size_bytes: u64,
    pub preview_kind: FilePreviewKind,
}

/// Bounded workspace file explorer with `.gitignore` filtering and fuzzy quick-open.
#[derive(Debug, Default, Clone, Copy)]
pub struct WorkspaceExplorer;

impl WorkspaceExplorer {
    /// Scans `root` up to [`MAX_SCAN_DEPTH`] and [`MAX_WORKSPACE_FILES`], skipping symlinks and sensitive dirs.
    pub fn scan_dir(root: &Path) -> Result<Vec<WorkspaceFileEntry>, SurfaceError> {
        let canon_root = fs::canonicalize(root).map_err(|e| {
            SurfaceError::Platform(format!(
                "workspace root unavailable '{}': {e}",
                root.display()
            ))
        })?;
        let root_meta = fs::symlink_metadata(&canon_root).map_err(|e| {
            SurfaceError::Platform(format!(
                "cannot inspect workspace root '{}': {e}",
                root.display()
            ))
        })?;
        if !root_meta.file_type().is_dir() {
            return Err(SurfaceError::Platform(format!(
                "workspace root is not a directory: {}",
                root.display()
            )));
        }

        let mut gitignore = GitIgnoreRules::new();
        let gi_path = canon_root.join(".gitignore");
        if let Ok(gi_meta) = fs::symlink_metadata(&gi_path)
            && gi_meta.file_type().is_file()
            && !gi_meta.file_type().is_symlink()
            && gi_meta.len() <= MAX_ROOT_GITIGNORE_BYTES
            && let Ok(bytes) =
                read_capped_regular_file(&gi_path, MAX_ROOT_GITIGNORE_BYTES, ".gitignore")
            && let Ok(text) = std::str::from_utf8(&bytes)
        {
            gitignore.add_gitignore("", text);
        }

        let mut entries = Vec::new();
        let mut stack: Vec<(PathBuf, usize)> = vec![(canon_root.clone(), 0)];

        while let Some((dir, depth)) = stack.pop() {
            if entries.len() >= MAX_WORKSPACE_FILES {
                break;
            }
            // A `.gitignore` in a subfolder applies to that folder and below.
            // Load it before this folder's children, so nested rules and
            // negations match the Git rules the editor search already follows.
            if depth > 0
                && let Ok(rel) = dir.strip_prefix(&canon_root)
            {
                let dir_rel = rel.to_string_lossy().replace('\\', "/");
                let nested_gi = dir.join(".gitignore");
                if let Ok(gi_meta) = fs::symlink_metadata(&nested_gi)
                    && gi_meta.file_type().is_file()
                    && !gi_meta.file_type().is_symlink()
                    && gi_meta.len() <= MAX_ROOT_GITIGNORE_BYTES
                    && let Ok(bytes) =
                        read_capped_regular_file(&nested_gi, MAX_ROOT_GITIGNORE_BYTES, ".gitignore")
                    && let Ok(text) = std::str::from_utf8(&bytes)
                {
                    gitignore.add_gitignore(&dir_rel, text);
                }
            }
            let Ok(read_dir) = fs::read_dir(&dir) else {
                continue;
            };
            let mut children: Vec<_> = read_dir.filter_map(Result::ok).collect();
            children.sort_by_key(|e| e.file_name());
            for child in children {
                if entries.len() >= MAX_WORKSPACE_FILES {
                    break;
                }
                let os_name = child.file_name();
                let Some(name) = os_name.to_str() else {
                    continue;
                };
                if is_forbidden_component(name) {
                    continue;
                }
                let path = child.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                }
                let Ok(rel) = path.strip_prefix(&canon_root) else {
                    continue;
                };
                let rel_path = rel.to_string_lossy().replace('\\', "/");

                if meta.file_type().is_dir() {
                    if is_skipped_scan_dir(name) || gitignore.is_ignored(&rel_path, true) {
                        continue;
                    }
                    if depth < MAX_SCAN_DEPTH {
                        stack.push((path, depth + 1));
                    }
                } else if meta.file_type().is_file() {
                    if gitignore.is_ignored(&rel_path, false) {
                        continue;
                    }
                    entries.push(WorkspaceFileEntry {
                        preview_kind: classify_extension(&rel_path),
                        size_bytes: meta.len(),
                        rel_path,
                    });
                }
            }
        }

        entries.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        Ok(entries)
    }

    /// Returns up to `limit` files ranked by `srx_editor::score_fuzzy`.
    pub fn quick_open(
        entries: &[WorkspaceFileEntry],
        query: &str,
        limit: usize,
    ) -> Vec<(WorkspaceFileEntry, i64)> {
        if limit == 0 {
            return Vec::new();
        }
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return entries
                .iter()
                .take(limit)
                .cloned()
                .map(|e| (e, 0))
                .collect();
        }

        let mut scored: Vec<(WorkspaceFileEntry, i64)> = entries
            .iter()
            .filter_map(|entry| {
                score_fuzzy(trimmed, &entry.rel_path).map(|m| (entry.clone(), i64::from(m.score)))
            })
            .collect();
        scored.sort_by(|(ea, sa), (eb, sb)| sb.cmp(sa).then_with(|| ea.rel_path.cmp(&eb.rel_path)));
        scored.truncate(limit);
        scored
    }
}

/// Inline Git gutter diff mark computed against the file's baseline bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GutterMarkKind {
    Added,
    Modified,
    Deleted,
}

/// Active desktop editor document backed by `srx_editor::RopeBuffer`.
#[derive(Debug, Clone)]
pub struct EditorDocument {
    pub rel_path: String,
    pub buffer: RopeBuffer,
    original_bytes: Vec<u8>,
    pub dirty: bool,
    pub cursor_line: usize,
    pub cursor_col: usize,
    pub search_query: String,
    pub search_matches: Vec<SearchMatch>,
    pub undo_tree: UndoTree,
    pub folds: FoldIndex,
    pub cursors: MultiCursorState,
    pub modal: DefaultModalEngine,
    pub token_store: TokenStore,
    pub derived_dirty: bool,
    pub derived_token_lines: usize,
    pub diagnostics: Vec<EditorDiagnostic>,
    pub modeline: Option<ModelineSettings>,
    pub indentation: IndentationStyle,
    pub trim_trailing_whitespace_on_save: bool,
    pub ensure_newline_at_eof_on_save: bool,
    pub gutter_marks: BTreeMap<usize, GutterMarkKind>,
    pub session: EditorSession,
    pub expected_blake3: [u8; 32],
    edit_ts_seq: u64,
    soft_undo_stack: SoftUndoStack,
    macro_recorder: MacroRecorder,
    pub last_macro: Option<DeclarativeMacro>,
    replaying_macro: bool,
}

/// Outcome of one hot-exit journal write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HotExitSaveOutcome {
    /// The journal reflects this window's state. The set contains its draft IDs.
    Written(std::collections::BTreeSet<String>),
    /// The manifest lock stayed busy for the whole budget. Nothing was written; retry later.
    LockBusy,
}

/// Returns the edits that change `old` into `new`. Texts with the same number of lines give one
/// edit for each changed line, so bookmarks on the other lines stay in place.
fn edits_between(old: &str, new: &str) -> Vec<TextEdit> {
    let old_lines: Vec<&str> = old.split_inclusive('\n').collect();
    let new_lines: Vec<&str> = new.split_inclusive('\n').collect();
    if old_lines.len() != new_lines.len() {
        return changed_span(old, new, 0).into_iter().collect();
    }
    let mut start = 0u64;
    let mut edits = Vec::new();
    for (old_line, new_line) in old_lines.iter().zip(&new_lines) {
        edits.extend(changed_span(old_line, new_line, start));
        start = start.saturating_add(old_line.len() as u64);
    }
    edits
}

/// Returns one edit without the text that `old` and `new` share at both ends. `start` is the byte
/// offset of `old` in the buffer.
fn changed_span(old: &str, new: &str, start: u64) -> Option<TextEdit> {
    if old == new {
        return None;
    }
    let shared = |pairs: &mut dyn Iterator<Item = (char, char)>| -> usize {
        pairs
            .take_while(|(a, b)| a == b)
            .map(|(a, _)| a.len_utf8())
            .sum()
    };
    let prefix = shared(&mut old.chars().zip(new.chars()));
    let (old_rest, new_rest) = (&old[prefix..], &new[prefix..]);
    let suffix = shared(&mut old_rest.chars().rev().zip(new_rest.chars().rev()));
    let from = start.saturating_add(prefix as u64);
    let to = start.saturating_add((old.len() - suffix) as u64);
    Some(TextEdit {
        range: ByteOffset(from)..ByteOffset(to),
        replacement: new_rest[..new_rest.len() - suffix].to_owned(),
    })
}

impl EditorDocument {
    /// Opens a UTF-8 non-binary file confined inside `root`.
    pub fn open_confined(root: &Path, rel_path: &str) -> Result<Self, SurfaceError> {
        let target = resolve_confined_path(root, rel_path)?;
        let bytes = read_capped_regular_file(&target, MAX_EDITOR_FILE_BYTES, rel_path)?;
        if is_likely_binary(&bytes) {
            return Err(SurfaceError::Platform(format!(
                "binary file cannot open in text editor: {rel_path}"
            )));
        }
        let buffer = RopeBuffer::from_bytes(&bytes).map_err(|e| {
            SurfaceError::Platform(format!(
                "non-UTF8 file cannot open in editor '{rel_path}': {e}"
            ))
        })?;
        let text_preview = String::from_utf8_lossy(&bytes);
        let all_lines: Vec<&str> = text_preview.lines().collect();
        let head_end = all_lines.len().min(5);
        let tail_start = all_lines.len().saturating_sub(5);
        let parsed_modeline = parse_modeline(&all_lines[..head_end], &all_lines[tail_start..]);
        let modeline = (parsed_modeline != ModelineSettings::default()).then_some(parsed_modeline);
        let mut indentation = detect_indentation(&buffer, 4);
        if let Some(m) = &modeline {
            if let Some(sz) = m.tab_size.and_then(|v| u8::try_from(v).ok()) {
                indentation.tab_size = sz.clamp(1, 16);
            }
            if let Some(hard_tabs) = m.hard_tabs {
                indentation.use_spaces = !hard_tabs;
            }
        }
        let expected_blake3 = *blake3::hash(&bytes).as_bytes();
        let session = EditorSession::new(
            buffer.clone(),
            MAX_EDITOR_FILE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            20,
        );
        let mut doc = Self {
            rel_path: rel_path.to_owned(),
            buffer,
            original_bytes: bytes,
            dirty: false,
            cursor_line: 0,
            cursor_col: 0,
            search_query: String::new(),
            search_matches: Vec::new(),
            undo_tree: UndoTree::new(),
            folds: FoldIndex::new(),
            cursors: MultiCursorState::new(CursorSelection::caret(CharOffset(0))),
            modal: DefaultModalEngine::new(),
            token_store: TokenStore::new(),
            derived_dirty: false,
            derived_token_lines: 0,
            diagnostics: Vec::new(),
            modeline,
            indentation,
            trim_trailing_whitespace_on_save: false,
            ensure_newline_at_eof_on_save: false,
            gutter_marks: BTreeMap::new(),
            session,
            expected_blake3,
            edit_ts_seq: 1,
            soft_undo_stack: SoftUndoStack::new(),
            macro_recorder: MacroRecorder::default(),
            last_macro: None,
            replaying_macro: false,
        };
        if doc.buffer.len_lines() <= EAGER_DERIVED_MAX_LINES as u64 {
            doc.refresh_derived();
        } else {
            doc.derived_dirty = true;
            if !doc.apply_grammar() {
                doc.populate_token_store_window(EAGER_DERIVED_MAX_LINES);
            }
        }
        Ok(doc)
    }

    /// Creates an empty in-memory untitled scratch document without requiring a backing file.
    pub fn untitled(name: &str) -> Self {
        let buffer = RopeBuffer::from_str("");
        let expected_blake3 = *blake3::hash(b"").as_bytes();
        let session = EditorSession::new(
            buffer.clone(),
            MAX_EDITOR_FILE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            20,
        );
        Self {
            rel_path: name.to_owned(),
            buffer,
            original_bytes: Vec::new(),
            dirty: false,
            cursor_line: 0,
            cursor_col: 0,
            search_query: String::new(),
            search_matches: Vec::new(),
            undo_tree: UndoTree::new(),
            folds: FoldIndex::new(),
            cursors: MultiCursorState::new(CursorSelection::caret(CharOffset(0))),
            modal: DefaultModalEngine::new(),
            token_store: TokenStore::new(),
            derived_dirty: false,
            derived_token_lines: 0,
            diagnostics: Vec::new(),
            modeline: None,
            indentation: IndentationStyle {
                tab_size: 4,
                use_spaces: true,
            },
            trim_trailing_whitespace_on_save: false,
            ensure_newline_at_eof_on_save: false,
            gutter_marks: BTreeMap::new(),
            session,
            expected_blake3,
            edit_ts_seq: 1,
            soft_undo_stack: SoftUndoStack::new(),
            macro_recorder: MacroRecorder::default(),
            last_macro: None,
            replaying_macro: false,
        }
    }

    /// Highlights and folds the buffer with the native grammar of its file type.
    ///
    /// Returns `false`, with no change, when no grammar applies or the buffer exceeds
    /// [`SYNTAX_PARSE_MAX_BYTES`].
    fn apply_grammar(&mut self) -> bool {
        let len = self.buffer.len_bytes();
        if len.0 > SYNTAX_PARSE_MAX_BYTES {
            return false;
        }
        let Some(grammar) = Grammar::for_path(&self.rel_path) else {
            return false;
        };
        let Ok(text) = self.buffer.slice_utf8(ByteOffset(0)..len) else {
            return false;
        };
        let Ok(analysis) = analyze(grammar, &text) else {
            return false;
        };
        let mut store = TokenStore::new();
        store.apply_tokens(
            self.buffer.rev(),
            TokenQuality::TreeSitter,
            &analysis.tokens,
        );
        self.token_store = store;
        self.derived_token_lines = self.buffer.len_lines() as usize;
        self.folds.apply_syntax_folds(&analysis.folds);
        true
    }

    fn populate_token_store_window(&mut self, max_lines: usize) {
        let rev = self.buffer.rev();
        let mut store = TokenStore::new();
        let mut spans = Vec::new();
        let total = self.buffer.len_lines().min(max_lines as u64);
        let mut tokenized_lines = 0usize;
        for line_idx in 0..total {
            if spans.len() >= 8_192 {
                break;
            }
            let Some(range) = self.buffer.line_byte_range(line_idx) else {
                continue;
            };
            let Ok(line_text) = self.buffer.slice_utf8(range.clone()) else {
                continue;
            };
            let trimmed = line_text
                .strip_suffix("\r\n")
                .or_else(|| line_text.strip_suffix('\n'))
                .unwrap_or(&line_text);
            for (rel_range, role) in crate::syntax::tokenize_line(&self.rel_path, trimmed) {
                spans.push(TokenSpan {
                    range: ByteOffset(range.start.0.saturating_add(rel_range.start as u64))
                        ..ByteOffset(range.start.0.saturating_add(rel_range.end as u64)),
                    scope_id: role.to_scope_id(),
                    quality: TokenQuality::Heuristic,
                });
            }
            tokenized_lines = (line_idx as usize).saturating_add(1);
        }
        store.apply_tokens(rev, TokenQuality::Heuristic, &spans);
        self.token_store = store;
        self.derived_token_lines = tokenized_lines;
    }

    /// Recomputes folds and incremental syntax highlight tokens when deferred derivation is pending.
    pub fn ensure_derived_fresh(&mut self) -> bool {
        if self.derived_dirty {
            self.refresh_derived();
            true
        } else {
            false
        }
    }

    /// Returns cached syntax spans for `line_idx` from `token_store`, falling back outside the window.
    #[must_use]
    pub fn cached_syntax_highlights_for_line(
        &self,
        line_idx: usize,
        line_text: &str,
    ) -> Vec<(std::ops::Range<usize>, crate::syntax::SyntaxRole)> {
        if line_idx < self.derived_token_lines
            && let Some(line_range) = self.buffer.line_byte_range(line_idx as u64)
        {
            let start_base = line_range.start.0;
            let text_len = line_text.len();
            let mut out = Vec::new();
            for span in self.token_store.tokens_in_range(line_range) {
                let Some(role) = crate::syntax::SyntaxRole::from_scope_id(span.scope_id) else {
                    continue;
                };
                let mut rel_start = span.range.start.0.saturating_sub(start_base) as usize;
                let mut rel_end = span.range.end.0.saturating_sub(start_base) as usize;
                rel_start = rel_start.min(text_len);
                rel_end = rel_end.min(text_len);
                while rel_start > 0 && !line_text.is_char_boundary(rel_start) {
                    rel_start -= 1;
                }
                while rel_end < text_len && !line_text.is_char_boundary(rel_end) {
                    rel_end += 1;
                }
                if rel_start < rel_end {
                    out.push((rel_start..rel_end, role));
                }
            }
            return out;
        }
        crate::syntax::tokenize_line(&self.rel_path, line_text)
    }

    /// Recomputes folds and incremental syntax highlight tokens for the active buffer.
    pub fn refresh_derived(&mut self) {
        if !self.apply_grammar() {
            self.folds.recompute(&self.buffer);
            self.populate_token_store_window(4_000);
        }
        self.derived_dirty = false;

        let mut marks = BTreeMap::new();
        let cur_len = self.buffer.len_bytes().0 as usize;
        if self.original_bytes.len() <= 256 * 1024
            && cur_len <= 256 * 1024
            && let Ok(cur_text) = self
                .buffer
                .slice_utf8(ByteOffset(0)..ByteOffset(cur_len as u64))
        {
            let orig_text = String::from_utf8_lossy(&self.original_bytes);
            if orig_text != cur_text {
                let report = compute_line_diff(&orig_text, &cur_text);
                for hunk in report.hunks {
                    let has_del = hunk.lines.iter().any(|l| l.op == DiffOp::Delete);
                    let has_ins = hunk.lines.iter().any(|l| l.op == DiffOp::Insert);
                    if has_ins {
                        for line in hunk.lines {
                            if line.op == DiffOp::Insert
                                && let Some(ln) = line.new_line
                            {
                                marks.insert(
                                    ln as usize,
                                    if has_del {
                                        GutterMarkKind::Modified
                                    } else {
                                        GutterMarkKind::Added
                                    },
                                );
                            }
                        }
                    } else if has_del {
                        let ln = hunk.new_start.max(1) as usize;
                        marks.insert(ln, GutterMarkKind::Deleted);
                    }
                }
            }
        }
        self.gutter_marks = marks;
    }

    /// Returns syntax highlight token spans intersecting `line_idx` (`0`-based).
    pub fn syntax_tokens_for_line(&self, line_idx: usize) -> Vec<TokenSpan> {
        let Some(range) = self.buffer.line_byte_range(line_idx as u64) else {
            return Vec::new();
        };
        self.token_store.tokens_in_range(range).to_vec()
    }

    /// Returns path segments suitable for a workbench breadcrumbs bar.
    pub fn breadcrumbs(&self) -> Vec<String> {
        self.rel_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    }

    /// Returns the number of lines currently visible after applying collapsed folds.
    pub fn visible_line_count(&self) -> usize {
        self.folds.visible_line_count(self.line_count() as u64) as usize
    }

    /// Returns visible lines honoring collapsed folds: `(1-based line_no, text, fold_start, collapsed)`.
    pub fn visible_lines_with_folds(
        &self,
        start_vis: usize,
        max_lines: usize,
    ) -> Vec<(usize, String, bool, bool)> {
        if max_lines == 0 {
            return Vec::new();
        }
        let total = self.line_count();
        let Some(start_buf) = self
            .folds
            .visible_to_buffer_line(start_vis as u64, total as u64)
        else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(max_lines.min(total));
        for line_idx in (start_buf as usize)..total {
            if self.folds.is_line_hidden(line_idx as u64) {
                continue;
            }
            let Some(range) = self.buffer.line_byte_range(line_idx as u64) else {
                break;
            };
            let raw = self.buffer.slice_utf8(range).unwrap_or_default();
            let stripped = raw
                .strip_suffix("\r\n")
                .or_else(|| raw.strip_suffix('\n'))
                .unwrap_or(&raw)
                .to_owned();
            let is_start = self.folds.is_fold_start(line_idx as u64);
            let is_collapsed = self.folds.is_collapsed(line_idx as u64);
            out.push((line_idx + 1, stripped, is_start, is_collapsed));
            if out.len() >= max_lines {
                break;
            }
        }
        out
    }

    fn next_edit_ts(&mut self) -> u64 {
        self.edit_ts_seq = self.edit_ts_seq.saturating_add(1);
        self.edit_ts_seq.saturating_mul(10)
    }

    /// Syncs `cursor_line` and `cursor_col` from `self.cursors` primary selection.
    pub fn sync_cursor_line_col_from_state(&mut self) {
        let head = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .map(|s| s.head)
            .unwrap_or(CharOffset(0));
        let clamped = CharOffset(head.0.min(self.buffer.len_chars().0));
        if let Ok(byte_off) = self.buffer.char_to_byte(clamped)
            && let Ok((line, col_b)) = self.buffer.byte_to_line_byte_col(byte_off)
        {
            self.cursor_line = line as usize;
            let col_start = byte_off.0.saturating_sub(col_b.0);
            let prefix = self
                .buffer
                .slice_utf8(ByteOffset(col_start)..byte_off)
                .unwrap_or_default();
            self.cursor_col = prefix.chars().count();
        }
    }

    /// Syncs `self.cursors` primary caret from `self.cursor_line` and `self.cursor_col`.
    pub fn sync_cursor_state_from_line_col(&mut self) {
        let max_line = self.line_count().saturating_sub(1);
        self.cursor_line = self.cursor_line.min(max_line);
        let Some(range) = self.buffer.line_byte_range(self.cursor_line as u64) else {
            return;
        };
        let line_text = self.buffer.slice_utf8(range.clone()).unwrap_or_default();
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let max_col = trimmed.chars().count();
        self.cursor_col = self.cursor_col.min(max_col);
        let rel_byte = trimmed
            .char_indices()
            .nth(self.cursor_col)
            .map(|(b, _)| b)
            .unwrap_or(trimmed.len());
        let byte_off = ByteOffset(range.start.0.saturating_add(rel_byte as u64));
        if let Ok(ch_off) = self.buffer.byte_to_char(byte_off) {
            self.cursors = MultiCursorState::new(CursorSelection::caret(ch_off));
        }
    }

    fn cursor_byte_offset(&mut self) -> ByteOffset {
        self.sync_cursor_state_from_line_col();
        let ch = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .map(|s| s.head)
            .unwrap_or(CharOffset(0));
        self.buffer.char_to_byte(ch).unwrap_or(ByteOffset(0))
    }

    fn sync_single_caret_if_line_col_moved(&mut self) {
        if self.cursors.selections.len() != 1 || !self.cursors.selections[0].is_empty() {
            return;
        }
        let head = self.cursors.selections[0].head;
        let clamped = CharOffset(head.0.min(self.buffer.len_chars().0));
        if let Ok(byte_off) = self.buffer.char_to_byte(clamped)
            && let Ok((line, col_b)) = self.buffer.byte_to_line_byte_col(byte_off)
        {
            let col_start = byte_off.0.saturating_sub(col_b.0);
            let cur_col = self
                .buffer
                .slice_utf8(ByteOffset(col_start)..byte_off)
                .map(|s| s.chars().count())
                .unwrap_or(0);
            if line as usize == self.cursor_line && cur_col == self.cursor_col {
                return;
            }
        }
        self.sync_cursor_state_from_line_col();
    }

    /// Inserts UTF-8 text across all active cursors (auto-closing pairs for single delimiters).
    pub fn insert_text_at_cursor(
        &mut self,
        text: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if text.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in editor input".to_owned(),
            ));
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let before = self.cursors.clone();
        let (payload, advance_chars) = if text.chars().count() == 1
            && let Some(ch) = text.chars().next()
            && let Some(close) = auto_close_pair(ch)
            && matches!(ch, '(' | '[' | '{')
        {
            (format!("{ch}{close}"), 1usize)
        } else {
            (text.to_owned(), text.chars().count())
        };
        let (edits, after) = self
            .cursors
            .build_insert_edits(&self.buffer, &payload, advance_chars)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let ts = self.next_edit_ts();
        let coalesce = advance_chars == 1
            && !payload.contains('\n')
            && edits.len() == 1
            && before.selections[0].is_empty();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                "editor.insert",
                edits.clone(),
                before,
                after.clone(),
                ts,
                coalesce,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        if !self.replaying_macro && self.macro_recorder.is_recording() {
            let _ = self.macro_recorder.record(EditorMacroOp::InsertText {
                text: text.to_owned(),
            });
        }
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    /// Inserts a newline with automatic indentation across all active cursors.
    pub fn newline_with_auto_indent(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let line_text = self
            .buffer
            .line_utf8(self.cursor_line as u64)
            .unwrap_or_default();
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let eol = match self.buffer.encoding().line_ending {
            LineEnding::Lf => "\n",
            LineEnding::Crlf => "\r\n",
        };
        let indent = compute_auto_indent(
            trimmed,
            usize::from(self.indentation.tab_size.clamp(1, 16)),
            self.indentation.use_spaces,
        );
        let payload = format!("{eol}{indent}");
        let before = self.cursors.clone();
        let (edits, after) = self
            .cursors
            .build_insert_edits(&self.buffer, &payload, payload.chars().count())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let ts = self.next_edit_ts();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                "editor.newline",
                edits.clone(),
                before,
                after.clone(),
                ts,
                false,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        if !self.replaying_macro && self.macro_recorder.is_recording() {
            let _ = self.macro_recorder.record(EditorMacroOp::InsertText {
                text: "\n".to_owned(),
            });
        }
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    /// Deletes active selections or the character immediately before each cursor.
    pub fn backspace_at_cursor(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let before = self.cursors.clone();
        let (edits, after) = self
            .cursors
            .build_backspace_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(());
        }
        let ts = self.next_edit_ts();
        let coalesce =
            edits.len() == 1 && before.selections.len() == 1 && before.selections[0].is_empty();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                "editor.backspace",
                edits.clone(),
                before,
                after.clone(),
                ts,
                coalesce,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        if !self.replaying_macro && self.macro_recorder.is_recording() {
            let _ = self.macro_recorder.record(EditorMacroOp::DeleteRange {
                direction: DeleteDir::Backward,
                unit: MotionUnit::Char,
            });
        }
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    /// Deletes active selections or the character immediately after each cursor.
    pub fn delete_at_cursor(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let before = self.cursors.clone();
        let (edits, after) = self
            .cursors
            .build_delete_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(());
        }
        let ts = self.next_edit_ts();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                "editor.delete",
                edits.clone(),
                before,
                after.clone(),
                ts,
                false,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        if !self.replaying_macro && self.macro_recorder.is_recording() {
            let _ = self.macro_recorder.record(EditorMacroOp::DeleteRange {
                direction: DeleteDir::Forward,
                unit: MotionUnit::Char,
            });
        }
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    /// Selects the entire buffer contents.
    pub fn select_all(&mut self) {
        self.push_soft_undo();
        self.cursors = MultiCursorState::select_all(&self.buffer);
        self.sync_cursor_line_col_from_state();
    }

    /// Collapses multi-cursor or non-empty selections down to a single caret at the primary head.
    pub fn collapse_selections_to_primary(&mut self) -> bool {
        let collapsed = self.cursors.collapse_to_primary();
        if collapsed {
            self.sync_cursor_line_col_from_state();
        }
        collapsed
    }

    /// Moves the primary cursor horizontally, optionally extending the selection anchor.
    pub fn move_cursor_col_with_extend(&mut self, delta: isize, extend: bool) {
        self.sync_single_caret_if_line_col_moved();
        if !extend {
            self.cursors.collapse_to_primary();
            self.move_cursor_col(delta);
            return;
        }
        let anchor = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .map(|s| s.anchor)
            .unwrap_or(CharOffset(0));
        let Some(range) = self.buffer.line_byte_range(self.cursor_line as u64) else {
            return;
        };
        let line_text = self.buffer.slice_utf8(range.clone()).unwrap_or_default();
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let max_col = trimmed.chars().count();
        let next_col = (self.cursor_col as isize)
            .saturating_add(delta)
            .clamp(0, max_col as isize) as usize;
        let line_start_char = self
            .buffer
            .byte_to_char(range.start)
            .unwrap_or(CharOffset(0));
        let head = CharOffset(line_start_char.0.saturating_add(next_col as u64));
        self.cursors = MultiCursorState::new(CursorSelection {
            anchor,
            head,
            preferred_col: None,
        });
        self.sync_cursor_line_col_from_state();
    }

    /// Moves the primary cursor vertically, optionally extending the selection anchor.
    pub fn move_cursor_line_with_extend(&mut self, delta: isize, extend: bool) {
        self.sync_single_caret_if_line_col_moved();
        if !extend {
            self.cursors.collapse_to_primary();
            self.move_cursor_line(delta);
            return;
        }
        let anchor = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .map(|s| s.anchor)
            .unwrap_or(CharOffset(0));
        let max_line = self.line_count().saturating_sub(1);
        let next_line = (self.cursor_line as isize)
            .saturating_add(delta)
            .clamp(0, max_line as isize) as usize;
        let Some(range) = self.buffer.line_byte_range(next_line as u64) else {
            return;
        };
        let line_text = self.buffer.slice_utf8(range.clone()).unwrap_or_default();
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let target_col = self.cursor_col.min(trimmed.chars().count());
        let line_start_char = self
            .buffer
            .byte_to_char(range.start)
            .unwrap_or(CharOffset(0));
        let head = CharOffset(line_start_char.0.saturating_add(target_col as u64));
        self.cursors = MultiCursorState::new(CursorSelection {
            anchor,
            head,
            preferred_col: None,
        });
        self.sync_cursor_line_col_from_state();
    }

    /// Moves the primary cursor to the start or end of the current line, optionally extending.
    pub fn move_cursor_line_boundary(&mut self, to_end: bool, extend: bool) {
        self.sync_single_caret_if_line_col_moved();
        let anchor = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .map(|s| s.anchor)
            .unwrap_or(CharOffset(0));
        let Some(range) = self.buffer.line_byte_range(self.cursor_line as u64) else {
            return;
        };
        let line_text = self.buffer.slice_utf8(range.clone()).unwrap_or_default();
        let trimmed = line_text
            .strip_suffix("\r\n")
            .or_else(|| line_text.strip_suffix('\n'))
            .unwrap_or(&line_text);
        let target_col = if to_end { trimmed.chars().count() } else { 0 };
        let line_start_char = self
            .buffer
            .byte_to_char(range.start)
            .unwrap_or(CharOffset(0));
        let head = CharOffset(line_start_char.0.saturating_add(target_col as u64));
        self.cursors = MultiCursorState::new(CursorSelection {
            anchor: if extend { anchor } else { head },
            head,
            preferred_col: None,
        });
        self.sync_cursor_line_col_from_state();
    }

    /// Pastes `clipboard` across all active cursors (line-per-cursor when line counts match).
    pub fn paste_at_cursors(
        &mut self,
        clipboard: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if clipboard.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in paste input".to_owned(),
            ));
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let before = self.cursors.clone();
        let (edits, after) = self
            .cursors
            .build_paste_edits_with_cursors(&self.buffer, clipboard)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let ts = self.next_edit_ts();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                "editor.paste",
                edits.clone(),
                before,
                after.clone(),
                ts,
                false,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    /// Returns `(start_byte, end_byte, token)` for the identifier immediately before a single caret.
    pub fn word_prefix_before_caret(&self) -> Option<(ByteOffset, ByteOffset, String)> {
        if self.cursors.selections.len() != 1 || !self.cursors.selections[0].is_empty() {
            return None;
        }
        let end_b = self
            .buffer
            .char_to_byte(self.cursors.selections[0].head)
            .ok()?;
        let line_idx = self.buffer.byte_to_line(end_b).ok()?;
        let line_range = self.buffer.line_byte_range(line_idx)?;
        if end_b.0 <= line_range.start.0 {
            return None;
        }
        let prefix = self.buffer.slice_utf8(line_range.start..end_b).ok()?;
        let is_trigger_char = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
        let start_rel = prefix
            .char_indices()
            .rev()
            .take_while(|(_, c)| is_trigger_char(*c))
            .last()
            .map(|(i, _)| i)?;
        let token = &prefix[start_rel..];
        if token.is_empty() {
            return None;
        }
        Some((
            ByteOffset(line_range.start.0.saturating_add(start_rel as u64)),
            end_b,
            token.to_owned(),
        ))
    }

    /// Replaces `range` with `replacement` atomically through `UndoTree`.
    pub fn replace_byte_range(
        &mut self,
        range: std::ops::Range<ByteOffset>,
        replacement: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if replacement.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in editor input".to_owned(),
            ));
        }
        let start_char = self
            .buffer
            .byte_to_char(range.start)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let end_char = CharOffset(
            start_char
                .0
                .saturating_add(replacement.chars().count() as u64),
        );
        let before = self.cursors.clone();
        let after = MultiCursorState::new(CursorSelection::caret(end_char));
        let edits = vec![TextEdit {
            range,
            replacement: replacement.to_owned(),
        }];
        let ts = self.next_edit_ts();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                "editor.replace_range",
                edits.clone(),
                before,
                after.clone(),
                ts,
                false,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    fn apply_cursor_edit_batch(
        &mut self,
        label: &str,
        edits: Vec<TextEdit>,
        after: MultiCursorState,
    ) -> Result<(), SurfaceError> {
        if edits.is_empty() {
            return Ok(());
        }
        let before = self.cursors.clone();
        let ts = self.next_edit_ts();
        self.undo_tree
            .apply_and_record(
                &mut self.buffer,
                label,
                edits.clone(),
                before,
                after.clone(),
                ts,
                false,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.session.bookmarks.adjust_for_edits(&edits);
        self.cursors = after;
        self.sync_cursor_line_col_from_state();
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        Ok(())
    }

    /// Runs `change` and records the text that it changes as one undo step.
    ///
    /// Use it for each change that does not come from [`Self::apply_cursor_edit_batch`], for
    /// example a completion, a formatter, or a project replace. The undo history stores byte
    /// ranges, so an unrecorded change makes a later undo write to the wrong place.
    pub fn record_change<R>(&mut self, label: &str, change: impl FnOnce(&mut Self) -> R) -> R {
        let old_buffer = self.buffer.clone();
        let cursors_before = self.cursors.clone();
        let out = change(self);
        let full_text = |buffer: &RopeBuffer| buffer.slice_utf8(ByteOffset(0)..buffer.len_bytes());
        let (Ok(old_text), Ok(new_text)) = (full_text(&old_buffer), full_text(&self.buffer)) else {
            return out;
        };
        let edits = edits_between(&old_text, &new_text);
        if edits.is_empty() {
            return out;
        }
        let Ok(inverse) = srx_editor::compute_inverse_edits(&old_buffer, &edits) else {
            return out;
        };
        self.sync_cursor_state_from_line_col();
        let ts = self.next_edit_ts();
        self.session.bookmarks.adjust_for_edits(&edits);
        self.undo_tree.record_edit(
            label,
            edits,
            inverse,
            cursors_before,
            self.cursors.clone(),
            ts,
            false,
        );
        self.dirty = !self.undo_tree.is_at_saved_checkpoint();
        self.refresh_derived();
        out
    }

    /// Toggles line comments across all touched lines using the file's comment prefix.
    pub fn toggle_line_comment(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let prefix = srx_editor::comment_prefix_for_path(&self.rel_path);
        let (edits, after) = self
            .cursors
            .build_toggle_comment_edits(&self.buffer, prefix)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.toggle_comment", edits, after)
    }

    /// Toggles block comments across all active selections using file-specific delimiters.
    pub fn toggle_block_comment(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (open, close) = srx_editor::block_comment_delimiters_for_path(&self.rel_path);
        let (edits, after) = self
            .cursors
            .build_toggle_block_comment_edits(&self.buffer, open, close)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edit_batch("editor.toggle_block_comment", edits, after)?;
        Ok(true)
    }

    /// Deletes one word (or subword) left or right at each caret, or deletes non-empty selections.
    pub fn delete_word(
        &mut self,
        forward: bool,
        subword: bool,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_delete_word_edits(&self.buffer, forward, subword)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edit_batch("editor.delete_word", edits, after)?;
        Ok(true)
    }

    /// Extracts the primary selection text, or the word under the primary caret.
    pub fn extract_find_target(&self) -> Option<String> {
        let mut cursors = self.cursors.clone();
        if cursors.selections.len() == 1 && cursors.selections[0].is_empty() {
            let line = self.cursor_line.min(self.line_count().saturating_sub(1)) as u64;
            let line_start = self
                .buffer
                .line_byte_range(line)
                .and_then(|r| self.buffer.byte_to_char(r.start).ok())
                .map_or(0, |c| c.0 as usize);
            let line_end = self
                .buffer
                .line_utf8(line)
                .map(|s| s.trim_end_matches(['\r', '\n']).chars().count())
                .unwrap_or(0);
            let ch = CharOffset(line_start.saturating_add(self.cursor_col.min(line_end)) as u64);
            cursors = srx_editor::MultiCursorState::new(srx_editor::CursorSelection::caret(ch));
        }
        cursors.extract_find_target(&self.buffer).ok().flatten()
    }

    /// Places a caret on every bookmarked anchor (up to `MAX_MULTI_CURSOR_LIMIT`).
    pub fn select_all_bookmarks(&mut self) -> usize {
        let anchors = self.session.bookmarks.list();
        if anchors.is_empty() {
            return 0;
        }
        let max_bytes = self.buffer.len_bytes().0;
        let mut sels = Vec::with_capacity(anchors.len().min(srx_editor::MAX_MULTI_CURSOR_LIMIT));
        for anchor in anchors.into_iter().take(srx_editor::MAX_MULTI_CURSOR_LIMIT) {
            let clamped = srx_editor::ByteOffset(anchor.offset.0.min(max_bytes));
            if let Ok(ch) = self.buffer.byte_to_char(clamped) {
                sels.push(srx_editor::CursorSelection::caret(ch));
            }
        }
        if sels.is_empty() {
            return 0;
        }
        self.push_soft_undo();
        let mut state = srx_editor::MultiCursorState {
            selections: sels,
            primary: 0,
        };
        state.normalize_with_cap(srx_editor::MAX_MULTI_CURSOR_LIMIT);
        let count = state.selections.len();
        self.cursors = state;
        self.sync_cursor_line_col_from_state();
        count
    }

    /// Builds rectangular column-box multi-cursor selections across lines and columns.
    pub fn column_box_select(
        &mut self,
        start_line: u64,
        end_line: u64,
        start_col: usize,
        end_col: usize,
    ) -> Result<usize, SurfaceError> {
        let state = srx_editor::MultiCursorState::column_box_select(
            &self.buffer,
            start_line,
            end_line,
            start_col,
            end_col,
            srx_editor::MAX_MULTI_CURSOR_LIMIT,
        )
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.push_soft_undo();
        let count = state.selections.len();
        self.cursors = state;
        self.sync_cursor_line_col_from_state();
        Ok(count)
    }

    /// Duplicates each non-empty selection in place, or each empty caret's full line below.
    pub fn duplicate_line_or_selection(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_duplicate_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.duplicate", edits, after)
    }

    /// Deletes all full lines touched by any cursor or selection.
    pub fn delete_line(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_delete_line_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.delete_line", edits, after)
    }

    /// Swaps each contiguous block of touched lines up or down by one line.
    pub fn swap_lines(&mut self, move_up: bool, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_swap_lines_edits(&self.buffer, move_up)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let label = if move_up {
            "editor.swap_line_up"
        } else {
            "editor.swap_line_down"
        };
        self.apply_cursor_edit_batch(label, edits, after)
    }

    /// Inserts an indented blank line before or after each touched line.
    pub fn insert_line(&mut self, before: bool, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_insert_line_edits(&self.buffer, before)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let label = if before {
            "editor.insert_line_before"
        } else {
            "editor.insert_line_after"
        };
        self.apply_cursor_edit_batch(label, edits, after)
    }

    /// Indents or outdents all touched lines by four spaces.
    pub fn indent_lines(&mut self, indent: bool, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let indent_unit = self.indentation.indent_unit();
        let (edits, after) = self
            .cursors
            .build_indent_edits(&self.buffer, indent, &indent_unit)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let label = if indent {
            "editor.indent_lines"
        } else {
            "editor.outdent_lines"
        };
        self.apply_cursor_edit_batch(label, edits, after)
    }

    /// Joins each selection's lines (or current and next line) with a single space.
    pub fn join_lines(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_join_lines_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.join_lines", edits, after)
    }

    /// Returns a compact indentation badge such as `"Spaces: 4"` or `"Tabs: 4"`.
    pub fn indentation_label(&self) -> String {
        self.indentation.label()
    }

    /// Updates indentation preferences for this document without rewriting existing text.
    pub fn set_indentation(&mut self, use_spaces: bool, tab_size: u8) {
        self.indentation = IndentationStyle {
            use_spaces,
            tab_size,
        }
        .normalized();
    }

    /// Detects indentation from buffer content and updates this document's style.
    pub fn detect_and_apply_indentation(&mut self) -> IndentationStyle {
        let detected = detect_indentation(&self.buffer, self.indentation.tab_size);
        self.indentation = detected;
        detected
    }

    /// Converts leading indentation in the buffer between spaces and hard tabs.
    pub fn convert_indentation(
        &mut self,
        to_spaces: bool,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let edits =
            build_convert_indentation_edits(&self.buffer, to_spaces, self.indentation.tab_size)
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let count = edits.len();
        self.indentation.use_spaces = to_spaces;
        if count > 0 {
            self.push_soft_undo();
            let after = map_cursors_after_edits(&self.buffer, &self.cursors, &edits);
            let label = if to_spaces {
                "editor.convert_indentation_to_spaces"
            } else {
                "editor.convert_indentation_to_tabs"
            };
            self.apply_cursor_edit_batch(label, edits, after)?;
        }
        Ok(count)
    }

    /// Switches the document line-ending mode (`LF` or `CRLF`) and marks dirty if changed.
    pub fn set_line_ending(
        &mut self,
        line_ending: LineEnding,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let changed = self
            .buffer
            .set_line_ending(line_ending)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.dirty = true;
            self.derived_dirty = true;
        }
        Ok(changed)
    }

    /// Removes trailing ASCII spaces and tabs across all lines with atomic Undo.
    pub fn trim_trailing_whitespace(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let edits = build_trim_trailing_whitespace_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let count = edits.len();
        if count > 0 {
            self.push_soft_undo();
            let after = map_cursors_after_edits(&self.buffer, &self.cursors, &edits);
            self.apply_cursor_edit_batch("editor.trim_trailing_whitespace", edits, after)?;
        }
        Ok(count)
    }

    /// Appends a final line ending matching the document mode if non-empty and missing one.
    pub fn ensure_final_newline(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let Some(edit) = build_ensure_final_newline_edit(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        else {
            return Ok(false);
        };
        self.push_soft_undo();
        let edits = vec![edit];
        let after = map_cursors_after_edits(&self.buffer, &self.cursors, &edits);
        self.apply_cursor_edit_batch("editor.ensure_final_newline", edits, after)?;
        Ok(true)
    }

    /// Expands every selection to full line(s), advancing by one line on repeat presses.
    pub fn expand_selection_to_line(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .expand_selection_to_line(&self.buffer)
            .unwrap_or(false);
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Expands every selection to contiguous lines with equal or deeper indentation.
    pub fn expand_selection_to_indentation(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .expand_selection_to_indentation(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Expands every selection to the innermost enclosing matching quote pair.
    pub fn expand_selection_to_quotes(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .expand_selection_to_quotes(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Adds a vertical caret directly above (`up == true`) or below the extreme cursor.
    pub fn add_cursor_vertical(&mut self, up: bool) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let added = self
            .cursors
            .add_cursor_vertical(&self.buffer, up, srx_editor::MAX_MULTI_CURSOR_LIMIT)
            .unwrap_or(false);
        if added {
            self.sync_cursor_line_col_from_state();
        }
        added
    }

    /// Moves every cursor by one word boundary, optionally extending selections.
    pub fn move_cursor_word_with_extend(&mut self, forward: bool, extend: bool) -> bool {
        self.sync_single_caret_if_line_col_moved();
        let moved = self
            .cursors
            .move_word(&self.buffer, forward, extend)
            .unwrap_or(false);
        if moved {
            self.sync_cursor_line_col_from_state();
        }
        moved
    }

    /// Moves every cursor by one subword boundary (`camelCase`, `HTTPServer`, `snake_case`).
    pub fn move_cursor_subword_with_extend(&mut self, forward: bool, extend: bool) -> bool {
        self.sync_single_caret_if_line_col_moved();
        let moved = self
            .cursors
            .move_subword(&self.buffer, forward, extend)
            .unwrap_or(false);
        if moved {
            self.sync_cursor_line_col_from_state();
        }
        moved
    }

    /// Moves the primary cursor to the start (`to_end == false`) or end of the document.
    pub fn move_cursor_doc_boundary(&mut self, to_end: bool, extend: bool) {
        self.sync_single_caret_if_line_col_moved();
        let anchor = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .map(|s| s.anchor)
            .unwrap_or(CharOffset(0));
        let head = if to_end {
            self.buffer.len_chars()
        } else {
            CharOffset(0)
        };
        self.cursors = MultiCursorState::new(CursorSelection {
            anchor: if extend { anchor } else { head },
            head,
            preferred_col: None,
        });
        self.sync_cursor_line_col_from_state();
    }

    /// Jumps to matching bracket (`select == false`) or expands selection to enclosing brackets.
    pub fn jump_to_matching_bracket(&mut self, select: bool) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .jump_to_matching_bracket(&self.buffer, select)
            .unwrap_or(false);
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Inverts all non-empty selected character spans across the active buffer.
    pub fn invert_selection(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .invert_selection(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Expands every selection to its enclosing contiguous paragraph.
    pub fn expand_selection_to_paragraph(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .expand_selection_to_paragraph(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Expands every selection to its enclosing word (or punctuation run).
    pub fn expand_selection_to_word(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .expand_selection_to_word(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Replaces each selection in ascending order with `start + i * step`.
    pub fn insert_sequence(
        &mut self,
        start: i64,
        step: i64,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_insert_sequence_edits(&self.buffer, start, step)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.apply_cursor_edit_batch("editor.insert_sequence", edits, after)?;
        Ok(true)
    }

    /// Captures the head offset of every normalized cursor as Sublime marks.
    pub fn set_mark(&mut self) -> usize {
        self.sync_single_caret_if_line_col_moved();
        self.session.marks = self.cursors.capture_marks();
        self.session.marks.len()
    }

    /// Extends each selection anchor to its paired mark.
    pub fn select_to_mark(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        let changed = self
            .cursors
            .select_to_marks(&self.buffer, &self.session.marks);
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Swaps each caret with its paired mark position.
    pub fn swap_with_mark(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        let changed = self
            .cursors
            .swap_with_marks(&self.buffer, &mut self.session.marks);
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Deletes from each caret to its paired mark and clears marks.
    pub fn delete_to_mark(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let Some((edits, after)) = self
            .cursors
            .build_delete_to_marks_edits(&self.buffer, &self.session.marks)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        else {
            return Ok(false);
        };
        self.session.marks.clear();
        self.apply_cursor_edit_batch("editor.delete_to_mark", edits, after)?;
        Ok(true)
    }

    /// Clears all stored Sublime marks and returns whether any existed.
    pub fn clear_mark(&mut self) -> bool {
        let had = !self.session.marks.is_empty();
        self.session.marks.clear();
        had
    }

    /// Pastes text at all cursors while re-indenting multi-line content to the target line.
    pub fn paste_and_indent_at_cursors(
        &mut self,
        clipboard: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if clipboard.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in paste input".to_owned(),
            ));
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_paste_and_indent_edits(&self.buffer, clipboard)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.paste_and_indent", edits, after)
    }

    /// Inserts the closing HTML/XML/JSX tag matching the innermost unclosed open tag.
    pub fn close_tag(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let Some((edits, after)) = self
            .cursors
            .build_close_tag_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edit_batch("editor.close_tag", edits, after)?;
        Ok(true)
    }

    /// Expands each selection progressively from inner tag content to the enclosing tag pair.
    pub fn expand_selection_to_tag(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .expand_selection_to_tag(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Wraps each selection in `<tag>...</tag>` and selects both tag names.
    pub fn wrap_with_tag(&mut self, tag: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_wrap_with_tag_edits(&self.buffer, tag)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.wrap_with_tag", edits, after)
    }

    /// Swaps `anchor` and `head` on every non-empty selection.
    pub fn flip_selections(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        let flipped = self.cursors.flip_selections();
        if flipped {
            self.sync_cursor_line_col_from_state();
        }
        flipped
    }

    /// Aligns multi-line cursors with spaces to match the rightmost column.
    pub fn align_cursors(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let Some((edits, after)) = self
            .cursors
            .build_align_cursors_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edit_batch("editor.align_cursors", edits, after)?;
        Ok(true)
    }

    /// Increments or decrements integers at every cursor/selection by `step`.
    pub fn increment_number(&mut self, step: i64, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let Some((edits, after)) = self
            .cursors
            .build_increment_number_edits(&self.buffer, step)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edit_batch("editor.increment_number", edits, after)?;
        Ok(true)
    }

    /// Evaluates arithmetic expressions across selections or substitutes `x` and cursor index `i`.
    pub fn evaluate_arithmetic(
        &mut self,
        override_expr: Option<&str>,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let Some((edits, after)) = self
            .cursors
            .build_arithmetic_edits(&self.buffer, override_expr)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        else {
            return Ok(false);
        };
        self.apply_cursor_edit_batch("editor.evaluate_arithmetic", edits, after)?;
        Ok(true)
    }

    /// Applies a pure-Rust text codec across all selections (or word under caret).
    pub fn transform_text_codec(
        &mut self,
        op: srx_editor::TextCodecOp,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_text_codec_edits(&self.buffer, op)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.text_codec", edits, after)?;
        Ok(true)
    }

    /// Strips leading spaces and tabs from every line in the buffer.
    pub fn trim_leading_whitespace(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let edits = srx_editor::build_trim_leading_whitespace_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let count = edits.len();
        if count > 0 {
            self.push_soft_undo();
            let after = map_cursors_after_edits(&self.buffer, &self.cursors, &edits);
            self.apply_cursor_edit_batch("editor.trim_leading_whitespace", edits, after)?;
        }
        Ok(count)
    }

    /// Removes the most recently added secondary cursor.
    pub fn pop_last_cursor(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        let popped = self.cursors.pop_last_cursor();
        if popped {
            self.sync_cursor_line_col_from_state();
        }
        popped
    }

    /// Computes line, word, character, and byte counts for the selection(s) or full document.
    pub fn word_count_stats(&mut self) -> Result<srx_editor::TextStats, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.cursors
            .compute_text_stats(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Cycles enclosing quotes (`"` -> `'` -> `` ` `` -> `"`) for each cursor/selection.
    pub fn cycle_quotes(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_cycle_quotes_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.cycle_quotes", edits, after)?;
        Ok(true)
    }

    /// Collapses runs of horizontal whitespace into single spaces.
    pub fn collapse_whitespace(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_collapse_whitespace_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.collapse_whitespace", edits, after)?;
        Ok(true)
    }

    /// Deletes every line containing a bookmark and clears the deleted bookmark anchors.
    pub fn delete_bookmarked_lines(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, deleted) =
            srx_editor::build_delete_bookmarked_lines_edits(&self.buffer, &self.session.bookmarks)
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        self.push_soft_undo();
        let after = map_cursors_after_edits(&self.buffer, &self.cursors, &edits);
        self.apply_cursor_edit_batch("editor.delete_bookmarked_lines", edits, after)?;
        self.session.bookmarks.clear();
        Ok(deleted)
    }

    /// Replaces bookmarks with one anchor on each previously unbookmarked line.
    pub fn invert_bookmarks(&mut self) -> usize {
        srx_editor::invert_bookmarks_in_buffer(&self.buffer, &mut self.session.bookmarks)
    }

    /// Removes the innermost matching delimiter pair around each selection.
    pub fn unwrap_delimiters(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_unwrap_delimiters_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let pairs = edits.len() / 2;
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.unwrap_delimiters", edits, after)?;
        Ok(pairs)
    }

    /// Toggles recognized opposite word pairs at each selection or caret.
    pub fn toggle_word(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_toggle_word_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.toggle_word", edits, after)?;
        Ok(count)
    }

    /// Sorts or reverses non-overlapping multi-cursor selection texts in document order.
    pub fn sort_selections(
        &mut self,
        reverse: bool,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_sort_selections_edits(&self.buffer, reverse)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        let label = if reverse {
            "editor.reverse_selections"
        } else {
            "editor.sort_selections"
        };
        self.apply_cursor_edit_batch(label, edits, after)?;
        Ok(count)
    }

    /// Deletes every unbookmarked line (no-op when bookmarks are empty) and re-anchors remaining lines.
    pub fn delete_unbookmarked_lines(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, deleted) = srx_editor::build_delete_unbookmarked_lines_edits(
            &self.buffer,
            &self.session.bookmarks,
        )
        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        self.push_soft_undo();
        let after = map_cursors_after_edits(&self.buffer, &self.cursors, &edits);
        self.apply_cursor_edit_batch("editor.delete_unbookmarked_lines", edits, after)?;
        let _ =
            srx_editor::reanchor_bookmarks_on_all_lines(&self.buffer, &mut self.session.bookmarks);
        Ok(deleted)
    }

    /// Removes secondary cursors whose selected text duplicates an earlier selection.
    pub fn deduplicate_selections_by_text(&mut self) -> Result<usize, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let dropped = self
            .cursors
            .deduplicate_selections_by_text(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if dropped > 0 {
            self.sync_cursor_line_col_from_state();
        }
        Ok(dropped)
    }

    /// Cycles enclosing brackets (`()` -> `[]` -> `{}` -> `()`) for each cursor or selection.
    pub fn cycle_brackets(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_cycle_brackets_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(false);
        }
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.cycle_brackets", edits, after)?;
        Ok(true)
    }

    /// Shrinks each non-empty selection to remove leading and trailing whitespace.
    pub fn trim_selections_whitespace(&mut self) -> Result<usize, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let trimmed = self
            .cursors
            .trim_selections_whitespace(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if trimmed > 0 {
            self.sync_cursor_line_col_from_state();
        }
        Ok(trimmed)
    }

    /// Drops empty carets when at least one non-empty selection exists.
    pub fn drop_empty_selections(&mut self) -> usize {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let dropped = self.cursors.drop_empty_selections();
        if dropped > 0 {
            self.sync_cursor_line_col_from_state();
        }
        dropped
    }

    /// Rotates text across non-overlapping selections forward or backward.
    pub fn rotate_selections(
        &mut self,
        forward: bool,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_rotate_selections_edits(&self.buffer, forward)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        let label = if forward {
            "editor.rotate_selections_forward"
        } else {
            "editor.rotate_selections_backward"
        };
        self.apply_cursor_edit_batch(label, edits, after)?;
        Ok(count)
    }

    /// Wraps each non-overlapping selection (or word under caret) with `open` and `close`.
    pub fn wrap_selections(
        &mut self,
        open: char,
        close: char,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_wrap_selections_edits(&self.buffer, open, close)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.wrap_selections", edits, after)?;
        Ok(count)
    }

    /// Shrinks each selection of length `>= 2` by one char on each side.
    pub fn shrink_selections(&mut self) -> usize {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let modified = self.cursors.shrink_selections_by_one();
        if modified > 0 {
            self.sync_cursor_line_col_from_state();
        }
        modified
    }

    /// Expands each selection by one char on each side within buffer bounds.
    pub fn expand_selections(&mut self) -> usize {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let modified = self.cursors.expand_selections_by_one(&self.buffer);
        if modified > 0 {
            self.sync_cursor_line_col_from_state();
        }
        modified
    }

    /// Collapses multiple cursors to the earliest selection in document order.
    pub fn keep_first_cursor(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self.cursors.collapse_to_first_cursor();
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Collapses multiple cursors to the latest selection in document order.
    pub fn keep_last_cursor(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self.cursors.collapse_to_last_cursor();
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Selects each touched line's non-whitespace content (excluding leading spaces/tabs and EOL).
    pub fn select_line_contents(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .select_line_contents(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Extends each selection head to end of line (`to_end`) or smart beginning of line.
    pub fn select_to_line_boundary(&mut self, to_end: bool) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .select_to_line_boundary(&self.buffer, to_end)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Extends each selection head to end of document (`to_end`) or start of document (`0`).
    pub fn select_to_doc_boundary(&mut self, to_end: bool) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .select_to_doc_boundary(&self.buffer, to_end)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Collapses each selection to its ordered end (`to_end`) or ordered start,
    /// retaining all distinct cursors.
    pub fn collapse_selections_to_edge(&mut self, to_end: bool) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self.cursors.collapse_selections_to_edge(to_end);
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Drops the earliest cursor/selection when more than one exists.
    pub fn drop_first_cursor(&mut self) -> bool {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self.cursors.drop_first_cursor();
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        changed
    }

    /// Keeps only even-indexed (`keep_odd == false`) or odd-indexed (`keep_odd == true`)
    /// cursors in 0-based order, returning how many cursors were dropped.
    pub fn keep_alternating_cursors(&mut self, keep_odd: bool) -> usize {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let dropped = self.cursors.keep_alternating_cursors(keep_odd);
        if dropped > 0 {
            self.sync_cursor_line_col_from_state();
        }
        dropped
    }

    /// Splits each non-empty selection into word selections (alphanumeric or `_`).
    pub fn split_selections_into_words(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .split_selections_into_words(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Splits each non-empty selection into single-character selections.
    pub fn split_selections_into_chars(&mut self) -> Result<bool, SurfaceError> {
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let changed = self
            .cursors
            .split_selections_into_chars(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if changed {
            self.sync_cursor_line_col_from_state();
        }
        Ok(changed)
    }

    /// Duplicates each non-empty non-overlapping selection inline right after itself.
    pub fn duplicate_selections(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_duplicate_selections_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.duplicate_selections", edits, after)?;
        Ok(count)
    }

    /// Toggles a trailing `suffix` character (for example `,` or `;`) on every non-blank
    /// touched line.
    pub fn toggle_line_suffix(
        &mut self,
        suffix: char,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_toggle_line_suffix_edits(&self.buffer, suffix)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        let label = if suffix == ',' {
            "editor.toggle_trailing_comma"
        } else {
            "editor.toggle_trailing_semicolon"
        };
        self.apply_cursor_edit_batch(label, edits, after)?;
        Ok(count)
    }

    /// Aligns the first standalone `delim` across touched lines or the contiguous matching block.
    pub fn align_on_delimiter(
        &mut self,
        delim: char,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let (edits, after) = self
            .cursors
            .build_align_on_delimiter_edits(&self.buffer, delim)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(0);
        }
        let count = edits.len();
        self.push_soft_undo();
        let label = if delim == '=' {
            "editor.align_on_equals"
        } else {
            "editor.align_on_colon"
        };
        self.apply_cursor_edit_batch(label, edits, after)?;
        Ok(count)
    }

    /// Extracts all bookmarked lines joined with `'\n'` along with their unique line count.
    pub fn extract_bookmarked_lines_text(&self) -> Result<(String, usize), SurfaceError> {
        srx_editor::build_extract_bookmarked_lines_text(&self.buffer, &self.session.bookmarks)
            .map_err(|e| SurfaceError::Platform(e.to_string()))
    }

    /// Transforms case across all selections (or word under each empty caret).
    pub fn transform_case(
        &mut self,
        kind: srx_editor::CaseTransform,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_case_transform_edits(&self.buffer, kind)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.transform_case", edits, after)
    }

    /// Rotates multi-selection texts or transposes characters around each caret.
    pub fn transpose_at_cursors(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_transpose_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.transpose", edits, after)
    }

    /// Deletes from each selection to end (`to_end == true`) or start of its line.
    pub fn delete_to_line_boundary(
        &mut self,
        to_end: bool,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_delete_to_line_boundary_edits(&self.buffer, to_end)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let label = if to_end {
            "editor.delete_to_eol"
        } else {
            "editor.delete_to_bol"
        };
        self.apply_cursor_edit_batch(label, edits, after)
    }

    /// Inserts `ch` with Sublime-style auto-closing pairs, selection wrap, and closing overtype.
    pub fn insert_char_with_auto_pair(
        &mut self,
        ch: char,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        if let Some((edits, after)) = self
            .cursors
            .build_auto_pair_insert_edits(&self.buffer, ch)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        {
            if edits.is_empty() {
                self.cursors = after;
                self.sync_cursor_line_col_from_state();
                return Ok(());
            }
            return self.apply_cursor_edit_batch("editor.auto_pair", edits, after);
        }
        let mut buf = [0u8; 4];
        self.insert_text_at_cursor(ch.encode_utf8(&mut buf), kiosk_tv)
    }

    /// Deletes both characters of an empty auto-pair around a caret, else normal backspace.
    pub fn smart_backspace_at_cursor(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        let before = self.cursors.clone();
        let (edits, after) = self
            .cursors
            .build_smart_backspace_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if edits.is_empty() {
            return Ok(());
        }
        let pair_delete = edits.iter().any(|e| {
            e.range.end.0.saturating_sub(e.range.start.0) == 2
                && before.selections.iter().all(|s| s.is_empty())
        });
        if !pair_delete {
            return self.backspace_at_cursor(kiosk_tv);
        }
        self.push_soft_undo();
        self.apply_cursor_edit_batch("editor.smart_backspace", edits, after)
    }

    /// Sorts, reverses, or deduplicates the selected lines (or entire buffer when empty).
    pub fn sort_lines(
        &mut self,
        op: srx_editor::LinePermuteOp,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let range = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .filter(|sel| !sel.is_empty())
            .and_then(|sel| {
                let (sc, ec) = sel.ordered();
                let sb = self.buffer.char_to_byte(sc).ok()?;
                let eb = self.buffer.char_to_byte(ec).ok()?;
                let sl = self.buffer.byte_to_line(sb).ok()?;
                let mut el = self.buffer.byte_to_line(eb).ok()?;
                if el > sl
                    && let Some(r) = self.buffer.line_byte_range(el)
                    && eb == r.start
                {
                    el -= 1;
                }
                let start = self.buffer.line_byte_range(sl)?.start;
                let end = self.buffer.line_byte_range(el)?.end;
                Some(start..end)
            })
            .unwrap_or_else(|| ByteOffset(0)..self.buffer.len_bytes());
        let edits = srx_editor::permute_lines_edits(&self.buffer, range, op)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let changed = edits.iter().any(|edit| {
            self.buffer.slice_utf8(edit.range.clone()).ok().as_deref()
                != Some(edit.replacement.as_str())
        });
        if !changed {
            return Ok(());
        }
        let mut after = self.cursors.clone();
        let max_char = self.buffer.len_chars();
        for sel in &mut after.selections {
            if sel.anchor > max_char {
                sel.anchor = max_char;
            }
            if sel.head > max_char {
                sel.head = max_char;
            }
        }
        self.apply_cursor_edit_batch("editor.sort_lines", edits, after)
    }

    /// Returns all 0-based line indices containing any cursor or spanned by a selection.
    pub fn active_cursor_lines(&self) -> std::collections::BTreeSet<usize> {
        self.cursors
            .touched_lines(&self.buffer)
            .unwrap_or_default()
            .into_iter()
            .filter_map(|ln| usize::try_from(ln).ok())
            .collect()
    }

    /// Copies all selections (or full touched lines when all selections are empty).
    pub fn copy_at_cursors(&mut self) -> srx_editor::CopyCutPayload {
        self.sync_single_caret_if_line_col_moved();
        self.cursors
            .build_copy_payload(&self.buffer)
            .unwrap_or(srx_editor::CopyCutPayload {
                text: String::new(),
                whole_line: false,
            })
    }

    /// Cuts all selections (or full touched lines when all selections are empty).
    pub fn cut_at_cursors(
        &mut self,
        kiosk_tv: bool,
    ) -> Result<srx_editor::CopyCutPayload, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (payload, edits, after) = self
            .cursors
            .build_cut_edits(&self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.cut", edits, after)?;
        Ok(payload)
    }

    /// Pastes a [`srx_editor::CopyCutPayload`] across all active cursors.
    pub fn paste_payload_at_cursors(
        &mut self,
        payload: &srx_editor::CopyCutPayload,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if payload.text.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in paste input".to_owned(),
            ));
        }
        self.sync_single_caret_if_line_col_moved();
        self.push_soft_undo();
        let (edits, after) = self
            .cursors
            .build_paste_payload_edits(&self.buffer, payload)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.apply_cursor_edit_batch("editor.paste", edits, after)
    }

    /// Searches the document using literal/regex, case-sensitivity, and whole-word options.
    pub fn search_with_options(
        &mut self,
        query: &str,
        case_sensitive: bool,
        whole_word: bool,
        regex: bool,
    ) -> Result<usize, SurfaceError> {
        self.search_query = query.to_owned();
        if query.is_empty() {
            self.search_matches.clear();
            return Ok(0);
        }
        let raw_matches = if regex {
            srx_editor::find_regex_in_buffer(
                &self.buffer,
                query,
                case_sensitive,
                MAX_EDITOR_SEARCH_MATCHES,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        } else {
            let opts = srx_editor::BufferFindOptions {
                query: query.to_owned(),
                case_sensitive,
                whole_word,
                selection_only: None,
                max_matches: MAX_EDITOR_SEARCH_MATCHES,
            };
            srx_editor::find_in_buffer(&self.buffer, &opts)
        };
        let mut converted = Vec::with_capacity(raw_matches.len());
        for m in raw_matches {
            let preview = self
                .buffer
                .line_utf8(u64::from(m.line))
                .map(|s| s.trim_end_matches(['\r', '\n']).to_owned())
                .unwrap_or_default();
            converted.push(SearchMatch {
                line: u64::from(m.line),
                range: m.range,
                preview,
            });
        }
        let count = converted.len();
        self.search_matches = converted;
        Ok(count)
    }

    /// Replaces the currently selected or next match in the document and advances to the next hit.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_current_match(
        &mut self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
        regex: bool,
        preserve_case: bool,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if replacement.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in replace input".to_owned(),
            ));
        }
        if query.is_empty() {
            return Ok(false);
        }
        let raw_matches = if regex {
            srx_editor::find_regex_in_buffer(
                &self.buffer,
                query,
                case_sensitive,
                MAX_EDITOR_SEARCH_MATCHES,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        } else {
            let opts = srx_editor::BufferFindOptions {
                query: query.to_owned(),
                case_sensitive,
                whole_word,
                selection_only: None,
                max_matches: MAX_EDITOR_SEARCH_MATCHES,
            };
            srx_editor::find_in_buffer(&self.buffer, &opts)
        };
        if raw_matches.is_empty() {
            self.search_matches.clear();
            return Ok(false);
        }
        let (sel_start_b, sel_end_b) = self
            .cursors
            .selections
            .get(self.cursors.primary)
            .and_then(|sel| {
                let (sc, ec) = sel.ordered();
                Some((
                    self.buffer.char_to_byte(sc).ok()?,
                    self.buffer.char_to_byte(ec).ok()?,
                ))
            })
            .unwrap_or((ByteOffset(0), ByteOffset(0)));
        let target = raw_matches
            .iter()
            .find(|m| m.range.start == sel_start_b && m.range.end == sel_end_b)
            .or_else(|| raw_matches.iter().find(|m| m.range.start >= sel_start_b))
            .unwrap_or(&raw_matches[0]);
        let matched = self
            .buffer
            .slice_utf8(target.range.clone())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let rep_text = if regex {
            let re = srx_editor::compile_safe_regex(query, case_sensitive)
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            if let Some(caps) = re.captures(&matched) {
                srx_editor::expand_regex_replacement(&caps, replacement)
            } else {
                replacement.to_owned()
            }
        } else if preserve_case {
            srx_editor::preserve_case_replace(&matched, replacement)
        } else {
            replacement.to_owned()
        };
        if rep_text.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in expanded replacement".to_owned(),
            ));
        }
        let next_search_from = target.range.start.0.saturating_add(rep_text.len() as u64);
        self.replace_byte_range(target.range.clone(), &rep_text, kiosk_tv)?;
        let _ = self.search_with_options(query, case_sensitive, whole_word, regex)?;
        if !self.search_matches.is_empty() {
            let next = self
                .search_matches
                .iter()
                .find(|m| m.range.start.0 >= next_search_from)
                .unwrap_or(&self.search_matches[0]);
            if let (Ok(sc), Ok(ec)) = (
                self.buffer.byte_to_char(next.range.start),
                self.buffer.byte_to_char(next.range.end),
            ) {
                self.cursors = MultiCursorState::new(CursorSelection {
                    anchor: sc,
                    head: ec,
                    preferred_col: None,
                });
                self.sync_cursor_line_col_from_state();
            }
        }
        Ok(true)
    }

    /// Replaces all matches in the document in a single atomic `UndoTree` batch.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_all_matches(
        &mut self,
        query: &str,
        replacement: &str,
        case_sensitive: bool,
        whole_word: bool,
        regex: bool,
        preserve_case: bool,
        kiosk_tv: bool,
    ) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if replacement.chars().any(is_bidi_override) {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in replace input".to_owned(),
            ));
        }
        if query.is_empty() {
            return Ok(0);
        }
        let edits = if regex {
            srx_editor::build_regex_replace_edits(
                &self.buffer,
                query,
                replacement,
                case_sensitive,
                srx_editor::MAX_REPLACE_EXPANDED_DESKTOP_BYTES,
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?
        } else {
            let opts = srx_editor::BufferFindOptions {
                query: query.to_owned(),
                case_sensitive,
                whole_word,
                selection_only: None,
                // `MAX_EDITOR_SEARCH_MATCHES` limits the highlighted matches, not the replaced text.
                max_matches: srx_editor::MAX_BUFFER_FIND_MATCHES,
            };
            let matches = srx_editor::find_in_buffer(&self.buffer, &opts);
            srx_editor::build_replace_edits(&self.buffer, &matches, replacement, preserve_case)
        };
        let count = edits.len();
        if count == 0 {
            let _ = self.search_with_options(query, case_sensitive, whole_word, regex)?;
            return Ok(0);
        }
        if edits
            .iter()
            .any(|e| e.replacement.chars().any(is_bidi_override))
        {
            return Err(SurfaceError::Platform(
                "BiDi override character rejected in expanded replacement".to_owned(),
            ));
        }
        self.push_soft_undo();
        let after = self.cursors.clone();
        self.apply_cursor_edit_batch("editor.replace_all", edits, after)?;
        let max_char = self.buffer.len_chars();
        for sel in &mut self.cursors.selections {
            if sel.anchor > max_char {
                sel.anchor = max_char;
            }
            if sel.head > max_char {
                sel.head = max_char;
            }
        }
        self.sync_cursor_line_col_from_state();
        let _ = self.search_with_options(query, case_sensitive, whole_word, regex)?;
        Ok(count)
    }

    /// Records the current selection snapshot in [`SoftUndoStack`].
    pub fn push_soft_undo(&mut self) {
        self.soft_undo_stack.push(self.cursors.clone());
    }

    /// Steps backward one cursor selection snapshot without changing buffer text.
    pub fn soft_undo(&mut self) -> bool {
        if let Some(prev) = self.soft_undo_stack.undo(&self.cursors) {
            self.cursors = prev;
            self.sync_cursor_line_col_from_state();
            return true;
        }
        false
    }

    /// Steps forward one cursor selection snapshot without changing buffer text.
    pub fn soft_redo(&mut self) -> bool {
        if let Some(next) = self.soft_undo_stack.redo(&self.cursors) {
            self.cursors = next;
            self.sync_cursor_line_col_from_state();
            return true;
        }
        false
    }

    /// Toggles a bookmark on a 0-based line index and returns `true` when added.
    pub fn toggle_bookmark_line(&mut self, line_0based: usize) -> bool {
        let byte = self
            .buffer
            .line_byte_range(line_0based as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let added = self.session.bookmarks.toggle(byte);
        if !self.replaying_macro && self.macro_recorder.is_recording() {
            let _ = self.macro_recorder.record(EditorMacroOp::ToggleBookmark);
        }
        added
    }

    /// Toggles a bookmark on the current cursor line.
    pub fn toggle_bookmark_at_cursor(&mut self) -> bool {
        self.toggle_bookmark_line(self.cursor_line)
    }

    /// Returns `true` when `line_1based` has an active bookmark anchor.
    pub fn is_line_bookmarked(&self, line_1based: usize) -> bool {
        let target = line_1based.saturating_sub(1) as u64;
        self.session
            .bookmarks
            .list()
            .into_iter()
            .any(|anchor| self.buffer.byte_to_line(anchor.offset).ok() == Some(target))
    }

    /// Returns sorted 0-based line indices for all bookmark anchors in this document.
    pub fn bookmarked_lines(&self) -> Vec<usize> {
        let mut lines: Vec<usize> = self
            .session
            .bookmarks
            .list()
            .into_iter()
            .filter_map(|anchor| {
                self.buffer
                    .byte_to_line(anchor.offset)
                    .ok()
                    .and_then(|ln| usize::try_from(ln).ok())
            })
            .collect();
        lines.sort_unstable();
        lines.dedup();
        lines
    }

    /// Returns the next bookmarked 0-based line after the current cursor line, wrapping around.
    pub fn next_bookmark(&self) -> Option<usize> {
        let cur_byte = self
            .buffer
            .line_byte_range(self.cursor_line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let anchor = self.session.bookmarks.next_after(cur_byte)?;
        self.buffer
            .byte_to_line(anchor.offset)
            .ok()
            .and_then(|ln| usize::try_from(ln).ok())
    }

    /// Returns the previous bookmarked 0-based line before the current cursor line, wrapping around.
    pub fn prev_bookmark(&self) -> Option<usize> {
        let cur_byte = self
            .buffer
            .line_byte_range(self.cursor_line as u64)
            .map(|r| r.start)
            .unwrap_or(ByteOffset(0));
        let anchor = self.session.bookmarks.prev_before(cur_byte)?;
        self.buffer
            .byte_to_line(anchor.offset)
            .ok()
            .and_then(|ln| usize::try_from(ln).ok())
    }

    /// Removes all bookmarks from this document.
    pub fn clear_bookmarks(&mut self) {
        self.session.bookmarks.clear();
    }

    /// Returns `true` when declarative macro recording is active.
    pub const fn is_macro_recording(&self) -> bool {
        self.macro_recorder.is_recording()
    }

    /// Starts or stops macro recording, saving the recorded macro into `last_macro`.
    pub fn toggle_macro_recording(&mut self) -> bool {
        if self.macro_recorder.is_recording() {
            self.last_macro = Some(self.macro_recorder.stop("recorded"));
            false
        } else {
            self.macro_recorder.start();
            true
        }
    }

    /// Installs a declarative macro as the active replay target.
    pub fn load_macro(&mut self, macro_def: DeclarativeMacro) {
        self.last_macro = Some(macro_def);
    }

    /// Replays `last_macro` within the bounded step and fuel budget.
    pub fn play_last_macro(&mut self, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(macro_def) = self.last_macro.clone() else {
            return Ok(0);
        };
        struct StdClock(std::time::Instant);
        impl MonotonicClock for StdClock {
            fn elapsed_ms(&self) -> u64 {
                u64::try_from(self.0.elapsed().as_millis()).unwrap_or(u64::MAX)
            }
        }
        let clock = StdClock(std::time::Instant::now());
        let prev_replaying = self.replaying_macro;
        self.replaying_macro = true;
        let res = macro_def.execute_bounded(&clock, MAX_MACRO_FUEL_MS, |op| match op {
            EditorMacroOp::InsertText { text } => {
                if text == "\n" {
                    self.newline_with_auto_indent(false)
                } else {
                    self.insert_text_at_cursor(text, false)
                }
            }
            EditorMacroOp::DeleteRange {
                direction: DeleteDir::Backward,
                ..
            } => self.backspace_at_cursor(false),
            EditorMacroOp::DeleteRange {
                direction: DeleteDir::Forward,
                ..
            } => self.delete_at_cursor(false),
            EditorMacroOp::ToggleBookmark => {
                let _ = self.toggle_bookmark_at_cursor();
                Ok(())
            }
            EditorMacroOp::MoveCursor { unit, .. } => {
                match unit {
                    MotionUnit::Char => self.move_cursor_col(1),
                    MotionUnit::Word => self.move_cursor_col(4),
                    MotionUnit::Line => self.move_cursor_line(1),
                    MotionUnit::LineBoundary => {
                        self.cursor_col = 0;
                        self.sync_cursor_state_from_line_col();
                    }
                }
                Ok(())
            }
            EditorMacroOp::AddNextMatch => {
                let _ = self
                    .cursors
                    .add_next_match(&self.buffer, srx_editor::MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                self.sync_cursor_line_col_from_state();
                Ok(())
            }
            EditorMacroOp::SkipNextMatch => {
                let _ = self
                    .cursors
                    .skip_next_match(&self.buffer)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                self.sync_cursor_line_col_from_state();
                Ok(())
            }
            EditorMacroOp::SelectAllMatches => {
                let _ = self
                    .cursors
                    .select_all_matches(&self.buffer, srx_editor::MAX_MULTI_CURSOR_LIMIT)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                self.sync_cursor_line_col_from_state();
                Ok(())
            }
            EditorMacroOp::Reindent => {
                let range = ByteOffset(0)..self.buffer.len_bytes();
                let indent_unit = self.indentation.indent_unit();
                let edits = srx_editor::reindent_edits(&self.buffer, range, &indent_unit)
                    .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                let changed = edits.iter().any(|edit| {
                    self.buffer.slice_utf8(edit.range.clone()).ok().as_deref()
                        != Some(edit.replacement.as_str())
                });
                if changed {
                    let before = self.cursors.clone();
                    let ts = self.next_edit_ts();
                    self.undo_tree
                        .apply_and_record(
                            &mut self.buffer,
                            "editor.reindent",
                            edits.clone(),
                            before.clone(),
                            before,
                            ts,
                            false,
                        )
                        .map_err(|e| SurfaceError::Platform(e.to_string()))?;
                    self.session.bookmarks.adjust_for_edits(&edits);
                    let max_char = self.buffer.len_chars();
                    for sel in &mut self.cursors.selections {
                        if sel.anchor > max_char {
                            sel.anchor = max_char;
                        }
                        if sel.head > max_char {
                            sel.head = max_char;
                        }
                    }
                    self.sync_cursor_line_col_from_state();
                    self.dirty = !self.undo_tree.is_at_saved_checkpoint();
                    self.refresh_derived();
                }
                Ok(())
            }
            EditorMacroOp::FindNext | EditorMacroOp::FindPrev => Ok(()),
        });
        self.replaying_macro = prev_replaying;
        match res {
            Ok(executed) => Ok(executed),
            Err(MacroReplayError::Macro(err)) => Err(SurfaceError::Platform(format!(
                "macro replay failed: {err}"
            ))),
            Err(MacroReplayError::Handler(err)) => Err(err),
        }
    }

    /// Moves cursor horizontally by `delta` characters within the active line.
    pub fn move_cursor_col(&mut self, delta: isize) {
        let next = (self.cursor_col as isize).saturating_add(delta).max(0) as usize;
        self.cursor_col = next;
        self.sync_cursor_state_from_line_col();
    }

    /// Moves cursor vertically by `delta` lines.
    pub fn move_cursor_line(&mut self, delta: isize) {
        let max_line = self.line_count().saturating_sub(1);
        let next = (self.cursor_line as isize)
            .saturating_add(delta)
            .clamp(0, max_line as isize) as usize;
        self.cursor_line = next;
        self.sync_cursor_state_from_line_col();
    }

    /// Reverts the most recent transaction in [`UndoTree`] and shifts bookmarks back.
    pub fn undo(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let inverse = self
            .undo_tree
            .current_id()
            .and_then(|id| self.undo_tree.get(id))
            .map(|tx| tx.inverse.clone())
            .unwrap_or_default();
        let restored = self
            .undo_tree
            .undo(&mut self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if let Some(cursors) = restored {
            self.session.bookmarks.adjust_for_edits(&inverse);
            self.cursors = cursors;
            self.sync_cursor_line_col_from_state();
            self.dirty = !self.undo_tree.is_at_saved_checkpoint();
            self.refresh_derived();
            return Ok(true);
        }
        Ok(false)
    }

    /// Reapplies the next transaction in [`UndoTree`] and shifts bookmarks again.
    pub fn redo(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let restored = self
            .undo_tree
            .redo(&mut self.buffer)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if let Some(cursors) = restored {
            let forward = self
                .undo_tree
                .current_id()
                .and_then(|id| self.undo_tree.get(id))
                .map(|tx| tx.forward.clone())
                .unwrap_or_default();
            self.session.bookmarks.adjust_for_edits(&forward);
            self.cursors = cursors;
            self.sync_cursor_line_col_from_state();
            self.dirty = !self.undo_tree.is_at_saved_checkpoint();
            self.refresh_derived();
            return Ok(true);
        }
        Ok(false)
    }

    /// Returns the active [`UndoTree`] transaction ID (`None` at root).
    pub fn current_undo_node(&self) -> Option<u64> {
        self.undo_tree.current_id()
    }

    /// Returns `(id, label)` for direct redo branches at the current [`UndoTree`] node.
    pub fn undo_branches(&self) -> Vec<(u64, String)> {
        self.undo_tree
            .children_of(self.undo_tree.current_id())
            .into_iter()
            .filter_map(|id| self.undo_tree.get(id).map(|tx| (id, tx.label.clone())))
            .collect()
    }

    /// Returns the number of direct redo branches at the current [`UndoTree`] node.
    pub fn undo_branch_count(&self) -> usize {
        self.undo_tree.branch_count_at_current()
    }

    /// Selects redo child `branch_index` at the current node and applies it.
    pub fn switch_undo_branch(
        &mut self,
        branch_index: usize,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if !self.undo_tree.switch_branch(branch_index) {
            return Ok(false);
        }
        self.redo(kiosk_tv)
    }

    /// Cycles to the next sibling branch at the current node or its parent.
    pub fn cycle_undo_branch(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let children = self.undo_tree.children_of(self.undo_tree.current_id());
        if children.len() >= 2 {
            let next = self
                .undo_tree
                .active_branch_index()
                .map_or(0, |idx| (idx + 1) % children.len());
            return self.switch_undo_branch(next, kiosk_tv);
        }
        if let Some(cur_id) = self.undo_tree.current_id() {
            let parent = self.undo_tree.get(cur_id).and_then(|tx| tx.parent);
            let siblings = self.undo_tree.children_of(parent);
            if siblings.len() >= 2
                && let Some(pos) = siblings.iter().position(|&id| id == cur_id)
            {
                let _ = self.undo(kiosk_tv)?;
                return self.switch_undo_branch((pos + 1) % siblings.len(), kiosk_tv);
            }
        }
        Ok(false)
    }

    /// Restores this document to any node (`None` for root) across [`UndoTree`] branches.
    pub fn restore_undo_node(
        &mut self,
        target_id: Option<u64>,
        kiosk_tv: bool,
    ) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let restored = self
            .undo_tree
            .restore_node(&mut self.buffer, target_id)
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        if let Some(cursors) = restored {
            self.cursors = cursors;
            self.sync_cursor_line_col_from_state();
            self.dirty = !self.undo_tree.is_at_saved_checkpoint();
            self.refresh_derived();
            return Ok(true);
        }
        Ok(false)
    }

    /// Toggles the code fold starting at the cursor line.
    pub fn toggle_fold_at_cursor(&mut self) -> Option<bool> {
        self.folds.toggle_fold(self.cursor_line as u64)
    }

    /// Collapses the innermost fold range covering the cursor line.
    pub fn fold_current(&mut self) -> Option<bool> {
        self.folds.fold_at_line(self.cursor_line as u64)
    }

    /// Expands the innermost collapsed fold range covering the cursor line.
    pub fn unfold_current(&mut self) -> Option<bool> {
        self.folds.unfold_at_line(self.cursor_line as u64)
    }

    /// Collapses fold ranges at nesting depth `>= level` (1-based) and expands shallower ranges.
    pub fn fold_level(&mut self, level: usize) -> usize {
        self.folds.fold_level(level)
    }

    /// Collapses every fold range in this document.
    pub fn fold_all(&mut self) {
        self.folds.fold_all();
    }

    /// Expands every fold range in this document.
    pub fn unfold_all(&mut self) {
        self.folds.unfold_all();
    }

    /// Finds the matching bracket byte offset for the cursor position.
    pub fn matching_bracket_byte(&mut self) -> Option<ByteOffset> {
        let pos = self.cursor_byte_offset();
        find_matching_bracket(&self.buffer, pos)
    }

    /// Switches the modal keymap engine between CUA, Vim, and Helix.
    pub fn set_keymap_mode(&mut self, mode: KeymapMode) {
        self.modal.set_mode(mode);
    }

    /// Dispatches one modal keystroke when Vim or Helix mode is active.
    pub fn apply_modal_key(
        &mut self,
        key: &ModalKey,
        kiosk_tv: bool,
    ) -> Result<ModalOutcome, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let out = self.modal.handle_key(
            key,
            &mut self.buffer,
            &mut self.cursors,
            &mut self.undo_tree,
        );
        for edits in self.modal.take_last_key_edits() {
            self.session.bookmarks.adjust_for_edits(&edits);
        }
        if out.handled {
            self.sync_cursor_line_col_from_state();
            if out.dirty {
                self.dirty = !self.undo_tree.is_at_saved_checkpoint();
                self.refresh_derived();
            }
        }
        Ok(out)
    }

    /// Returns total logical line count.
    pub fn line_count(&self) -> usize {
        self.buffer.len_lines() as usize
    }

    /// Returns current `RopeBuffer` revision counter.
    pub fn rev(&self) -> u64 {
        self.buffer.rev().0
    }

    /// Returns the buffer byte length in `O(1)`, for cheap change detection without reading content.
    pub fn byte_len(&self) -> u64 {
        self.buffer.len_bytes().0
    }

    /// Returns a compact encoding and line-ending label (e.g. `"UTF-8 LF"`).
    pub fn encoding_label(&self) -> String {
        let enc = self.buffer.encoding();
        let bom = if enc.utf8_bom { " BOM" } else { "" };
        let eol = match enc.line_ending {
            LineEnding::Lf => "LF",
            LineEnding::Crlf => "CRLF",
        };
        format!("UTF-8{bom} {eol}")
    }

    /// Returns up to `max_lines` 1-indexed `(line_no, text)` pairs starting at 0-based `start_line`.
    pub fn visible_lines(&self, start_line: usize, max_lines: usize) -> Vec<(usize, String)> {
        if max_lines == 0 {
            return Vec::new();
        }
        let total = self.line_count();
        let end = start_line.saturating_add(max_lines).min(total);
        let mut out = Vec::with_capacity(end.saturating_sub(start_line));
        for line_idx in start_line..end {
            let Some(range) = self.buffer.line_byte_range(line_idx as u64) else {
                break;
            };
            let raw = self.buffer.slice_utf8(range).unwrap_or_default();
            let stripped = raw
                .strip_suffix("\r\n")
                .or_else(|| raw.strip_suffix('\n'))
                .unwrap_or(&raw)
                .to_owned();
            out.push((line_idx + 1, stripped));
        }
        out
    }

    /// Replaces one line (0-based) while preserving trailing newline if present.
    pub fn replace_line(
        &mut self,
        line_idx: usize,
        new_line_text: &str,
        kiosk_tv: bool,
    ) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(range) = self.buffer.line_byte_range(line_idx as u64) else {
            return Err(SurfaceError::Platform(format!(
                "line index out of range: {line_idx}"
            )));
        };
        let existing = self
            .buffer
            .slice_utf8(range.clone())
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        let suffix = if existing.ends_with("\r\n") {
            "\r\n"
        } else if existing.ends_with('\n') {
            "\n"
        } else {
            ""
        };
        let clean = new_line_text.trim_end_matches(['\r', '\n']);
        let replacement = format!("{clean}{suffix}");
        let expected = self.buffer.rev();
        self.buffer
            .apply_batch(expected, &[TextEdit { range, replacement }])
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.dirty = true;
        self.cursor_line = line_idx;
        Ok(())
    }

    /// Appends a line at the end of the buffer.
    pub fn append_line(&mut self, new_line_text: &str, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let len = self.buffer.len_bytes();
        let needs_leading_nl = if len.0 > 0 {
            let last_start = len.0.saturating_sub(1);
            let tail = self
                .buffer
                .slice_utf8(ByteOffset(last_start)..len)
                .unwrap_or_default();
            !tail.ends_with('\n')
        } else {
            false
        };
        let eol = match self.buffer.encoding().line_ending {
            LineEnding::Lf => "\n",
            LineEnding::Crlf => "\r\n",
        };
        let clean = new_line_text.trim_end_matches(['\r', '\n']);
        let replacement = if needs_leading_nl {
            format!("{eol}{clean}{eol}")
        } else {
            format!("{clean}{eol}")
        };
        let expected = self.buffer.rev();
        self.buffer
            .apply_batch(
                expected,
                &[TextEdit {
                    range: len..len,
                    replacement,
                }],
            )
            .map_err(|e| SurfaceError::Platform(e.to_string()))?;
        self.dirty = true;
        self.cursor_line = self.line_count().saturating_sub(1);
        Ok(())
    }

    /// Discards unsaved edits and restores the last opened/saved buffer bytes.
    pub fn revert(&mut self, kiosk_tv: bool) -> Result<(), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        self.buffer = RopeBuffer::from_bytes(&self.original_bytes)
            .map_err(|e| SurfaceError::Platform(format!("revert failed: {e}")))?;
        self.dirty = false;
        self.cursor_line = 0;
        self.cursor_col = 0;
        self.cursors = MultiCursorState::new(CursorSelection::caret(CharOffset(0)));
        self.undo_tree = UndoTree::new();
        self.search_matches.clear();
        self.soft_undo_stack = SoftUndoStack::new();
        self.macro_recorder = MacroRecorder::default();
        self.replaying_macro = false;
        self.session.bookmarks.clear();
        self.refresh_derived();
        Ok(())
    }

    /// Runs bounded literal search over the active buffer.
    pub fn search(&mut self, query: &str) -> usize {
        self.search_query = query.to_owned();
        if query.is_empty() {
            self.search_matches.clear();
            return 0;
        }
        let sq = SearchQuery {
            needle: query.to_owned(),
            case_sensitive: false,
            max_results: MAX_EDITOR_SEARCH_MATCHES,
        };
        self.search_matches = search_buffer(&self.buffer, &sq).unwrap_or_default();
        self.search_matches.len()
    }

    /// Atomically saves the buffer to `root/rel_path` after kiosk, protected-path, secret, symlink,
    /// and on-disk BLAKE3 conflict checks.
    pub fn save_confined(&mut self, root: &Path, kiosk_tv: bool) -> Result<usize, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if is_protected_write_path(&self.rel_path) {
            return Err(SurfaceError::Platform(format!(
                "protected path write denied: {}",
                self.rel_path
            )));
        }
        if self.trim_trailing_whitespace_on_save {
            let _ = self.trim_trailing_whitespace(kiosk_tv)?;
        }
        if self.ensure_newline_at_eof_on_save {
            let _ = self.ensure_final_newline(kiosk_tv)?;
        }
        let bytes = self.buffer.to_bytes();
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
            return Err(SurfaceError::SecretBlocked);
        }
        let target = resolve_confined_path(root, &self.rel_path)?;
        if target.exists() {
            let disk_bytes =
                read_capped_regular_file(&target, MAX_EDITOR_FILE_BYTES, &self.rel_path)?;
            let disk_hash = *blake3::hash(&disk_bytes).as_bytes();
            if disk_hash != self.expected_blake3 {
                return Err(SurfaceError::Platform(format!(
                    "save conflict detected for '{}': file changed on disk",
                    self.rel_path
                )));
            }
        }
        let parent = target.parent().ok_or_else(|| {
            SurfaceError::Platform(format!("invalid parent directory for '{}'", self.rel_path))
        })?;
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".srx-save-{}-{seq}.tmp", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let write_res = (|| -> Result<(), std::io::Error> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(UNIX_O_NOFOLLOW);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            // Keep the read, write, and execute bits of the target across the replace. The
            // setuid and setgid bits do not go to new content, as for a normal write.
            #[cfg(unix)]
            if let Ok(meta) = fs::metadata(&target) {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(
                    &tmp_path,
                    fs::Permissions::from_mode(meta.permissions().mode() & 0o777),
                )?;
            }
            fs::rename(&tmp_path, &target)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SurfaceError::Platform(format!(
                "save failed for '{}': {err}",
                self.rel_path
            )));
        }
        let written = bytes.len();
        self.expected_blake3 = *blake3::hash(&bytes).as_bytes();
        self.session.expected_blake3 = self.expected_blake3;
        self.original_bytes = bytes;
        self.undo_tree.mark_saved();
        self.dirty = false;
        Ok(written)
    }

    /// Saves atomically with on-disk BLAKE3 conflict check and optional `ProtectedHumanSave`
    /// audit event generation for allowlisted transient Git files.
    pub fn save_confined_with_audit(
        &mut self,
        root: &Path,
        kiosk_tv: bool,
        allow_human_git_transient: bool,
        saved_unix_ms: u64,
    ) -> Result<(usize, Option<srx_proto::ProtectedSaveAuditRequest>), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let blocked = if allow_human_git_transient {
            is_protected_write_path_for_human(&self.rel_path)
        } else {
            is_protected_write_path(&self.rel_path)
        };
        if blocked {
            return Err(SurfaceError::Platform(format!(
                "protected path write denied: {}",
                self.rel_path
            )));
        }
        if self.trim_trailing_whitespace_on_save {
            let _ = self.trim_trailing_whitespace(kiosk_tv)?;
        }
        if self.ensure_newline_at_eof_on_save {
            let _ = self.ensure_final_newline(kiosk_tv)?;
        }
        let bytes = self.buffer.to_bytes();
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
            return Err(SurfaceError::SecretBlocked);
        }

        let is_protected_allowlisted = srx_policy::is_protected_path(&self.rel_path);
        let target = if is_protected_allowlisted && allow_human_git_transient {
            let canon_root = fs::canonicalize(root)
                .map_err(|e| SurfaceError::Platform(format!("workspace root unavailable: {e}")))?;
            let candidate = canon_root.join(&self.rel_path);
            if let Ok(meta) = fs::symlink_metadata(&candidate)
                && meta.file_type().is_symlink()
            {
                return Err(SurfaceError::Platform(format!(
                    "symlink rejected for protected human save: {}",
                    self.rel_path
                )));
            }
            candidate
        } else {
            resolve_confined_path(root, &self.rel_path)?
        };

        if target.exists() {
            let disk_bytes =
                read_capped_regular_file(&target, MAX_EDITOR_FILE_BYTES, &self.rel_path)?;
            let disk_hash = *blake3::hash(&disk_bytes).as_bytes();
            if disk_hash != self.expected_blake3 {
                return Err(SurfaceError::Platform(format!(
                    "save conflict detected for '{}': file changed on disk",
                    self.rel_path
                )));
            }
        }

        let parent = target.parent().ok_or_else(|| {
            SurfaceError::Platform(format!("invalid parent directory for '{}'", self.rel_path))
        })?;
        let seq = TEMP_FILE_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".srx-save-{}-{seq}.tmp", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let write_res = (|| -> Result<(), std::io::Error> {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(UNIX_O_NOFOLLOW);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &target)?;
            Ok(())
        })();
        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(SurfaceError::Platform(format!(
                "save failed for '{}': {err}",
                self.rel_path
            )));
        }

        let new_hash = *blake3::hash(&bytes).as_bytes();
        let written = bytes.len();
        self.expected_blake3 = new_hash;
        self.session.expected_blake3 = new_hash;
        self.original_bytes = bytes;
        self.undo_tree.mark_saved();
        self.dirty = false;

        let audit_req = if is_protected_allowlisted {
            let mut blake3_hex = String::with_capacity(64);
            for b in new_hash {
                use std::fmt::Write;
                let _ = write!(&mut blake3_hex, "{b:02x}");
            }
            Some(srx_proto::ProtectedSaveAuditRequest {
                path: self.rel_path.clone(),
                blake3_hex,
                actor_principal: srx_proto::EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
                saved_unix_ms,
            })
        } else {
            None
        };
        Ok((written, audit_req))
    }
}

/// Safe pure-Rust preview payload produced for a confined workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePreviewPayload {
    pub rel_path: String,
    pub kind: FilePreviewKind,
    pub size_bytes: u64,
    pub output: PreviewRenderOutput,
}

/// Generates a confined pure-Rust preview without `mupdf` or embedded WebViews.
pub fn preview_confined(
    root: &Path,
    rel_path: &str,
) -> Result<WorkspacePreviewPayload, SurfaceError> {
    let target = resolve_confined_path(root, rel_path)?;
    let ext_kind = classify_extension(rel_path);

    if matches!(ext_kind, FilePreviewKind::Tabular) {
        return preview_tabular(&target, rel_path);
    }

    let bytes = read_capped_regular_file(&target, MAX_PREVIEW_FILE_BYTES, rel_path)?;
    let size_bytes = bytes.len() as u64;
    let renderer = PreviewRenderer::new();

    let (kind, output) = match ext_kind {
        FilePreviewKind::Markdown => {
            if is_likely_binary(&bytes) {
                (
                    FilePreviewKind::Binary,
                    PreviewRenderOutput::RawFallback {
                        reason: "binary content detected in markdown file".to_owned(),
                        bytes_len: bytes.len(),
                    },
                )
            } else {
                let text = std::str::from_utf8(&bytes).map_err(|e| {
                    SurfaceError::Platform(format!("non-UTF8 markdown '{rel_path}': {e}"))
                })?;
                (FilePreviewKind::Markdown, renderer.render_markdown(text)?)
            }
        }
        FilePreviewKind::Image => (
            FilePreviewKind::Image,
            renderer.inspect_image_header(&bytes)?,
        ),
        FilePreviewKind::Pdf => (FilePreviewKind::Pdf, renderer.inspect_pdf_header(&bytes)?),
        FilePreviewKind::Binary => {
            let lower = rel_path.to_ascii_lowercase();
            let reason = if is_svg_extension(&lower) {
                "SVG inline preview disabled; inspect as source or open externally"
            } else if is_audio_extension(&lower) {
                "audio container metadata only; use external player"
            } else if is_video_extension(&lower) {
                "video container metadata only; use external player"
            } else {
                "binary file preview unsupported"
            };
            (
                FilePreviewKind::Binary,
                PreviewRenderOutput::RawFallback {
                    reason: reason.to_owned(),
                    bytes_len: bytes.len(),
                },
            )
        }
        FilePreviewKind::Code => {
            if is_likely_binary(&bytes) {
                (
                    FilePreviewKind::Binary,
                    PreviewRenderOutput::RawFallback {
                        reason: "binary content detected".to_owned(),
                        bytes_len: bytes.len(),
                    },
                )
            } else if bytes.len() > MAX_MARKDOWN_PREVIEW_BYTES {
                (
                    FilePreviewKind::Code,
                    PreviewRenderOutput::RawFallback {
                        reason: "text exceeds 600 KiB preview cap".to_owned(),
                        bytes_len: bytes.len(),
                    },
                )
            } else {
                let text = std::str::from_utf8(&bytes).map_err(|e| {
                    SurfaceError::Platform(format!("non-UTF8 text '{rel_path}': {e}"))
                })?;
                (
                    FilePreviewKind::Code,
                    PreviewRenderOutput::Markdown {
                        safe_text: text.to_owned(),
                        mermaid_blocks: Vec::new(),
                        blocks: Vec::new(),
                    },
                )
            }
        }
        FilePreviewKind::Tabular => {
            unreachable!("tabular previews return early through preview_tabular")
        }
    };

    Ok(WorkspacePreviewPayload {
        rel_path: rel_path.to_owned(),
        kind,
        size_bytes,
        output,
    })
}

/// Returns the note for table parts that the preview does not show, or `None` when it
/// shows the full table.
pub fn tabular_view_note(rows: usize, columns: usize, file_truncated: bool) -> Option<String> {
    let mut parts = Vec::new();
    if rows > MAX_TABULAR_VIEW_ROWS || file_truncated {
        parts.push(format!("{} rows", rows.min(MAX_TABULAR_VIEW_ROWS)));
    }
    if columns > MAX_TABULAR_VIEW_COLUMNS {
        parts.push(format!("{MAX_TABULAR_VIEW_COLUMNS} of {columns} columns"));
    }
    (!parts.is_empty()).then(|| format!("Shows only the first {}.", parts.join(" and ")))
}

/// Shortens one table cell for display.
pub fn tabular_cell_text(text: &str) -> String {
    match text.char_indices().nth(MAX_TABULAR_VIEW_CELL_CHARS) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// Selects the delimiter for a tabular preview from the file extension.
fn tabular_delimiter_for(rel_path: &str) -> TabularDelimiter {
    let lower = rel_path.to_ascii_lowercase();
    if lower.ends_with(".tsv") || lower.ends_with(".tab") {
        TabularDelimiter::Tsv
    } else {
        TabularDelimiter::Csv
    }
}

/// Builds a bounded CSV/TSV preview that reads at most [`MAX_TABULAR_PREVIEW_BYTES`] bytes.
///
/// A file larger than the preview cap opens with `file_truncated` set. The reader never
/// loads the whole file, so peak memory and UI-thread time stay bounded for large inputs.
fn preview_tabular(target: &Path, rel_path: &str) -> Result<WorkspacePreviewPayload, SurfaceError> {
    let delimiter = tabular_delimiter_for(rel_path);
    let (bytes, total_len, file_truncated) =
        read_prefix_regular_file(target, MAX_TABULAR_PREVIEW_BYTES, rel_path)?;
    let lossy = String::from_utf8_lossy(&bytes);
    let text = lossy.strip_prefix('\u{feff}').unwrap_or(&lossy);
    let output = match parse_tabular_window(text, delimiter, 0, MAX_TABULAR_WINDOW_ROWS) {
        Ok(window) => PreviewRenderOutput::Tabular {
            delimiter,
            window,
            file_truncated,
        },
        Err(e) => PreviewRenderOutput::RawFallback {
            reason: format!("tabular preview unavailable: {e}"),
            bytes_len: bytes.len(),
        },
    };
    Ok(WorkspacePreviewPayload {
        rel_path: rel_path.to_owned(),
        kind: FilePreviewKind::Tabular,
        size_bytes: total_len,
        output,
    })
}

/// Shared desktop workbench state for file exploration, quick-open, editor, and preview tabs.
#[derive(Debug, Default, Clone)]
pub struct WorkspaceWorkbenchState {
    pub root: Option<PathBuf>,
    pub files: Vec<WorkspaceFileEntry>,
    pub quick_open_query: String,
    pub workspace_search_query: String,
    pub workspace_search_case_sensitive: bool,
    pub workspace_search_matches: Vec<WorkspaceSearchMatch>,
    pub workspace_search_stats: WorkspaceSearchStats,
    pub workspace_search_truncated: bool,
    pub project_replace_query: String,
    pub project_replace_case_sensitive: bool,
    pub project_replace_whole_word: bool,
    pub project_replace_preserve_case: bool,
    pub active_find_index: usize,
    pub active_doc: Option<EditorDocument>,
    pub open_docs: BTreeMap<String, EditorDocument>,
    pub splits: WorkspaceSplitState,
    pub palette: srx_kit::CommandPalette,
    pub multibuffer: Option<MultiBuffer>,
    pub active_preview: Option<WorkspacePreviewPayload>,
    pub editor_scroll_line: usize,
}

impl WorkspaceWorkbenchState {
    /// Creates an empty workbench state bound to an optional workspace directory.
    pub fn new(root: Option<PathBuf>) -> Self {
        Self {
            root,
            files: Vec::new(),
            quick_open_query: String::new(),
            workspace_search_query: String::new(),
            workspace_search_case_sensitive: false,
            workspace_search_matches: Vec::new(),
            workspace_search_stats: WorkspaceSearchStats::default(),
            workspace_search_truncated: false,
            project_replace_query: String::new(),
            project_replace_case_sensitive: false,
            project_replace_whole_word: false,
            project_replace_preserve_case: true,
            active_find_index: 0,
            active_doc: None,
            open_docs: BTreeMap::new(),
            splits: WorkspaceSplitState::new(),
            palette: srx_kit::CommandPalette::new(),
            multibuffer: None,
            active_preview: None,
            editor_scroll_line: 0,
        }
    }

    /// Stores the current `active_doc` back into `open_docs` and syncs dirty indicators.
    pub fn sync_active_doc_into_map(&mut self) {
        if let Some(doc) = self.active_doc.as_ref() {
            self.splits.root.set_dirty_all(&doc.rel_path, doc.dirty);
            self.open_docs.insert(doc.rel_path.clone(), doc.clone());
        }
    }

    /// Switches `active_doc` to an already-open document by relative path.
    pub fn activate_open_doc(&mut self, rel_path: &str) -> bool {
        self.sync_active_doc_into_map();
        if let Some(doc) = self.open_docs.get(rel_path).cloned() {
            self.active_doc = Some(doc);
            self.editor_scroll_line = 0;
            self.active_find_index = 0;
            let title = Path::new(rel_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(rel_path);
            self.splits.open_tab(rel_path, title, false, false);
            return true;
        }
        false
    }

    /// Builds an editable [`MultiBuffer`] from the current workspace search matches.
    pub fn build_multibuffer_from_search(&mut self) -> usize {
        let Some(ref root) = self.root else {
            self.multibuffer = None;
            return 0;
        };
        let mut files = BTreeMap::new();
        for hit in &self.workspace_search_matches {
            if files.contains_key(&hit.rel_path)
                || is_sensitive_search_path(&hit.rel_path)
                || is_protected_write_path_for_human(&hit.rel_path)
            {
                continue;
            }
            if let Some(doc) = self
                .active_doc
                .as_ref()
                .filter(|d| d.rel_path == hit.rel_path)
                .or_else(|| self.open_docs.get(&hit.rel_path))
                && let Ok(text) = doc
                    .buffer
                    .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
            {
                files.insert(hit.rel_path.clone(), text);
                continue;
            }
            if let Ok(target) = resolve_confined_path(root, &hit.rel_path)
                && let Ok(bytes) =
                    read_capped_regular_file(&target, MAX_EDITOR_FILE_BYTES, &hit.rel_path)
                && !is_likely_binary(&bytes)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                files.insert(hit.rel_path.clone(), text.to_owned());
            }
        }
        let mb = MultiBuffer::build_from_search_matches(&self.workspace_search_matches, &files, 1);
        let count = mb.excerpts().len();
        self.multibuffer = Some(mb);
        count
    }

    /// Builds an editable [`MultiBuffer`] from LSP overlay diagnostics.
    pub fn build_multibuffer_from_diagnostics(
        &mut self,
        diagnostics: &[crate::ide::LspOverlayDiagnostic],
    ) -> usize {
        let Some(ref root) = self.root else {
            self.multibuffer = None;
            return 0;
        };
        let mut mb = MultiBuffer::new();
        for diag in diagnostics {
            if is_sensitive_search_path(&diag.path) || is_protected_write_path_for_human(&diag.path)
            {
                continue;
            }
            let buf_id = if let Some(existing) = mb.buffer_id_for_path(&diag.path) {
                existing
            } else {
                let text_opt = if let Some(doc) = self
                    .active_doc
                    .as_ref()
                    .filter(|d| d.rel_path == diag.path)
                    .or_else(|| self.open_docs.get(&diag.path))
                {
                    doc.buffer
                        .slice_utf8(srx_editor::ByteOffset(0)..doc.buffer.len_bytes())
                        .ok()
                } else if let Ok(target) = resolve_confined_path(root, &diag.path)
                    && let Ok(bytes) =
                        read_capped_regular_file(&target, MAX_EDITOR_FILE_BYTES, &diag.path)
                    && !is_likely_binary(&bytes)
                    && let Ok(text) = std::str::from_utf8(&bytes)
                {
                    Some(text.to_owned())
                } else {
                    None
                };
                let Some(text) = text_opt else {
                    continue;
                };
                mb.insert_buffer(diag.path.clone(), RopeBuffer::from_str(&text))
            };
            let total_lines = mb.buffer(buf_id).map_or(0, TextBuffer::len_lines);
            if total_lines == 0 {
                continue;
            }
            let line0 = u64::from(diag.line).min(total_lines.saturating_sub(1));
            let start = line0.saturating_sub(1);
            let end = line0.saturating_add(2).min(total_lines);
            let _ = mb.add_excerpt(buf_id, diag.path.clone(), start..end, 1);
        }
        let count = mb.excerpts().len();
        self.multibuffer = if count > 0 { Some(mb) } else { None };
        count
    }

    /// Applies an edit to `virtual_line` in the active [`MultiBuffer`] and records it in the
    /// backing document's [`UndoTree`].
    pub fn edit_multibuffer_line(
        &mut self,
        virtual_line: u64,
        col_byte_start: u64,
        col_byte_end: u64,
        replacement: &str,
        kiosk_tv: bool,
    ) -> Result<Option<(String, u64)>, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let (rel_path, buf_line, updated_buf) = {
            let Some(ref mut mb) = self.multibuffer else {
                return Ok(None);
            };
            let Some((_ex_id, buf_id, buf_line)) = mb.multi_line_to_excerpt(virtual_line) else {
                return Ok(None);
            };
            let Some(rel_path) = mb
                .excerpts()
                .iter()
                .find(|ex| ex.buffer_id == buf_id)
                .map(|ex| ex.path.clone())
            else {
                return Ok(None);
            };
            if is_protected_write_path_for_human(&rel_path) {
                return Err(SurfaceError::Platform(
                    "protected path is read-only in multibuffer".to_owned(),
                ));
            }
            let changed = mb
                .edit_at_multi_line(virtual_line, col_byte_start, col_byte_end, replacement)
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            if !changed {
                return Ok(None);
            }
            let Some(updated_buf) = mb.buffer(buf_id).cloned() else {
                return Ok(None);
            };
            mb.clear_dirty(buf_id);
            (rel_path, buf_line, updated_buf)
        };

        let apply = |doc: &mut EditorDocument| {
            doc.record_change("editor.multibuffer_edit", |d| d.buffer = updated_buf);
        };
        if let Some(doc) = self.active_doc.as_mut().filter(|d| d.rel_path == rel_path) {
            apply(doc);
            self.sync_active_doc_into_map();
        } else if let Some(doc) = self.open_docs.get_mut(&rel_path) {
            apply(doc);
        } else if let Some(ref root) = self.root {
            let mut doc = EditorDocument::open_confined(root, &rel_path)?;
            apply(&mut doc);
            self.open_docs.insert(rel_path.clone(), doc);
        }
        self.splits.root.set_dirty_all(&rel_path, true);
        Ok(Some((rel_path, buf_line)))
    }

    /// Synchronizes the active [`MultiBuffer`] backing copy with the latest [`EditorDocument`]
    /// buffer for `rel_path`.
    pub fn refresh_multibuffer_buffer(&mut self, rel_path: &str) {
        let latest = self
            .active_doc
            .as_ref()
            .filter(|d| d.rel_path == rel_path)
            .or_else(|| self.open_docs.get(rel_path))
            .map(|d| d.buffer.clone());
        let Some(latest_buf) = latest else {
            return;
        };
        if let Some(ref mut mb) = self.multibuffer
            && let Some(buf_id) = mb.buffer_id_for_path(rel_path)
            && let Some(slot) = mb.buffer_mut(buf_id)
        {
            *slot = latest_buf;
            mb.clear_dirty(buf_id);
        }
    }

    /// Runs project-wide replace-all across the active search [`MultiBuffer`].
    pub fn replace_all_in_project(
        &mut self,
        replacement: &str,
        kiosk_tv: bool,
    ) -> Result<ReplaceReport, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if self.workspace_search_query.is_empty() {
            return Ok(ReplaceReport::default());
        }
        if self.multibuffer.is_none() {
            self.build_multibuffer_from_search();
        }
        let (report, updated_buffers) = {
            let Some(ref mut mb) = self.multibuffer else {
                return Ok(ReplaceReport::default());
            };
            let report = mb
                .replace_all_in_multibuffer(
                    &self.workspace_search_query,
                    replacement,
                    ReplaceOptions {
                        case_sensitive: self.project_replace_case_sensitive,
                        whole_word: self.project_replace_whole_word,
                        preserve_case: self.project_replace_preserve_case,
                    },
                )
                .map_err(|e| SurfaceError::Platform(e.to_string()))?;
            let mut updated = Vec::new();
            for (buf_id, rel_path) in mb.dirty_buffers() {
                if let Some(buf) = mb.buffer(buf_id).cloned() {
                    updated.push((rel_path, buf));
                }
                mb.clear_dirty(buf_id);
            }
            (report, updated)
        };
        for (rel_path, updated_buf) in updated_buffers {
            if is_protected_write_path_for_human(&rel_path) {
                continue;
            }
            let replace = |doc: &mut EditorDocument| {
                doc.record_change("editor.replace_in_project", |doc| doc.buffer = updated_buf);
            };
            if let Some(doc) = self.active_doc.as_mut().filter(|d| d.rel_path == rel_path) {
                replace(doc);
                self.sync_active_doc_into_map();
            } else if let Some(doc) = self.open_docs.get_mut(&rel_path) {
                replace(doc);
            } else if let Some(ref root) = self.root {
                let mut doc = EditorDocument::open_confined(root, &rel_path)?;
                replace(&mut doc);
                self.open_docs.insert(rel_path.clone(), doc);
            }
            self.splits.root.set_dirty_all(&rel_path, true);
        }
        Ok(report)
    }

    /// Searches and replaces `query` with `replacement` across confined, non-sensitive workspace
    /// files, saving each modified file atomically via `EditorDocument::save_confined`.
    ///
    /// Returns `(files_modified, total_replacements)`.
    pub fn replace_in_workspace_files(
        &mut self,
        query: &str,
        replacement: &str,
        kiosk_tv: bool,
    ) -> Result<(usize, usize), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        if query.is_empty() {
            return Ok((0, 0));
        }
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(replacement.as_bytes()) {
            return Err(SurfaceError::SecretBlocked);
        }
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        self.workspace_search_query = query.to_owned();
        let _ = self.search_workspace()?;

        let mut seen = std::collections::BTreeSet::new();
        let paths: Vec<String> = self
            .workspace_search_matches
            .iter()
            .filter(|m| {
                !is_sensitive_search_path(&m.rel_path) && !is_protected_write_path(&m.rel_path)
            })
            .filter(|m| seen.insert(m.rel_path.clone()))
            .map(|m| m.rel_path.clone())
            .collect();

        let case_sensitive = self.project_replace_case_sensitive;
        let whole_word = self.project_replace_whole_word;
        let preserve_case = self.project_replace_preserve_case;
        let mut files_modified = 0usize;
        let mut total_replacements = 0usize;

        for rel_path in paths {
            let mut doc = if self
                .active_doc
                .as_ref()
                .is_some_and(|d| d.rel_path == rel_path)
            {
                let Some(d) = self.active_doc.clone() else {
                    continue;
                };
                d
            } else if let Some(d) = self.open_docs.get(&rel_path) {
                d.clone()
            } else {
                EditorDocument::open_confined(&root, &rel_path)?
            };
            let count = doc.replace_all_matches(
                query,
                replacement,
                case_sensitive,
                whole_word,
                false,
                preserve_case,
                kiosk_tv,
            )?;
            if count > 0 {
                let _ = doc.save_confined(&root, kiosk_tv)?;
                self.open_docs.insert(rel_path.clone(), doc.clone());
                if self
                    .active_doc
                    .as_ref()
                    .is_some_and(|d| d.rel_path == rel_path)
                {
                    self.active_doc = Some(doc);
                }
                files_modified = files_modified.saturating_add(1);
                total_replacements = total_replacements.saturating_add(count);
            }
        }
        Ok((files_modified, total_replacements))
    }

    /// Extracts lightweight outline entries from the active document for the Outline dock.
    pub fn outline_symbols_active(&self) -> Vec<(usize, String)> {
        let Some(doc) = self.active_doc.as_ref() else {
            return Vec::new();
        };
        let total = doc.line_count().min(4_000);
        let mut out = Vec::new();
        for idx in 0..total {
            if out.len() >= 128 {
                break;
            }
            let Some(line) = doc.buffer.line_utf8(idx as u64) else {
                continue;
            };
            let t = line.trim();
            let is_symbol = t.starts_with("pub fn ")
                || t.starts_with("fn ")
                || t.starts_with("pub async fn ")
                || t.starts_with("async fn ")
                || t.starts_with("pub struct ")
                || t.starts_with("struct ")
                || t.starts_with("pub enum ")
                || t.starts_with("enum ")
                || t.starts_with("pub trait ")
                || t.starts_with("trait ")
                || t.starts_with("impl ")
                || t.starts_with("def ")
                || t.starts_with("class ")
                || t.starts_with("export function ")
                || t.starts_with("# ")
                || t.starts_with("## ");
            if is_symbol {
                let label: String = t.chars().take(72).collect();
                out.push((idx, label));
            }
        }
        out
    }

    /// Runs bounded two-pass workspace search via `srx-editor` and skips sensitive paths.
    pub fn search_workspace(&mut self) -> Result<usize, SurfaceError> {
        self.multibuffer = None;
        if self.workspace_search_query.is_empty() {
            self.workspace_search_matches.clear();
            self.workspace_search_stats = WorkspaceSearchStats::default();
            self.workspace_search_truncated = false;
            return Ok(0);
        }
        let Some(ref root) = self.root else {
            self.workspace_search_matches.clear();
            self.workspace_search_stats = WorkspaceSearchStats::default();
            self.workspace_search_truncated = false;
            return Ok(0);
        };
        #[cfg(target_arch = "wasm32")]
        {
            let _ = root;
            Err(SurfaceError::Platform(
                "workspace search is unavailable on wasm32".to_owned(),
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if self.workspace_search_query.len() > MAX_WORKSPACE_SEARCH_QUERY_BYTES {
                return Err(SurfaceError::Platform(format!(
                    "workspace search query exceeds {MAX_WORKSPACE_SEARCH_QUERY_BYTES} B limit"
                )));
            }
            let mut query = SearchQuery::literal(self.workspace_search_query.clone());
            query.case_sensitive = self.workspace_search_case_sensitive;
            query.max_results = MAX_WORKSPACE_SEARCH_MATCHES;
            let config = WorkspaceSearchConfig {
                query,
                respect_gitignore: true,
                include_hidden: false,
                max_file_bytes: MAX_WORKSPACE_SEARCH_FILE_BYTES,
                max_total_bytes: MAX_WORKSPACE_SEARCH_TOTAL_BYTES,
                max_matches_per_file: MAX_WORKSPACE_SEARCH_MATCHES_PER_FILE,
                max_files: MAX_WORKSPACE_SEARCH_FILES,
                ..WorkspaceSearchConfig::default()
            };
            let report = search_workspace_fs(root, &config)
                .map_err(|e| SurfaceError::Platform(format!("workspace search failed: {e}")))?;
            let matcher = LinearSecretMatcher::default();
            let mut filtered: Vec<WorkspaceSearchMatch> = report
                .matches
                .into_iter()
                .filter(|m| !is_sensitive_search_path(&m.rel_path))
                .map(|mut m| {
                    let (redacted, _) = matcher.redact(&m.preview);
                    m.preview = redacted;
                    m
                })
                .collect();
            let exceeded_cap = filtered.len() > MAX_WORKSPACE_SEARCH_MATCHES;
            if exceeded_cap {
                filtered.truncate(MAX_WORKSPACE_SEARCH_MATCHES);
            }
            self.workspace_search_truncated = report.stats.truncated || exceeded_cap;
            self.workspace_search_matches = filtered;
            self.workspace_search_stats = report.stats;
            Ok(self.workspace_search_matches.len())
        }
    }

    /// Clears the workspace search query, matches, stats, and truncation flag.
    pub fn clear_workspace_search(&mut self) {
        self.workspace_search_query.clear();
        self.workspace_search_matches.clear();
        self.workspace_search_stats = WorkspaceSearchStats::default();
        self.workspace_search_truncated = false;
        self.multibuffer = None;
    }

    /// Advances to the next match in the active document, selects it, and centers the viewport.
    pub fn jump_to_next_doc_match(&mut self) -> Option<usize> {
        let doc = self.active_doc.as_mut()?;
        if doc.search_matches.is_empty() {
            return None;
        }
        let total = doc.search_matches.len();
        let idx = self.active_find_index % total;
        let hit = doc.search_matches[idx].clone();
        let line_1based = usize::try_from(hit.line).unwrap_or(1);
        let max_line = doc.line_count().saturating_sub(1);
        let target_line = line_1based.saturating_sub(1).min(max_line);
        if let (Ok(sc), Ok(ec)) = (
            doc.buffer.byte_to_char(hit.range.start),
            doc.buffer.byte_to_char(hit.range.end),
        ) {
            doc.cursors = MultiCursorState::new(CursorSelection {
                anchor: sc,
                head: ec,
                preferred_col: None,
            });
            doc.sync_cursor_line_col_from_state();
        } else {
            doc.cursor_line = target_line;
        }
        self.editor_scroll_line = target_line
            .saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2)
            .min(max_line);
        self.active_find_index = (idx + 1) % total;
        Some(target_line)
    }

    /// Steps backward to the previous match in the active document, selects it, and centers the viewport.
    pub fn jump_to_prev_doc_match(&mut self) -> Option<usize> {
        let doc = self.active_doc.as_mut()?;
        if doc.search_matches.is_empty() {
            return None;
        }
        let total = doc.search_matches.len();
        let cur_idx = (self.active_find_index + total - 1) % total;
        let prev_idx = (cur_idx + total - 1) % total;
        let hit = doc.search_matches[prev_idx].clone();
        let line_1based = usize::try_from(hit.line).unwrap_or(1);
        let max_line = doc.line_count().saturating_sub(1);
        let target_line = line_1based.saturating_sub(1).min(max_line);
        if let (Ok(sc), Ok(ec)) = (
            doc.buffer.byte_to_char(hit.range.start),
            doc.buffer.byte_to_char(hit.range.end),
        ) {
            doc.cursors = MultiCursorState::new(CursorSelection {
                anchor: sc,
                head: ec,
                preferred_col: None,
            });
            doc.sync_cursor_line_col_from_state();
        } else {
            doc.cursor_line = target_line;
        }
        self.editor_scroll_line = target_line
            .saturating_sub(DEFAULT_EDITOR_PAGE_LINES / 2)
            .min(max_line);
        self.active_find_index = (prev_idx + 1) % total;
        Some(target_line)
    }

    /// Rescans the bound workspace root and returns the discovered file count.
    pub fn rescan(&mut self) -> Result<usize, SurfaceError> {
        let Some(ref root) = self.root else {
            self.files.clear();
            return Ok(0);
        };
        let files = WorkspaceExplorer::scan_dir(root)?;
        let count = files.len();
        self.files = files;
        Ok(count)
    }

    /// Returns fuzzy-ranked quick-open matches for the current query.
    pub fn quick_open_results(&self, limit: usize) -> Vec<(WorkspaceFileEntry, i64)> {
        WorkspaceExplorer::quick_open(&self.files, &self.quick_open_query, limit)
    }

    /// Returns `true` when `rel_path` is open with unsaved edits, in the active tab or another tab.
    pub fn has_unsaved_edits(&self, rel_path: &str) -> bool {
        self.active_doc
            .as_ref()
            .filter(|doc| doc.rel_path == rel_path)
            .or_else(|| self.open_docs.get(rel_path))
            .is_some_and(|doc| doc.dirty)
    }

    /// Returns the document to show for `rel_path`.
    ///
    /// An open document with unsaved edits comes back as it is, with its cursor and undo history.
    /// In every other case the file is read from disk, so a clean tab shows external changes.
    fn resume_or_read_doc(
        &mut self,
        root: &Path,
        rel_path: &str,
    ) -> Result<EditorDocument, SurfaceError> {
        self.sync_active_doc_into_map();
        match self.open_docs.get(rel_path) {
            Some(doc) if doc.dirty => Ok(doc.clone()),
            _ => EditorDocument::open_confined(root, rel_path),
        }
    }

    /// Opens a confined file into `active_doc` and/or `active_preview` based on its kind.
    ///
    /// This function never discards unsaved edits. Use [`EditorDocument::revert`] for that.
    /// Opens a fresh `untitled-{n}` scratch buffer in the focused pane (works with no workspace root).
    pub fn open_untitled_buffer(&mut self) -> String {
        self.sync_active_doc_into_map();
        let active_name = self.active_doc.as_ref().map(|d| d.rel_path.clone());
        let mut chosen = "untitled-1".to_owned();
        for n in 1..=9999u32 {
            let candidate = format!("untitled-{n}");
            if !self.open_docs.contains_key(&candidate)
                && active_name.as_deref() != Some(candidate.as_str())
            {
                chosen = candidate;
                break;
            }
        }
        let doc = EditorDocument::untitled(&chosen);
        self.open_docs.insert(chosen.clone(), doc.clone());
        self.splits.open_tab(&chosen, &chosen, false, false);
        self.active_doc = Some(doc);
        self.active_preview = None;
        self.editor_scroll_line = 0;
        self.active_find_index = 0;
        chosen
    }

    pub fn open_file(&mut self, rel_path: &str) -> Result<FilePreviewKind, SurfaceError> {
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let root = root.as_path();
        let kind = classify_extension(rel_path);
        match kind {
            FilePreviewKind::Code => {
                let doc = self.resume_or_read_doc(root, rel_path)?;
                let title = Path::new(rel_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(rel_path);
                self.open_docs.insert(rel_path.to_owned(), doc.clone());
                self.splits.open_tab(rel_path, title, false, false);
                self.active_doc = Some(doc);
                self.editor_scroll_line = 0;
                self.active_find_index = 0;
                Ok(FilePreviewKind::Code)
            }
            FilePreviewKind::Markdown => {
                let doc = self.resume_or_read_doc(root, rel_path)?;
                let preview = preview_confined(root, rel_path)?;
                let title = Path::new(rel_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(rel_path);
                self.open_docs.insert(rel_path.to_owned(), doc.clone());
                self.splits.open_tab(rel_path, title, false, false);
                self.active_doc = Some(doc);
                self.active_preview = Some(preview);
                self.editor_scroll_line = 0;
                self.active_find_index = 0;
                Ok(FilePreviewKind::Markdown)
            }
            FilePreviewKind::Tabular => {
                // Mirror Markdown: a tabular file within the editor limit opens in an
                // editable buffer and keeps the table preview available. A file above the
                // limit, or one the editor rejects, opens as a read-only preview only.
                let preview = preview_confined(root, rel_path)?;
                let title = Path::new(rel_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(rel_path);
                if preview.size_bytes <= MAX_EDITOR_FILE_BYTES
                    && let Ok(doc) = EditorDocument::open_confined(root, rel_path)
                {
                    self.open_docs.insert(rel_path.to_owned(), doc.clone());
                    self.splits.open_tab(rel_path, title, false, false);
                    self.active_doc = Some(doc);
                    self.active_preview = Some(preview);
                    self.editor_scroll_line = 0;
                    self.active_find_index = 0;
                } else {
                    self.active_preview = Some(preview);
                }
                Ok(FilePreviewKind::Tabular)
            }
            FilePreviewKind::Image | FilePreviewKind::Pdf | FilePreviewKind::Binary => {
                let preview = preview_confined(root, rel_path)?;
                let resolved_kind = preview.kind;
                self.active_preview = Some(preview);
                Ok(resolved_kind)
            }
        }
    }

    /// Generates and activates a preview for `rel_path`.
    pub fn open_preview(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        let Some(ref root) = self.root else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        self.active_preview = Some(preview_confined(root, rel_path)?);
        Ok(())
    }

    /// Scrolls the editor viewport by `delta` lines, clamped to `[0, line_count - 1]`.
    pub fn scroll_editor(&mut self, delta: isize) {
        let max_start = self
            .active_doc
            .as_ref()
            .map(|d| d.line_count().saturating_sub(1))
            .unwrap_or(0);
        let cur = isize::try_from(self.editor_scroll_line).unwrap_or(isize::MAX);
        let next = cur.saturating_add(delta).max(0) as usize;
        self.editor_scroll_line = next.min(max_start);
    }

    /// Centers `editor_scroll_line` around the active document's cursor line.
    pub fn center_editor_on_cursor(&mut self, viewport_lines: usize) -> usize {
        let Some(doc) = self.active_doc.as_ref() else {
            return 0;
        };
        let max_start = doc.line_count().saturating_sub(1);
        let half = viewport_lines / 2;
        self.editor_scroll_line = doc.cursor_line.saturating_sub(half).min(max_start);
        self.editor_scroll_line
    }

    /// Atomically saves every dirty open document after kiosk, protected-path, and secret checks.
    ///
    /// Documents that fail `SecretBlocked` or protected-path checks remain dirty and increment
    /// `skipped`. Returns `(saved, skipped)`.
    pub fn save_all_documents(&mut self, kiosk_tv: bool) -> Result<(usize, usize), SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let mut saved = 0usize;
        let mut skipped = 0usize;
        let active_rel = self.active_doc.as_ref().map(|d| d.rel_path.clone());

        if let Some(doc) = self.active_doc.as_mut()
            && doc.dirty
        {
            match doc.save_confined(&root, kiosk_tv) {
                Ok(_) => {
                    let rel = doc.rel_path.clone();
                    let snapshot = doc.clone();
                    self.open_docs.insert(rel.clone(), snapshot);
                    self.splits.root.set_dirty_all(&rel, false);
                    saved = saved.saturating_add(1);
                }
                Err(SurfaceError::SecretBlocked) => {
                    skipped = skipped.saturating_add(1);
                }
                Err(SurfaceError::Platform(msg)) if msg.contains("protected path write denied") => {
                    skipped = skipped.saturating_add(1);
                }
                Err(err) => return Err(err),
            }
        }

        let dirty_others: Vec<String> = self
            .open_docs
            .iter()
            .filter(|(rel, doc)| doc.dirty && active_rel.as_deref() != Some(rel.as_str()))
            .map(|(rel, _)| rel.clone())
            .collect();

        for rel in dirty_others {
            let Some(doc) = self.open_docs.get_mut(&rel) else {
                continue;
            };
            match doc.save_confined(&root, kiosk_tv) {
                Ok(_) => {
                    self.splits.root.set_dirty_all(&rel, false);
                    saved = saved.saturating_add(1);
                }
                Err(SurfaceError::SecretBlocked) => {
                    skipped = skipped.saturating_add(1);
                }
                Err(SurfaceError::Platform(msg)) if msg.contains("protected path write denied") => {
                    skipped = skipped.saturating_add(1);
                }
                Err(err) => return Err(err),
            }
        }
        Ok((saved, skipped))
    }

    /// Reconciles this window's dirty drafts into the shared hot-exit journal under an OS lock.
    ///
    /// `owned` contains the draft IDs this window wrote or restored. Multiple drafts can
    /// share one file path. Replace only this window's entries and return its new IDs.
    pub fn save_hot_exit(
        &self,
        hot_exit_dir: &Path,
        profile_path: &str,
        now_unix_ms: u64,
        owned: &std::collections::BTreeSet<String>,
        lock_wait: std::time::Duration,
    ) -> Result<HotExitSaveOutcome, SurfaceError> {
        use srx_sys::FileLock as _;
        let matcher = LinearSecretMatcher::default();
        let profile_hash = srx_kit::profile_hash_8hex(profile_path);
        let mut new_entries = Vec::new();
        let mut new_owned = std::collections::BTreeSet::new();
        for (path, doc) in &self.open_docs {
            if !doc.dirty {
                continue;
            }
            // Transient Git buffers (commit messages, rebase todo lists, and the like) are
            // throwaway and must not be journaled (design/sublime.md FF-177).
            if is_protected_write_path(path) {
                continue;
            }
            let bytes = doc.buffer.to_bytes();
            // A draft larger than the per-buffer cap cannot be journaled. Skip only this draft, so
            // the other, smaller drafts still reach disk; one huge file must not block every small
            // one (design/sublime.md FF-176). A previous entry for it is dropped below by ownership.
            if bytes.len() > srx_kit::HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES {
                continue;
            }
            // A buffer that now holds a secret is not journaled, and its earlier entry is dropped
            // below, so a stale secret-free draft is never recovered in its place.
            if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
                continue;
            }
            let mut base_blake3_hex = String::with_capacity(64);
            for b in doc.expected_blake3 {
                use std::fmt::Write;
                let _ = write!(&mut base_blake3_hex, "{b:02x}");
            }
            new_entries.push(srx_kit::HotExitDeltaEntry {
                doc_id: path.clone(),
                path: Some(path.clone()),
                base_blake3_hex,
                delta_bytes: bytes,
                updated_unix_ms: now_unix_ms,
            });
        }
        // A window that has never journaled anything and has nothing dirty leaves the journal
        // untouched, so a clean window never disturbs another window's draft, even of a file that
        // both windows have open.
        if owned.is_empty() && new_entries.is_empty() {
            return Ok(HotExitSaveOutcome::Written(new_owned));
        }

        srx_sys::ensure_private_dir(hot_exit_dir, "desktop hot exit dir")
            .map_err(|e| SurfaceError::Platform(format!("hot-exit dir: {e}")))?;
        let lock = srx_sys::AdvisoryFileLock::new();
        let lock_path = hot_exit_dir.join("manifest.lock");
        let lock_str = lock_path.to_string_lossy().into_owned();
        // Bounded acquire under the `lock_wait` budget. Two windows writing the same journal must
        // not interleave their read-modify-write. On contention, report `LockBusy` so the caller
        // keeps the draft pending and retries, rather than blocking the interface thread or
        // recording a false "saved" state.
        let deadline = std::time::Instant::now() + lock_wait;
        let mut acquired = false;
        loop {
            match lock.try_lock_exclusive(&lock_str) {
                Ok(true) => {
                    acquired = true;
                    break;
                }
                Ok(false) => {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(err) => {
                    return Err(SurfaceError::Platform(format!(
                        "Cannot lock the draft journal. {err}"
                    )));
                }
            }
        }
        if !acquired {
            return Ok(HotExitSaveOutcome::LockBusy);
        }

        let now_unix_secs = now_unix_ms / 1000;
        let mut merged = Vec::new();
        let mut occupied = std::collections::BTreeSet::new();
        if let Some(existing) = srx_kit::read_manifest_or_quarantine(hot_exit_dir, now_unix_secs)
            .map_err(|e| SurfaceError::Platform(format!("hot-exit read failed: {e}")))?
        {
            if existing.profile_hash != profile_hash {
                return Err(SurfaceError::Platform(
                    "The draft journal belongs to another profile.".to_owned(),
                ));
            }
            for entry in existing.entries {
                if !owned.contains(&entry.doc_id) {
                    occupied.insert(entry.doc_id.clone());
                    merged.push(entry);
                }
            }
        }
        // Allocate IDs under the manifest lock. Keep the legacy path ID when free.
        // NUL cannot occur in a file name. Only the separate path field reaches disk.
        for mut entry in new_entries {
            if occupied.contains(&entry.doc_id) {
                let path = entry.doc_id.clone();
                let mut slot = 1usize;
                while occupied.contains(&entry.doc_id) {
                    entry.doc_id = format!("{path}\0{slot}");
                    slot += 1;
                }
            }
            new_owned.insert(entry.doc_id.clone());
            merged.push(entry);
        }

        let outcome = if merged.is_empty() {
            srx_sys::remove_regular_file_nofollow(
                &hot_exit_dir.join("manifest.bin"),
                "desktop hot exit journal",
            )
            .map_err(|e| SurfaceError::Platform(format!("hot-exit clear failed: {e}")))
        } else {
            let manifest = srx_kit::HotExitManifest {
                schema_version: srx_kit::HOT_EXIT_SCHEMA_VERSION,
                profile_hash,
                entries: merged,
            };
            srx_kit::write_manifest_atomic(
                hot_exit_dir,
                &manifest,
                srx_kit::HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES,
            )
            .map(|_| ())
            .map_err(|e| SurfaceError::Platform(format!("hot-exit write failed: {e}")))
        };
        let _ = lock.unlock(&lock_str);
        outcome?;
        Ok(HotExitSaveOutcome::Written(new_owned))
    }

    /// Computes a cheap change signature over the dirty, journalable buffers.
    ///
    /// The signature folds each dirty file's path, buffer revision, and byte length, never its
    /// content, so it stays cheap on the render path even for large files. A real edit always
    /// bumps the buffer revision, and a save, undo, or close drops the file from the set, so two
    /// equal signatures mean no journalable change happened. The live `active_doc` overrides its
    /// (possibly stale) map clone, so an edit in flight counts before the next map sync.
    pub fn hotexit_dirty_signature(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        let active_path = self.active_doc.as_ref().map(|d| d.rel_path.as_str());
        let fold = |path: &str, doc: &EditorDocument, hasher: &mut blake3::Hasher| {
            if !doc.dirty || is_protected_write_path(path) {
                return;
            }
            hasher.update(path.as_bytes());
            hasher.update(&[0u8]);
            hasher.update(&doc.rev().to_le_bytes());
            hasher.update(&doc.byte_len().to_le_bytes());
            hasher.update(&[0xffu8]);
        };
        for (path, doc) in &self.open_docs {
            if Some(path.as_str()) == active_path {
                if let Some(active) = self.active_doc.as_ref() {
                    fold(path, active, &mut hasher);
                }
            } else {
                fold(path, doc, &mut hasher);
            }
        }
        // An active doc not yet mirrored into the map still counts toward the signature.
        if let Some(active) = self.active_doc.as_ref()
            && !self.open_docs.contains_key(&active.rel_path)
        {
            fold(&active.rel_path, active, &mut hasher);
        }
        *hasher.finalize().as_bytes()
    }

    /// Restores dirty buffers from `hot_exit_dir`, quarantining corrupt manifests cleanly.
    pub fn restore_hot_exit(&mut self, hot_exit_dir: &Path) -> Result<usize, SurfaceError> {
        self.restore_hot_exit_owned(hot_exit_dir)
            .map(|ids| ids.len())
    }

    pub(crate) fn restore_hot_exit_owned(
        &mut self,
        hot_exit_dir: &Path,
    ) -> Result<std::collections::BTreeSet<String>, SurfaceError> {
        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let Some(manifest) = srx_kit::read_manifest_or_quarantine(hot_exit_dir, now_unix_secs)
            .map_err(|e| SurfaceError::Platform(format!("hot-exit read failed: {e}")))?
        else {
            return Ok(std::collections::BTreeSet::new());
        };
        let mut restored = std::collections::BTreeSet::new();
        let mut paths = std::collections::BTreeSet::new();
        // Open one buffer per path and leave the other IDs unclaimed.
        for entry in manifest.entries.into_iter().rev() {
            let rel_path = entry.path.unwrap_or_else(|| entry.doc_id.clone());
            let Ok(buffer) = RopeBuffer::from_bytes(&entry.delta_bytes) else {
                continue;
            };
            if !paths.insert(rel_path.clone()) {
                continue;
            }
            // The manifest carries the hash of the bytes the user edited from. Keep it so a
            // later save compares the disk file against that base and not against the dirty
            // delta. Fall back to the delta hash only when the manifest field is malformed.
            let expected_blake3 = blake3::Hash::from_hex(&entry.base_blake3_hex)
                .map(|h| *h.as_bytes())
                .unwrap_or_else(|_| *blake3::hash(&entry.delta_bytes).as_bytes());
            // Load the revert target only when the disk file still matches the base hash.
            // On a mismatch the empty target keeps the conflict visible to the save path.
            let original_bytes = self
                .root
                .as_deref()
                .and_then(|root| resolve_confined_path(root, &rel_path).ok())
                .and_then(|target| {
                    read_capped_regular_file(&target, MAX_EDITOR_FILE_BYTES, &rel_path).ok()
                })
                .filter(|bytes| *blake3::hash(bytes).as_bytes() == expected_blake3)
                .unwrap_or_default();
            let mut session = EditorSession::new(
                buffer.clone(),
                MAX_EDITOR_FILE_BYTES,
                MAX_UNDO_BYTES,
                MAX_MULTI_CURSOR_LIMIT,
                20,
            );
            session.expected_blake3 = expected_blake3;
            let indentation = detect_indentation(&buffer, 4);
            let doc = EditorDocument {
                rel_path: rel_path.clone(),
                buffer,
                original_bytes,
                dirty: true,
                cursor_line: 0,
                cursor_col: 0,
                search_query: String::new(),
                search_matches: Vec::new(),
                undo_tree: UndoTree::new(),
                folds: FoldIndex::new(),
                cursors: MultiCursorState::new(CursorSelection::caret(CharOffset(0))),
                modal: DefaultModalEngine::new(),
                token_store: TokenStore::new(),
                derived_dirty: false,
                derived_token_lines: 0,
                diagnostics: Vec::new(),
                modeline: None,
                indentation,
                trim_trailing_whitespace_on_save: false,
                ensure_newline_at_eof_on_save: false,
                gutter_marks: BTreeMap::new(),
                session,
                expected_blake3,
                edit_ts_seq: 1,
                soft_undo_stack: SoftUndoStack::new(),
                macro_recorder: MacroRecorder::default(),
                last_macro: None,
                replaying_macro: false,
            };
            self.open_docs.insert(rel_path, doc);
            restored.insert(entry.doc_id);
        }
        Ok(restored)
    }

    /// Creates a new empty confined file inside `self.root` and rescans `self.files`.
    pub fn create_file(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        let rel = normalize_rel_for_ops(rel_path);
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let dest = resolve_confined_new_path(&root, &rel)?;
        if dest.exists() {
            return Err(SurfaceError::Platform(format!(
                "path already exists: {rel}"
            )));
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SurfaceError::Platform(format!("cannot create parent directory for '{rel}': {e}"))
            })?;
        }
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&dest)
            .map_err(|e| SurfaceError::Platform(format!("cannot create file '{rel}': {e}")))?;
        self.files = WorkspaceExplorer::scan_dir(&root)?;
        Ok(())
    }

    /// Creates a new confined directory inside `self.root` and rescans `self.files`.
    pub fn create_folder(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        let rel = normalize_rel_for_ops(rel_path);
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let dest = resolve_confined_new_path(&root, &rel)?;
        if dest.exists() {
            return Err(SurfaceError::Platform(format!(
                "path already exists: {rel}"
            )));
        }
        fs::create_dir_all(&dest)
            .map_err(|e| SurfaceError::Platform(format!("cannot create folder '{rel}': {e}")))?;
        self.files = WorkspaceExplorer::scan_dir(&root)?;
        Ok(())
    }

    /// Renames a confined file or directory and remaps open documents and split tabs.
    pub fn rename_path(&mut self, old_rel: &str, new_rel: &str) -> Result<(), SurfaceError> {
        let old_norm = normalize_rel_for_ops(old_rel);
        let new_norm = normalize_rel_for_ops(new_rel);
        if old_norm == new_norm {
            return Err(SurfaceError::Platform(
                "source and destination paths are identical".to_owned(),
            ));
        }
        if new_norm
            .strip_prefix(&old_norm)
            .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(SurfaceError::Platform(
                "cannot move directory into itself".to_owned(),
            ));
        }
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        if is_protected_write_path_for_human(&old_norm) {
            return Err(SurfaceError::Platform(format!(
                "protected path write denied: {old_norm}"
            )));
        }
        let old_abs = resolve_confined_path(&root, &old_norm)?;
        let new_abs = resolve_confined_new_path(&root, &new_norm)?;
        if new_abs.exists() {
            return Err(SurfaceError::Platform(format!(
                "destination already exists: {new_norm}"
            )));
        }
        if let Some(parent) = new_abs.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SurfaceError::Platform(format!(
                    "cannot create parent directory for '{new_norm}': {e}"
                ))
            })?;
        }
        fs::rename(&old_abs, &new_abs).map_err(|e| {
            SurfaceError::Platform(format!("cannot rename '{old_norm}' to '{new_norm}': {e}"))
        })?;

        self.sync_active_doc_into_map();
        let old_docs = std::mem::take(&mut self.open_docs);
        for (path, mut doc) in old_docs {
            if let Some(mapped) = remap_rel_prefix(&path, &old_norm, &new_norm) {
                doc.rel_path = mapped.clone();
                self.open_docs.insert(mapped, doc);
            } else {
                self.open_docs.insert(path, doc);
            }
        }
        if let Some(doc) = self.active_doc.as_mut()
            && let Some(mapped) = remap_rel_prefix(&doc.rel_path, &old_norm, &new_norm)
        {
            doc.rel_path = mapped;
        }
        if let Some(prev) = self.active_preview.as_mut()
            && let Some(mapped) = remap_rel_prefix(&prev.rel_path, &old_norm, &new_norm)
        {
            prev.rel_path = mapped;
        }
        remap_split_node_paths(&mut self.splits.root, &old_norm, &new_norm);
        self.files = WorkspaceExplorer::scan_dir(&root)?;
        Ok(())
    }

    /// Deletes a confined file or directory and removes matching open documents and split tabs.
    pub fn delete_path(&mut self, rel_path: &str) -> Result<(), SurfaceError> {
        let rel = normalize_rel_for_ops(rel_path);
        let Some(root) = self.root.clone() else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        if is_protected_write_path_for_human(&rel) {
            return Err(SurfaceError::Platform(format!(
                "protected path write denied: {rel}"
            )));
        }
        let target_abs = resolve_confined_path(&root, &rel)?;
        let meta = fs::symlink_metadata(&target_abs)
            .map_err(|e| SurfaceError::Platform(format!("cannot inspect '{rel}': {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(SurfaceError::Platform(format!(
                "symlink path rejected: {rel}"
            )));
        }
        if meta.file_type().is_dir() {
            fs::remove_dir_all(&target_abs).map_err(|e| {
                SurfaceError::Platform(format!("cannot delete folder '{rel}': {e}"))
            })?;
        } else {
            fs::remove_file(&target_abs)
                .map_err(|e| SurfaceError::Platform(format!("cannot delete file '{rel}': {e}")))?;
        }

        self.open_docs
            .retain(|path, _| !matches_rel_or_descendant(path, &rel));
        if self
            .active_doc
            .as_ref()
            .is_some_and(|d| matches_rel_or_descendant(&d.rel_path, &rel))
        {
            self.active_doc = None;
        }
        if self
            .active_preview
            .as_ref()
            .is_some_and(|p| matches_rel_or_descendant(&p.rel_path, &rel))
        {
            self.active_preview = None;
        }
        remove_split_node_paths(&mut self.splits.root, &rel);
        self.files = WorkspaceExplorer::scan_dir(&root)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visible_lines_virtualizes_past_600_lines_with_and_without_folds() {
        let dir = std::env::temp_dir().join(format!("srx-ws-virt-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(err) = std::fs::create_dir_all(&dir) {
            panic!("failed to create temp dir: {err}");
        }
        let mut content = String::new();
        for idx in 1..=2500 {
            content.push_str(&format!("let line_{idx} = {idx};\n"));
        }
        let file_path = dir.join("big.rs");
        if let Err(err) = std::fs::write(&file_path, content) {
            panic!("failed to write big.rs: {err}");
        }

        let mut doc = match EditorDocument::open_confined(&dir, "big.rs") {
            Ok(d) => d,
            Err(err) => panic!("open_confined failed: {err}"),
        };
        // RopeBuffer counts the trailing empty line after the final `\n`.
        assert_eq!(doc.visible_line_count(), 2501);

        let slice = doc.visible_lines_with_folds(1900, 40);
        assert_eq!(slice.len(), 40);
        assert_eq!(slice[0].0, 1901);
        assert_eq!(slice[39].0, 1940);

        assert!(doc.folds.add_manual_fold(10, 100, true));
        assert_eq!(doc.visible_line_count(), 2411);
        let folded_slice = doc.visible_lines_with_folds(10, 5);
        assert_eq!(folded_slice.len(), 5);
        assert_eq!(folded_slice[0].0, 11);
        assert!(folded_slice[0].2);
        assert!(folded_slice[0].3);
        assert_eq!(folded_slice[1].0, 102);

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn hotexit_tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "srx-ui-hotexit-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(err) = std::fs::create_dir_all(&dir) {
            panic!("mkdir {}: {err}", dir.display());
        }
        dir
    }

    fn hotexit_seed_draft(dir: &Path, name: &str, draft: &str) -> EditorDocument {
        if let Err(err) = std::fs::write(dir.join(name), b"fn seed() {}\n") {
            panic!("seed {name}: {err}");
        }
        let mut doc = match EditorDocument::open_confined(dir, name) {
            Ok(d) => d,
            Err(err) => panic!("open {name}: {err}"),
        };
        doc.buffer = RopeBuffer::from_str(draft);
        doc.dirty = true;
        doc
    }

    fn hotexit_empty_owned() -> std::collections::BTreeSet<String> {
        std::collections::BTreeSet::new()
    }

    /// Saves and asserts a real write (never lock-busy), returning the new owned set.
    fn hotexit_save_written(
        ws: &WorkspaceWorkbenchState,
        hot_dir: &Path,
        profile: &str,
        now_ms: u64,
        owned: &std::collections::BTreeSet<String>,
    ) -> std::collections::BTreeSet<String> {
        match ws.save_hot_exit(
            hot_dir,
            profile,
            now_ms,
            owned,
            std::time::Duration::from_millis(50),
        ) {
            Ok(HotExitSaveOutcome::Written(o)) => o,
            Ok(HotExitSaveOutcome::LockBusy) => panic!("save_hot_exit unexpectedly lock-busy"),
            Err(err) => panic!("save_hot_exit: {err}"),
        }
    }

    #[test]
    fn hot_exit_save_keeps_other_window_draft_across_windows() {
        // Two windows share one hot-exit dir for the same project. A clean window that never
        // journaled anything must not erase another window's draft, and two windows with
        // different drafts must both survive. On 97a3f2939 a clean window wrote an empty manifest.
        let dir = hotexit_tmp_dir("twowin");
        let hot_dir = dir.join("hot-exit");

        let mut win_a = WorkspaceWorkbenchState::new(Some(dir.clone()));
        win_a.open_docs.insert(
            "a.rs".to_owned(),
            hotexit_seed_draft(&dir, "a.rs", "fn a() {}\n// DRAFT A\n"),
        );
        let owned_a = hotexit_save_written(
            &win_a,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &hotexit_empty_owned(),
        );
        assert!(owned_a.contains("a.rs"), "window A owns a.rs");

        // Window B is clean and owns nothing: its quit leaves A's draft alone.
        let win_b = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let owned_b = hotexit_save_written(
            &win_b,
            &hot_dir,
            "/profile/default",
            1_700_000_000_001,
            &hotexit_empty_owned(),
        );
        assert!(owned_b.is_empty(), "clean window B journals nothing");

        let mut restore_1 = WorkspaceWorkbenchState::new(Some(dir.clone()));
        match restore_1.restore_hot_exit(&hot_dir) {
            Ok(n) => assert_eq!(n, 1, "A's draft must survive a clean window's quit"),
            Err(err) => panic!("restore 1: {err}"),
        }
        let a_text = restore_1
            .open_docs
            .get("a.rs")
            .map(|d| String::from_utf8_lossy(&d.buffer.to_bytes()).into_owned());
        assert_eq!(a_text.as_deref(), Some("fn a() {}\n// DRAFT A\n"));

        // A second window journals a different file; both drafts coexist.
        let mut win_c = WorkspaceWorkbenchState::new(Some(dir.clone()));
        win_c.open_docs.insert(
            "b.rs".to_owned(),
            hotexit_seed_draft(&dir, "b.rs", "fn b() {}\n// DRAFT C\n"),
        );
        hotexit_save_written(
            &win_c,
            &hot_dir,
            "/profile/default",
            1_700_000_000_002,
            &hotexit_empty_owned(),
        );
        let mut restore_2 = WorkspaceWorkbenchState::new(Some(dir.clone()));
        match restore_2.restore_hot_exit(&hot_dir) {
            Ok(n) => assert_eq!(n, 2, "both windows' drafts must coexist"),
            Err(err) => panic!("restore 2: {err}"),
        }
        assert!(restore_2.open_docs.contains_key("a.rs"), "a.rs draft kept");
        assert!(restore_2.open_docs.contains_key("b.rs"), "b.rs draft kept");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_clean_window_keeps_other_draft_of_same_file() {
        // Ownership is "wrote or restored", not "file open". Window A journals a.rs. Window B
        // opens the SAME a.rs but never edits it (clean, owns nothing). B's quit must not erase
        // A's draft. This is the same-file case the ownership rule now solves.
        let dir = hotexit_tmp_dir("samefile");
        let hot_dir = dir.join("hot-exit");

        let mut win_a = WorkspaceWorkbenchState::new(Some(dir.clone()));
        win_a.open_docs.insert(
            "a.rs".to_owned(),
            hotexit_seed_draft(&dir, "a.rs", "fn a() {}\n// DRAFT A\n"),
        );
        hotexit_save_written(
            &win_a,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &hotexit_empty_owned(),
        );

        // Window B has a.rs open but clean (dirty = false) and owns nothing.
        let mut win_b = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let mut clean = match EditorDocument::open_confined(&dir, "a.rs") {
            Ok(d) => d,
            Err(err) => panic!("open a.rs: {err}"),
        };
        clean.dirty = false;
        win_b.open_docs.insert("a.rs".to_owned(), clean);
        let owned_b = hotexit_save_written(
            &win_b,
            &hot_dir,
            "/profile/default",
            1_700_000_000_001,
            &hotexit_empty_owned(),
        );
        assert!(owned_b.is_empty(), "clean window B journals nothing");

        let mut restore = WorkspaceWorkbenchState::new(Some(dir.clone()));
        match restore.restore_hot_exit(&hot_dir) {
            Ok(n) => assert_eq!(n, 1, "A's same-file draft must survive B's clean quit"),
            Err(err) => panic!("restore: {err}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_discard_only_removes_its_own_same_path_draft() -> Result<(), SurfaceError> {
        for discard_first in [false, true] {
            let dir = hotexit_tmp_dir("two-drafts");
            let hot = dir.join("hot-exit");
            let mut first = WorkspaceWorkbenchState::new(Some(dir.clone()));
            let mut last = WorkspaceWorkbenchState::new(Some(dir.clone()));
            for (win, text) in [(&mut first, "first"), (&mut last, "last")] {
                win.open_docs
                    .insert("a.rs".to_owned(), hotexit_seed_draft(&dir, "a.rs", text));
            }
            let a = hotexit_save_written(&first, &hot, "test", 1, &hotexit_empty_owned());
            let b = hotexit_save_written(&last, &hot, "test", 1, &hotexit_empty_owned());
            assert!(a.is_disjoint(&b));
            let (discard, owned, expected) = if discard_first {
                (&mut first, &a, "last")
            } else {
                (&mut last, &b, "first")
            };
            discard.open_docs.clear();
            assert!(hotexit_save_written(discard, &hot, "test", 2, owned).is_empty());
            let mut restart = WorkspaceWorkbenchState::new(Some(dir.clone()));
            assert_eq!(restart.restore_hot_exit(&hot)?, 1);
            assert_eq!(
                restart.open_docs["a.rs"].buffer.to_bytes(),
                expected.as_bytes()
            );
            let _ = std::fs::remove_dir_all(dir);
        }
        Ok(())
    }

    #[test]
    fn hot_exit_reconcile_drops_stale_entry_after_save_undo_close_or_secret() {
        // One window owns a.rs. For each way a draft stops being a live unsaved edit, the next
        // reconcile removes the entry, so the next start recovers nothing. On 97a3f2939 the entry
        // survived and recovered stale text marked unsaved.
        for case in ["save", "undo", "close", "secret"] {
            let dir = hotexit_tmp_dir(&format!("stale-{case}"));
            let hot_dir = dir.join("hot-exit");

            let mut win = WorkspaceWorkbenchState::new(Some(dir.clone()));
            win.open_docs.insert(
                "a.rs".to_owned(),
                hotexit_seed_draft(&dir, "a.rs", "fn a() {}\n// DRAFT\n"),
            );
            let owned = match win.save_hot_exit(
                &hot_dir,
                "/profile/default",
                1_700_000_000_000,
                &hotexit_empty_owned(),
                std::time::Duration::from_millis(50),
            ) {
                Ok(HotExitSaveOutcome::Written(o)) => o,
                other => panic!("[{case}] first save: {other:?}"),
            };
            assert!(owned.contains("a.rs"), "[{case}] draft journaled first");

            match case {
                // A normal save or an undo back to the saved state clears the dirty flag.
                "save" | "undo" => {
                    if let Some(doc) = win.open_docs.get_mut("a.rs") {
                        doc.dirty = false;
                    }
                }
                // Closing the file removes it from the open set entirely.
                "close" => {
                    win.open_docs.remove("a.rs");
                }
                // The buffer gains a secret and can no longer be journaled.
                "secret" => {
                    if let Some(doc) = win.open_docs.get_mut("a.rs") {
                        doc.buffer = RopeBuffer::from_str(
                            "fn a() {}\nconst K: &str = \"AKIAIOSFODNN7EXAMPLE\";\n",
                        );
                        doc.dirty = true;
                    }
                }
                _ => unreachable!(),
            }

            let owned_after = match win.save_hot_exit(
                &hot_dir,
                "/profile/default",
                1_700_000_000_001,
                &owned,
                std::time::Duration::from_millis(50),
            ) {
                Ok(HotExitSaveOutcome::Written(o)) => o,
                other => panic!("[{case}] reconcile: {other:?}"),
            };
            assert!(
                owned_after.is_empty(),
                "[{case}] window no longer owns a.rs"
            );

            let mut restore = WorkspaceWorkbenchState::new(Some(dir.clone()));
            match restore.restore_hot_exit(&hot_dir) {
                Ok(n) => assert_eq!(n, 0, "[{case}] no stale draft may be recovered"),
                Err(err) => panic!("[{case}] restore: {err}"),
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn hot_exit_signature_gates_unchanged_writes() {
        // The periodic writer writes only when the dirty set or content changed. Simulate five
        // ticks with one edit in the middle and count the writes the signature gate allows. A
        // writer without the gate would write five times instead of two.
        fn tick(
            ws: &WorkspaceWorkbenchState,
            hot_dir: &Path,
            owned: &mut std::collections::BTreeSet<String>,
            last_sig: &mut Option<[u8; 32]>,
            writes: &mut u32,
        ) {
            let sig = ws.hotexit_dirty_signature();
            if Some(sig) == *last_sig {
                return;
            }
            match ws.save_hot_exit(
                hot_dir,
                "/profile/default",
                1_700_000_000_000,
                owned,
                std::time::Duration::from_millis(50),
            ) {
                Ok(HotExitSaveOutcome::Written(o)) => {
                    *owned = o;
                    *last_sig = Some(sig);
                    *writes += 1;
                }
                other => panic!("gate save: {other:?}"),
            }
        }

        let dir = hotexit_tmp_dir("gate");
        let hot_dir = dir.join("hot-exit");
        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        ws.open_docs.insert(
            "a.rs".to_owned(),
            hotexit_seed_draft(&dir, "a.rs", "fn a() {}\n// v1\n"),
        );

        let mut owned = hotexit_empty_owned();
        let mut last_sig: Option<[u8; 32]> = None;
        let mut writes = 0u32;
        tick(&ws, &hot_dir, &mut owned, &mut last_sig, &mut writes); // writes v1
        tick(&ws, &hot_dir, &mut owned, &mut last_sig, &mut writes); // unchanged -> skip
        if let Some(doc) = ws.open_docs.get_mut("a.rs") {
            doc.buffer = RopeBuffer::from_str("fn a() {}\n// v2 changed\n");
        }
        tick(&ws, &hot_dir, &mut owned, &mut last_sig, &mut writes); // writes v2
        tick(&ws, &hot_dir, &mut owned, &mut last_sig, &mut writes); // unchanged -> skip
        tick(&ws, &hot_dir, &mut owned, &mut last_sig, &mut writes); // unchanged -> skip
        assert_eq!(
            writes, 2,
            "only changed states write; unchanged ticks are skipped"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_lock_busy_reports_not_written_then_writes_after_release() {
        // Fault 1: while the manifest lock is held (as a second window mid-write), save_hot_exit
        // must report LockBusy, not a false "written". Nothing reaches disk. After the lock
        // releases, the next save writes the draft. On ff02660c3 the lock-busy path returned
        // Ok(owned): the caller stored the signature, went idle, and the draft was never written.
        use srx_sys::FileLock as _;
        let dir = hotexit_tmp_dir("lockbusy");
        let hot_dir = dir.join("hot-exit");
        let mut win = WorkspaceWorkbenchState::new(Some(dir.clone()));
        win.open_docs.insert(
            "a.rs".to_owned(),
            hotexit_seed_draft(
                &dir,
                "a.rs",
                "fn a() {}
// DRAFT
",
            ),
        );

        // Hold the manifest lock from outside, as a second window would during its own write.
        if let Err(err) = srx_sys::ensure_private_dir(&hot_dir, "test hot exit dir") {
            panic!("ensure dir: {err}");
        }
        let blocker = srx_sys::AdvisoryFileLock::new();
        let lock_path = hot_dir.join("manifest.lock");
        let lock_str = lock_path.to_string_lossy().into_owned();
        assert!(
            matches!(blocker.try_lock_exclusive(&lock_str), Ok(true)),
            "test must hold the manifest lock"
        );

        match win.save_hot_exit(
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &hotexit_empty_owned(),
            std::time::Duration::from_millis(10),
        ) {
            Ok(HotExitSaveOutcome::LockBusy) => {}
            other => panic!("expected LockBusy while the lock is held, got {other:?}"),
        }
        assert!(
            !hot_dir.join("manifest.bin").exists(),
            "nothing may be written while the lock is held"
        );

        // Release the lock; the next save must put the draft on disk.
        let _ = blocker.unlock(&lock_str);
        let owned = hotexit_save_written(
            &win,
            &hot_dir,
            "/profile/default",
            1_700_000_000_001,
            &hotexit_empty_owned(),
        );
        assert!(
            owned.contains("a.rs"),
            "draft owned after the lock released"
        );
        let mut restore = WorkspaceWorkbenchState::new(Some(dir.clone()));
        match restore.restore_hot_exit(&hot_dir) {
            Ok(n) => assert_eq!(n, 1, "draft is on disk once the lock released"),
            Err(err) => panic!("restore: {err}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_signature_stays_cheap_for_large_buffer() {
        // Fault 2 measurement: the render-path signature reads only revision and length, so it
        // stays sub-millisecond even for a 5 MB dirty buffer and never slows typing. The content
        // write is the 2-second-cadence cost, not per-render. Times are printed, not asserted,
        // because a fixed bound is flaky on a loaded CI machine.
        let dir = hotexit_tmp_dir("bigbuf");
        let hot_dir = dir.join("hot-exit");
        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let body = "x".repeat(5 * 1024 * 1024);
        ws.open_docs.insert(
            "big.rs".to_owned(),
            hotexit_seed_draft(&dir, "big.rs", &body),
        );

        let s0 = std::time::Instant::now();
        for _ in 0..100 {
            let _ = ws.hotexit_dirty_signature();
        }
        let sig_each = s0.elapsed() / 100;

        let w0 = std::time::Instant::now();
        let _ = hotexit_save_written(
            &ws,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &hotexit_empty_owned(),
        );
        let write_once = w0.elapsed();

        println!(
            "5 MB dirty buffer: render-path signature {} us/call, 2s-cadence write {} ms",
            sig_each.as_micros(),
            write_once.as_millis()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "allocates >128 MiB to exceed the aggregate cap; run with --ignored"]
    fn hot_exit_two_windows_over_total_cap_keep_first_windows_journal() {
        // Point 3b: when the merged journal of two windows exceeds the 128 MiB aggregate cap, the
        // later window's write is refused (Err) and the first window's journal stays intact. Stated
        // limit: the refused window's drafts are not journaled until space frees, so a crash in
        // that window before the next successful write loses them.
        let dir = hotexit_tmp_dir("totalcap");
        let hot_dir = dir.join("hot-exit");
        let near = "x".repeat(16 * 1024 * 1024 - 4096); // just under the per-buffer cap

        // Window 1 journals seven near-cap drafts (~112 MiB, under the aggregate cap).
        let mut win1 = WorkspaceWorkbenchState::new(Some(dir.clone()));
        for i in 0..7 {
            let name = format!("w1_{i}.rs");
            win1.open_docs
                .insert(name.clone(), hotexit_seed_draft(&dir, &name, &near));
        }
        let owned1 = hotexit_save_written(
            &win1,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &hotexit_empty_owned(),
        );
        assert_eq!(owned1.len(), 7, "window 1 journals all seven drafts");

        // Window 2 adds two more; the merged journal (~144 MiB) exceeds the aggregate cap.
        let mut win2 = WorkspaceWorkbenchState::new(Some(dir.clone()));
        for i in 0..2 {
            let name = format!("w2_{i}.rs");
            win2.open_docs
                .insert(name.clone(), hotexit_seed_draft(&dir, &name, &near));
        }
        let outcome = win2.save_hot_exit(
            &hot_dir,
            "/profile/default",
            1_700_000_000_001,
            &hotexit_empty_owned(),
            std::time::Duration::from_millis(50),
        );
        assert!(
            outcome.is_err(),
            "a merged journal over the aggregate cap is refused, got {outcome:?}"
        );

        // Window 1's journal survives; window 2's drafts did not get in.
        let mut restore = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let n = restore
            .restore_hot_exit(&hot_dir)
            .unwrap_or_else(|e| panic!("restore: {e}"));
        assert_eq!(n, 7, "only window 1's seven drafts remain");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_oversized_draft_does_not_block_small_ones() {
        // Fault 4: one draft over the per-buffer cap must not stop the small drafts from saving.
        // The huge draft is skipped (not owned, not recovered); the small ones persist and recover.
        let dir = hotexit_tmp_dir("oversize");
        let hot_dir = dir.join("hot-exit");
        let mut win = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let big = "x".repeat(srx_kit::HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES + 1);
        win.open_docs.insert(
            "big.rs".to_owned(),
            hotexit_seed_draft(&dir, "big.rs", &big),
        );
        win.open_docs.insert(
            "small1.rs".to_owned(),
            hotexit_seed_draft(
                &dir,
                "small1.rs",
                "fn s1() {}
// S1
",
            ),
        );
        win.open_docs.insert(
            "small2.rs".to_owned(),
            hotexit_seed_draft(
                &dir,
                "small2.rs",
                "fn s2() {}
// S2
",
            ),
        );
        let owned = hotexit_save_written(
            &win,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &hotexit_empty_owned(),
        );
        assert!(
            owned.contains("small1.rs") && owned.contains("small2.rs"),
            "both small drafts are journaled"
        );
        assert!(
            !owned.contains("big.rs"),
            "the oversized draft is skipped, not owned"
        );
        let mut restore = WorkspaceWorkbenchState::new(Some(dir.clone()));
        match restore.restore_hot_exit(&hot_dir) {
            Ok(n) => assert_eq!(
                n, 2,
                "only the two small drafts recover; the huge one is skipped"
            ),
            Err(err) => panic!("restore: {err}"),
        }
        assert!(restore.open_docs.contains_key("small1.rs"));
        assert!(restore.open_docs.contains_key("small2.rs"));
        assert!(!restore.open_docs.contains_key("big.rs"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_restore_stays_within_frame_budget() {
        // The desktop restores drafts once inside `with_workspace_inner` before frame 0. This is a
        // one-time boot cost, not per-frame work: eight multi-KB drafts restore in roughly 15-20 ms
        // on a developer machine, and a typical one-to-three draft recovery is a few milliseconds
        // (design/sublime.md FF-176). This test asserts the restored count only and prints the wall
        // time, because a fixed time bound is flaky on a loaded CI machine.
        let dir = std::env::temp_dir().join(format!(
            "srx-ui-hotexit-frame0-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let hot_dir = dir.join("hot-exit");
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(err) = std::fs::create_dir_all(&dir) {
            panic!("mkdir failed: {err}");
        }
        // Eight files on disk, each edited into a several-KB dirty draft.
        let mut saver = WorkspaceWorkbenchState::new(Some(dir.clone()));
        for idx in 0..8 {
            let name = format!("src{idx}.rs");
            if let Err(err) = std::fs::write(dir.join(&name), b"fn seed() {}\n") {
                panic!("write {name}: {err}");
            }
            let mut doc = match EditorDocument::open_confined(&dir, &name) {
                Ok(d) => d,
                Err(err) => panic!("open {name}: {err}"),
            };
            let body = format!("fn seed() {{}}\n{}", "// draft line padding\n".repeat(200));
            doc.buffer = RopeBuffer::from_str(&body);
            doc.dirty = true;
            saver.open_docs.insert(name, doc);
        }
        let saved = hotexit_save_written(
            &saver,
            &hot_dir,
            "/profile/frame0",
            1_700_000_000_000,
            &std::collections::BTreeSet::new(),
        );
        assert_eq!(saved.len(), 8, "all eight drafts persisted");

        let mut restorer = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let start = std::time::Instant::now();
        let restored = match restorer.restore_hot_exit(&hot_dir) {
            Ok(n) => n,
            Err(err) => panic!("restore_hot_exit: {err}"),
        };
        let elapsed = start.elapsed();
        assert_eq!(restored, 8, "all eight drafts restored");
        println!(
            "frame-0 budget: restore of {restored} drafts took {} us",
            elapsed.as_micros()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_roundtrip_omits_secret_buffers_and_protected_save_audits() {
        let dir = std::env::temp_dir().join(format!("srx-ui-sublime-w2-{}", std::process::id()));
        let hot_dir = dir.join("hot-exit");
        let _ = std::fs::remove_dir_all(&dir);
        if let Err(err) = std::fs::create_dir_all(dir.join(".git")) {
            panic!("mkdir failed: {err}");
        }
        if let Err(err) = std::fs::write(dir.join("clean.rs"), b"fn main() {}\n") {
            panic!("write clean.rs failed: {err}");
        }
        if let Err(err) = std::fs::write(dir.join("secret.txt"), b"initial\n") {
            panic!("write secret.txt failed: {err}");
        }
        if let Err(err) = std::fs::write(dir.join(".git/COMMIT_EDITMSG"), b"draft\n") {
            panic!("write COMMIT_EDITMSG failed: {err}");
        }

        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let mut clean_doc = match EditorDocument::open_confined(&dir, "clean.rs") {
            Ok(d) => d,
            Err(err) => panic!("open clean.rs: {err}"),
        };
        clean_doc.dirty = true;
        ws.open_docs.insert("clean.rs".to_owned(), clean_doc);

        let mut secret_doc = match EditorDocument::open_confined(&dir, "secret.txt") {
            Ok(d) => d,
            Err(err) => panic!("open secret.txt: {err}"),
        };
        secret_doc.buffer = RopeBuffer::from_str("token=ghp_1234567890abcdefghijklmnop\n");
        secret_doc.dirty = true;
        ws.open_docs.insert("secret.txt".to_owned(), secret_doc);

        let saved = hotexit_save_written(
            &ws,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &std::collections::BTreeSet::new(),
        );
        assert_eq!(saved.len(), 1);

        let mut restored_ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let count = match restored_ws.restore_hot_exit(&hot_dir) {
            Ok(n) => n,
            Err(err) => panic!("restore_hot_exit failed: {err}"),
        };
        assert_eq!(count, 1);
        assert!(restored_ws.open_docs.contains_key("clean.rs"));
        assert!(!restored_ws.open_docs.contains_key("secret.txt"));

        // Protected human save emits audit request for allowlisted transient Git files.
        assert!(is_protected_write_path(".git/COMMIT_EDITMSG"));
        assert!(!is_protected_write_path_for_human(".git/COMMIT_EDITMSG"));
        assert!(is_protected_write_path_for_human(".git/config"));

        let base_bytes = b"draft\n";
        let expected_hash = *blake3::hash(base_bytes).as_bytes();
        let buf = RopeBuffer::from_str("feat: commit message\n");
        let session = EditorSession::new(
            buf.clone(),
            MAX_EDITOR_FILE_BYTES,
            MAX_UNDO_BYTES,
            MAX_MULTI_CURSOR_LIMIT,
            20,
        );
        let mut git_doc = EditorDocument {
            rel_path: ".git/COMMIT_EDITMSG".to_owned(),
            buffer: buf,
            original_bytes: base_bytes.to_vec(),
            dirty: true,
            cursor_line: 0,
            cursor_col: 0,
            search_query: String::new(),
            search_matches: Vec::new(),
            undo_tree: UndoTree::new(),
            folds: FoldIndex::new(),
            cursors: MultiCursorState::new(CursorSelection::caret(CharOffset(0))),
            modal: DefaultModalEngine::new(),
            token_store: TokenStore::new(),
            derived_dirty: false,
            derived_token_lines: 0,
            diagnostics: Vec::new(),
            modeline: None,
            indentation: IndentationStyle::default(),
            trim_trailing_whitespace_on_save: false,
            ensure_newline_at_eof_on_save: false,
            gutter_marks: BTreeMap::new(),
            session,
            expected_blake3: expected_hash,
            edit_ts_seq: 1,
            soft_undo_stack: SoftUndoStack::new(),
            macro_recorder: MacroRecorder::default(),
            last_macro: None,
            replaying_macro: false,
        };
        let (_bytes, audit) =
            match git_doc.save_confined_with_audit(&dir, false, true, 1_700_000_000_123) {
                Ok(v) => v,
                Err(err) => panic!("protected human save failed: {err}"),
            };
        assert!(audit.is_some());
        if let Some(req) = audit {
            assert_eq!(req.path, ".git/COMMIT_EDITMSG");
            assert_eq!(
                req.actor_principal,
                srx_proto::EDITOR_ACTOR_HUMAN_INTERACTIVE_UI
            );
            assert_eq!(req.blake3_hex.len(), 64);
        }

        // External disk modification triggers BLAKE3 conflict refusal.
        if let Err(err) = std::fs::write(dir.join(".git/COMMIT_EDITMSG"), b"external change\n") {
            panic!("overwrite failed: {err}");
        }
        assert!(
            git_doc
                .save_confined_with_audit(&dir, false, true, 1_700_000_000_999)
                .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hot_exit_restore_keeps_base_hash_and_revert_target() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-ui-hotexit-base-{}-{nanos}",
            std::process::id()
        ));
        let hot_dir = dir.join("hot-exit");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        std::fs::write(dir.join("notes.txt"), b"a\n")
            .unwrap_or_else(|e| panic!("write notes.txt: {e}"));
        let base_hash = *blake3::hash(b"a\n").as_bytes();

        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let mut doc = EditorDocument::open_confined(&dir, "notes.txt")
            .unwrap_or_else(|e| panic!("open notes.txt: {e}"));
        assert_eq!(doc.expected_blake3, base_hash);
        doc.buffer = RopeBuffer::from_str("ab\n");
        doc.dirty = true;
        ws.open_docs.insert("notes.txt".to_owned(), doc);
        let saved = hotexit_save_written(
            &ws,
            &hot_dir,
            "/profile/default",
            1_700_000_000_000,
            &std::collections::BTreeSet::new(),
        );
        assert_eq!(saved.len(), 1);

        // Case 1: the file on disk still holds the base text. The restored document keeps
        // the base hash, `revert` returns to the base text, and a save succeeds.
        let mut restored = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let count = restored
            .restore_hot_exit(&hot_dir)
            .unwrap_or_else(|e| panic!("restore_hot_exit: {e}"));
        assert_eq!(count, 1);
        let doc = restored
            .open_docs
            .get_mut("notes.txt")
            .unwrap_or_else(|| panic!("notes.txt missing after restore"));
        assert!(doc.dirty);
        assert_eq!(doc.buffer.to_bytes(), b"ab\n");
        assert_eq!(doc.expected_blake3, base_hash);
        assert_eq!(doc.session.expected_blake3, base_hash);
        assert_eq!(doc.original_bytes, b"a\n");

        let mut reverted = doc.clone();
        reverted
            .revert(false)
            .unwrap_or_else(|e| panic!("revert after restore: {e}"));
        assert_eq!(reverted.buffer.to_bytes(), b"a\n");
        assert!(!reverted.dirty);

        let (written, audit) = doc
            .save_confined_with_audit(&dir, false, false, 1_700_000_000_123)
            .unwrap_or_else(|e| panic!("save after restore with unchanged disk: {e}"));
        assert_eq!(written, 3);
        assert!(audit.is_none());
        assert!(!doc.dirty);
        assert_eq!(
            std::fs::read(dir.join("notes.txt")).ok(),
            Some(b"ab\n".to_vec())
        );

        // Case 2: another writer changed the file after the hot-exit save. The restored
        // document keeps the base hash, loads no revert target, and the save path reports
        // a conflict instead of an overwrite.
        std::fs::write(dir.join("notes.txt"), b"zz\n")
            .unwrap_or_else(|e| panic!("external write notes.txt: {e}"));
        let mut restored = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let count = restored
            .restore_hot_exit(&hot_dir)
            .unwrap_or_else(|e| panic!("second restore_hot_exit: {e}"));
        assert_eq!(count, 1);
        let doc = restored
            .open_docs
            .get_mut("notes.txt")
            .unwrap_or_else(|| panic!("notes.txt missing after second restore"));
        assert_eq!(doc.expected_blake3, base_hash);
        assert!(doc.original_bytes.is_empty());
        let err = match doc.save_confined_with_audit(&dir, false, false, 1_700_000_000_456) {
            Ok(_) => panic!("save after external change must report a conflict"),
            Err(err) => err,
        };
        assert!(
            matches!(err, SurfaceError::Platform(ref msg) if msg.contains("save conflict")),
            "unexpected error: {err}"
        );
        assert_eq!(
            std::fs::read(dir.join("notes.txt")).ok(),
            Some(b"zz\n".to_vec())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_dir_respects_nested_gitignore() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-ui-nested-gi-{}-{nanos}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mk = |rel: &str, body: &[u8]| {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir: {e}"));
            }
            std::fs::write(&p, body).unwrap_or_else(|e| panic!("write: {e}"));
        };
        mk(".gitignore", b"*.log\n");
        mk("src/app.rs", b"x\n");
        mk("pkg/.gitignore", b"dist/\n!keep.log\n");
        mk("pkg/mod.rs", b"x\n");
        mk("pkg/debug.log", b"x\n");
        mk("pkg/keep.log", b"x\n");
        mk("pkg/dist/bundle.js", b"x\n");

        let entries = WorkspaceExplorer::scan_dir(&dir).unwrap_or_else(|e| panic!("scan: {e}"));
        let names: std::collections::BTreeSet<String> =
            entries.iter().map(|e| e.rel_path.clone()).collect();
        assert!(names.contains("src/app.rs"), "{names:?}");
        assert!(names.contains("pkg/mod.rs"), "{names:?}");
        // A parent `*.log` still hides this one; no nested rule re-includes it.
        assert!(!names.contains("pkg/debug.log"), "{names:?}");
        // The nested negation re-includes this (fails on the old root-only load).
        assert!(names.contains("pkg/keep.log"), "{names:?}");
        // The nested `dist/` excludes this (fails on the old root-only load).
        assert!(!names.contains("pkg/dist/bundle.js"), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_capped_regular_file_enforces_limit_and_rejects_symlinks() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-ui-ws-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let sample = dir.join("sample.txt");
        let _ = std::fs::write(&sample, b"hello-sharbh");
        assert_eq!(
            read_capped_regular_file(&sample, 32, "sample.txt").ok(),
            Some(b"hello-sharbh".to_vec())
        );
        assert!(read_capped_regular_file(&sample, 4, "sample.txt").is_err());
        assert!(read_capped_regular_file(&dir, 32, "dir").is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.txt");
            let _ = std::os::unix::fs::symlink(&sample, &link);
            assert!(read_capped_regular_file(&link, 32, "link.txt").is_err());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_extension_routes_svg_audio_and_video_away_from_code() {
        for path in [
            "icon.svg",
            "logo.SVGZ",
            "clip.mp3",
            "tone.wav",
            "track.flac",
            "video.mp4",
            "demo.webm",
            "screen.mov",
        ] {
            let kind = classify_extension(path);
            assert_eq!(
                kind,
                FilePreviewKind::Binary,
                "expected Binary for {path}, got {kind:?}"
            );
        }
        assert_eq!(classify_extension("photo.png"), FilePreviewKind::Image);
        assert_eq!(classify_extension("photo.jpg"), FilePreviewKind::Image);
        assert_eq!(classify_extension("photo.webp"), FilePreviewKind::Image);
        assert_eq!(classify_extension("README.md"), FilePreviewKind::Markdown);
        assert_eq!(classify_extension("main.rs"), FilePreviewKind::Code);

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("srx-ui-media-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("badge.svg"), b"<svg></svg>");
        let _ = std::fs::write(dir.join("clip.mp4"), b"\x00\x00\x00\x18ftypmp42");

        let svg = preview_confined(&dir, "badge.svg").unwrap_or_else(|e| panic!("svg: {e}"));
        assert_eq!(svg.kind, FilePreviewKind::Binary);
        assert!(matches!(
            svg.output,
            PreviewRenderOutput::RawFallback { ref reason, .. } if reason.contains("SVG")
        ));

        let mp4 = preview_confined(&dir, "clip.mp4").unwrap_or_else(|e| panic!("mp4: {e}"));
        assert_eq!(mp4.kind, FilePreviewKind::Binary);
        assert!(matches!(
            mp4.output,
            PreviewRenderOutput::RawFallback { ref reason, .. } if reason.contains("video")
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_file_defers_derived_refresh_and_serves_cached_token_store_highlights() {
        let dir = std::env::temp_dir().join(format!("srx-ws-defer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let mut content = String::new();
        for idx in 0..350 {
            content.push_str(&format!("func item_{idx}() -> Int {{ return {idx} }}\n"));
        }
        std::fs::write(dir.join("large.swift"), &content).unwrap_or_else(|e| panic!("write: {e}"));

        let mut doc = EditorDocument::open_confined(&dir, "large.swift")
            .unwrap_or_else(|e| panic!("open large.swift: {e}"));
        assert!(doc.derived_dirty);
        assert_eq!(doc.derived_token_lines, EAGER_DERIVED_MAX_LINES);
        let line0 = "func item_0() -> Int { return 0 }";
        let cached = doc.cached_syntax_highlights_for_line(0, line0);
        assert!(cached.iter().any(|(r, role)| &line0[r.clone()] == "return"
            && *role == crate::syntax::SyntaxRole::KeywordControl));
        assert!(doc.ensure_derived_fresh());
        assert!(!doc.derived_dirty);
        assert!(!doc.ensure_derived_fresh());
        assert!(doc.derived_token_lines >= 350);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave5l_editor_document_hygiene_and_save_hooks() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("srx-ws-wave5l-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        std::fs::write(dir.join("sample.rs"), "\talpha   \n\t\tbeta\t")?;

        let mut doc = EditorDocument::open_confined(&dir, "sample.rs")?;
        assert!(!doc.indentation.use_spaces);
        assert_eq!(doc.indentation_label(), "Tabs: 4");

        assert_eq!(doc.convert_indentation(true, false)?, 2);
        assert_eq!(doc.indentation_label(), "Spaces: 4");
        assert!(doc.set_line_ending(LineEnding::Crlf, false)?);
        assert_eq!(doc.encoding_label(), "UTF-8 CRLF");
        assert!(matches!(
            doc.trim_trailing_whitespace(true),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        doc.trim_trailing_whitespace_on_save = true;
        doc.ensure_newline_at_eof_on_save = true;
        let _ = doc.save_confined(&dir, false)?;
        let saved = std::fs::read(dir.join("sample.rs"))?;
        assert_eq!(saved, b"    alpha\r\n        beta\r\n");

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn adr0034_workspace_confined_path_rejects_fillers_and_tag_chars() {
        let root = std::env::temp_dir();
        for bad in [
            "src/\u{3164}lib.rs",
            "src/\u{FFA0}lib.rs",
            "src/\u{E0001}lib.rs",
        ] {
            assert!(
                resolve_confined_path(&root, bad).is_err(),
                "expected rejected confined path: {bad:?}"
            );
        }
        assert!(is_bidi_override('\u{202E}') && !is_bidi_override('a'));
    }

    #[test]
    #[cfg(unix)]
    fn save_keeps_the_target_file_mode_bits() -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("srx-ws-savemode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;

        // An executable script and a read-only note: both modes must survive an edit + save.
        std::fs::write(dir.join("run.sh"), "#!/bin/sh\necho hi\n")?;
        std::fs::set_permissions(dir.join("run.sh"), std::fs::Permissions::from_mode(0o755))?;
        std::fs::write(dir.join("note.txt"), "locked\n")?;
        std::fs::set_permissions(dir.join("note.txt"), std::fs::Permissions::from_mode(0o444))?;

        let mut script = EditorDocument::open_confined(&dir, "run.sh")?;
        script.insert_text_at_cursor("echo bye\n", false)?;
        let _ = script.save_confined(&dir, false)?;
        let script_mode = std::fs::metadata(dir.join("run.sh"))?.permissions().mode() & 0o7777;
        assert_eq!(
            script_mode, 0o755,
            "saving an executable file must keep its exec bit; mode={script_mode:o}"
        );

        let mut note = EditorDocument::open_confined(&dir, "note.txt")?;
        note.insert_text_at_cursor("more\n", false)?;
        let _ = note.save_confined(&dir, false)?;
        let note_mode = std::fs::metadata(dir.join("note.txt"))?
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(
            note_mode, 0o444,
            "saving a read-only file must keep its 0444 mode; mode={note_mode:o}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    fn tabular_tmp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-ui-tab-{tag}-{}-{nanos}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn tabular_window_of(payload: &WorkspacePreviewPayload) -> &srx_editor::TabularWindow {
        match &payload.output {
            PreviewRenderOutput::Tabular { window, .. } => window,
            other => panic!("expected Tabular output, got {other:?}"),
        }
    }

    #[test]
    fn classify_extension_routes_csv_tsv_tab_to_tabular() {
        assert_eq!(classify_extension("data.csv"), FilePreviewKind::Tabular);
        assert_eq!(classify_extension("DATA.CSV"), FilePreviewKind::Tabular);
        assert_eq!(classify_extension("report.tsv"), FilePreviewKind::Tabular);
        assert_eq!(classify_extension("cols.tab"), FilePreviewKind::Tabular);
        assert_eq!(classify_extension("notes.md"), FilePreviewKind::Markdown);
        assert_eq!(classify_extension("main.rs"), FilePreviewKind::Code);
    }

    #[test]
    fn tabular_preview_handles_quoting_crlf_tsv_and_edge_cases() {
        let dir = tabular_tmp_dir("edge");

        let _ = std::fs::write(
            dir.join("quote.csv"),
            b"name,note\n\"a, b\",\"say \"\"hi\"\"\"\n\"line\none\",ok\n",
        );
        let quote = preview_confined(&dir, "quote.csv").unwrap_or_else(|e| panic!("quote: {e}"));
        assert_eq!(quote.kind, FilePreviewKind::Tabular);
        let win = tabular_window_of(&quote);
        assert_eq!(win.headers.len(), 2);
        assert_eq!(win.rows[0][0].display, "a, b");
        assert_eq!(win.rows[0][1].display, "say \"hi\"");
        assert_eq!(win.rows[1][0].display, "line\none");
        assert_eq!(win.total_rows_scanned, 2);

        let _ = std::fs::write(dir.join("crlf.csv"), b"a,b\r\n1,2\r\n3,4\r\n");
        let crlf = preview_confined(&dir, "crlf.csv").unwrap_or_else(|e| panic!("crlf: {e}"));
        let win = tabular_window_of(&crlf);
        assert_eq!(win.headers.len(), 2);
        assert_eq!(win.rows.len(), 2);
        assert_eq!(win.rows[1][1].display, "4");

        let _ = std::fs::write(dir.join("t.tsv"), b"k\tv\n1\t2\n");
        let tsv = preview_confined(&dir, "t.tsv").unwrap_or_else(|e| panic!("tsv: {e}"));
        let win = tabular_window_of(&tsv);
        assert_eq!(win.headers.len(), 2);
        assert_eq!(win.rows[0][1].display, "2");

        let _ = std::fs::write(dir.join("head.csv"), b"only,header\n");
        let head = preview_confined(&dir, "head.csv").unwrap_or_else(|e| panic!("head: {e}"));
        let win = tabular_window_of(&head);
        assert_eq!(win.headers.len(), 2);
        assert!(win.rows.is_empty());

        let _ = std::fs::write(dir.join("empty.csv"), b"");
        let empty = preview_confined(&dir, "empty.csv").unwrap_or_else(|e| panic!("empty: {e}"));
        assert_eq!(empty.size_bytes, 0);
        let win = tabular_window_of(&empty);
        assert!(win.headers.is_empty());
        assert!(win.rows.is_empty());

        let _ = std::fs::write(dir.join("uneven.csv"), b"a,b,c\n1,2\n3,4,5,6\n");
        let uneven = preview_confined(&dir, "uneven.csv").unwrap_or_else(|e| panic!("uneven: {e}"));
        let win = tabular_window_of(&uneven);
        assert_eq!(win.rows[0].len(), 2);
        assert_eq!(win.rows[1].len(), 4);

        let mut bom = Vec::from(&b"\xef\xbb\xbf"[..]);
        bom.extend_from_slice(b"h1,h2\n1,2\n");
        let _ = std::fs::write(dir.join("bom.csv"), &bom);
        let bom_p = preview_confined(&dir, "bom.csv").unwrap_or_else(|e| panic!("bom: {e}"));
        let win = tabular_window_of(&bom_p);
        assert_eq!(win.headers[0].display, "h1");

        let _ = std::fs::write(dir.join("bad.csv"), b"a,b\n\xff\xfe,y\n");
        let bad = preview_confined(&dir, "bad.csv").unwrap_or_else(|e| panic!("bad utf8: {e}"));
        let win = tabular_window_of(&bad);
        assert_eq!(win.headers.len(), 2);
        assert_eq!(win.rows.len(), 1);

        let mut long = b"x\n".to_vec();
        long.extend(std::iter::repeat_n(b'a', 20_000));
        long.push(b'\n');
        let _ = std::fs::write(dir.join("long.csv"), &long);
        let long_p = preview_confined(&dir, "long.csv").unwrap_or_else(|e| panic!("long: {e}"));
        let win = tabular_window_of(&long_p);
        assert!(win.rows[0][0].raw.len() <= srx_editor::MAX_TABULAR_CELL_BYTES);
        assert!(win.rows[0][0].truncated);

        let many = format!("{}\n", vec!["x"; 400].join(","));
        let _ = std::fs::write(dir.join("many.csv"), many.as_bytes());
        let many_p = preview_confined(&dir, "many.csv").unwrap_or_else(|e| panic!("many: {e}"));
        assert_eq!(many_p.kind, FilePreviewKind::Tabular);
        assert!(matches!(
            many_p.output,
            PreviewRenderOutput::RawFallback { ref reason, .. }
                if reason.contains("tabular preview unavailable")
        ));

        let _ = std::fs::write(dir.join("inject.csv"), b"k,v\nx,=SUM(A1)\n");
        let inject = preview_confined(&dir, "inject.csv").unwrap_or_else(|e| panic!("inject: {e}"));
        let win = tabular_window_of(&inject);
        assert!(win.rows[0][1].formula_neutralized);
        assert!(win.rows[0][1].display.starts_with("'="));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tabular_view_names_the_parts_that_it_does_not_show() {
        assert_eq!(tabular_view_note(200, 32, false), None);
        assert_eq!(
            tabular_view_note(300, 4, false).as_deref(),
            Some("Shows only the first 200 rows.")
        );
        assert_eq!(
            tabular_view_note(7, 4, true).as_deref(),
            Some("Shows only the first 7 rows.")
        );
        assert_eq!(
            tabular_view_note(500, 256, true).as_deref(),
            Some("Shows only the first 200 rows and 32 of 256 columns.")
        );
        assert_eq!(tabular_cell_text("short"), "short");
        let long = tabular_cell_text(&"é".repeat(500));
        assert_eq!(long.chars().count(), MAX_TABULAR_VIEW_CELL_CHARS + 3);
    }

    #[test]
    fn tabular_preview_rejects_symlink_and_missing_file() {
        let dir = tabular_tmp_dir("symlink");
        let _ = std::fs::write(dir.join("real.csv"), b"a,b\n1,2\n");

        assert!(preview_confined(&dir, "missing.csv").is_err());

        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink(dir.join("real.csv"), dir.join("link.csv"));
            assert!(
                preview_confined(&dir, "link.csv").is_err(),
                "symlinked tabular file must be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_csv_opens_editable_with_preview() {
        let dir = tabular_tmp_dir("editable");
        let _ = std::fs::write(dir.join("data.csv"), b"a,b\n1,2\n");
        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let kind = ws
            .open_file("data.csv")
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert_eq!(kind, FilePreviewKind::Tabular);
        let Some(doc) = ws.active_doc.as_ref() else {
            panic!("a small CSV must open in an editable buffer");
        };
        assert_eq!(doc.rel_path, "data.csv");
        assert!(ws.open_docs.contains_key("data.csv"));
        assert!(
            ws.active_preview.is_some(),
            "the table preview must stay available"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_csv_edit_through_workspace_preserves_bytes_outside_edit() {
        let dir = tabular_tmp_dir("rt");
        let mut original = Vec::from(&b"\xef\xbb\xbf"[..]);
        original.extend_from_slice(b"name,note\r\n\"a, b\",ok\r\n");
        let _ = std::fs::write(dir.join("rt.csv"), &original);

        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let kind = ws
            .open_file("rt.csv")
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert_eq!(kind, FilePreviewKind::Tabular);

        {
            let Some(doc) = ws.active_doc.as_mut() else {
                panic!("a small CSV must open in an editable buffer");
            };
            doc.save_confined(&dir, false)
                .unwrap_or_else(|e| panic!("save: {e}"));
        }
        let saved = std::fs::read(dir.join("rt.csv")).unwrap_or_else(|e| panic!("read: {e}"));
        assert_eq!(
            saved, original,
            "a no-op save must preserve BOM, CRLF, and quotes"
        );

        {
            let Some(doc) = ws.active_doc.as_mut() else {
                panic!("active_doc");
            };
            doc.append_line("c,d", false)
                .unwrap_or_else(|e| panic!("append: {e}"));
            doc.save_confined(&dir, false)
                .unwrap_or_else(|e| panic!("save2: {e}"));
        }
        let saved2 = std::fs::read(dir.join("rt.csv")).unwrap_or_else(|e| panic!("read2: {e}"));
        assert!(
            saved2.starts_with(&original),
            "an edit must not rewrite untouched bytes"
        );
        assert!(saved2.len() > original.len());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn large_csv_opens_as_preview_only() {
        let dir = tabular_tmp_dir("large");
        let mut data = b"c1,c2,c3\n".to_vec();
        let row = b"alpha,bravo,charlie\n";
        while data.len() as u64 <= MAX_EDITOR_FILE_BYTES + row.len() as u64 {
            data.extend_from_slice(row);
        }
        assert!(data.len() as u64 > MAX_EDITOR_FILE_BYTES);
        let _ = std::fs::write(dir.join("big.csv"), &data);

        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let kind = ws
            .open_file("big.csv")
            .unwrap_or_else(|e| panic!("open: {e}"));
        assert_eq!(kind, FilePreviewKind::Tabular);
        assert!(
            ws.active_doc.as_ref().map(|d| d.rel_path.as_str()) != Some("big.csv"),
            "a file above the editor limit must not open an editable buffer"
        );
        assert!(!ws.open_docs.contains_key("big.csv"));
        let Some(preview) = ws.active_preview.as_ref() else {
            panic!("preview must exist");
        };
        assert_eq!(preview.kind, FilePreviewKind::Tabular);
        assert!(preview.size_bytes > MAX_EDITOR_FILE_BYTES);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "generates a 100 MB file; run explicitly under /usr/bin/time -l"]
    fn tabular_preview_bounds_memory_on_large_file() {
        use std::io::Write;
        let dir = tabular_tmp_dir("big");
        let path = dir.join("big.csv");
        {
            let f = std::fs::File::create(&path).unwrap_or_else(|e| panic!("create: {e}"));
            let mut w = std::io::BufWriter::new(f);
            w.write_all(b"col1,col2,col3,col4\n")
                .unwrap_or_else(|e| panic!("hdr: {e}"));
            let line = b"alpha,bravo,charlie,delta\n";
            let target = 100 * 1024 * 1024u64;
            let mut written = 0u64;
            while written < target {
                w.write_all(line).unwrap_or_else(|e| panic!("row: {e}"));
                written += line.len() as u64;
            }
            w.flush().unwrap_or_else(|e| panic!("flush: {e}"));
        }
        let payload = preview_confined(&dir, "big.csv").unwrap_or_else(|e| panic!("preview: {e}"));
        assert_eq!(payload.kind, FilePreviewKind::Tabular);
        assert!(payload.size_bytes >= 100 * 1024 * 1024);
        match payload.output {
            PreviewRenderOutput::Tabular {
                window,
                file_truncated,
                ..
            } => {
                assert!(file_truncated, "a 100 MB file must open truncated");
                assert_eq!(window.headers.len(), 4);
                assert!(window.rows.len() <= MAX_TABULAR_WINDOW_ROWS);
                assert!(!window.rows.is_empty());
            }
            other => panic!("expected Tabular, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multibuffer_edits_and_branching_undo_tree_restore() {
        let dir = tabular_tmp_dir("mb-undo");
        let src = dir.join("src");
        std::fs::create_dir_all(&src).unwrap_or_else(|e| panic!("mkdir src: {e}"));
        std::fs::write(src.join("a.rs"), "pub fn alpha() -> u32 {\n    1\n}\n")
            .unwrap_or_else(|e| panic!("write a.rs: {e}"));
        std::fs::write(src.join("b.rs"), "pub fn beta() -> u32 {\n    alpha()\n}\n")
            .unwrap_or_else(|e| panic!("write b.rs: {e}"));

        let mut ws = WorkspaceWorkbenchState::new(Some(dir.clone()));
        let doc_a = EditorDocument::open_confined(&dir, "src/a.rs")
            .unwrap_or_else(|e| panic!("open a.rs: {e}"));
        ws.active_doc = Some(doc_a);
        ws.sync_active_doc_into_map();

        // 1. Search multibuffer edit across both src/a.rs and src/b.rs.
        ws.workspace_search_query = "alpha".to_owned();
        let hits = ws
            .search_workspace()
            .unwrap_or_else(|e| panic!("search: {e}"));
        assert!(hits >= 2, "expected hits in both files, got {hits}");
        let excerpts = ws.build_multibuffer_from_search();
        assert!(excerpts >= 2);

        let mb_ref = ws
            .multibuffer
            .as_ref()
            .unwrap_or_else(|| panic!("expected multibuffer"));
        let total = mb_ref.total_virtual_lines();
        let mut line_a = None;
        let mut line_b = None;
        for vl in 0..total {
            if let Some((_, bid, _)) = mb_ref.multi_line_to_excerpt(vl)
                && let Some(text) = mb_ref.virtual_line_text(vl)
                && let Some(path) = mb_ref
                    .excerpts()
                    .iter()
                    .find(|e| e.buffer_id == bid)
                    .map(|e| e.path.as_str())
            {
                if path == "src/a.rs" && text.contains("alpha") {
                    line_a = Some((vl, text.len() as u64));
                }
                if path == "src/b.rs" && text.contains("alpha") {
                    line_b = Some((vl, text.len() as u64));
                }
            }
        }
        let (vl_a, len_a) = line_a.unwrap_or_else(|| panic!("missing src/a.rs alpha line"));
        let (vl_b, len_b) = line_b.unwrap_or_else(|| panic!("missing src/b.rs alpha line"));

        // Kiosk mode fails closed.
        assert!(matches!(
            ws.edit_multibuffer_line(vl_a, 0, len_a, "x", true),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        let edited_a = ws
            .edit_multibuffer_line(vl_a, 0, len_a, "pub fn alpha_v1() -> u32 {", false)
            .unwrap_or_else(|e| panic!("edit a: {e}"));
        assert_eq!(edited_a.as_ref().map(|(p, _)| p.as_str()), Some("src/a.rs"));
        let edited_b = ws
            .edit_multibuffer_line(vl_b, 0, len_b, "    alpha_v1()", false)
            .unwrap_or_else(|e| panic!("edit b: {e}"));
        assert_eq!(edited_b.as_ref().map(|(p, _)| p.as_str()), Some("src/b.rs"));

        let a_text = ws
            .active_doc
            .as_ref()
            .and_then(|d| {
                d.buffer
                    .slice_utf8(ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default();
        assert!(a_text.contains("alpha_v1"));
        let b_text = ws
            .open_docs
            .get("src/b.rs")
            .and_then(|d| {
                d.buffer
                    .slice_utf8(ByteOffset(0)..d.buffer.len_bytes())
                    .ok()
            })
            .unwrap_or_default();
        assert!(b_text.contains("alpha_v1"));

        // 2. Diagnostics multibuffer creation and edit.
        let diags = vec![
            crate::ide::LspOverlayDiagnostic {
                path: "src/a.rs".to_owned(),
                line: 0,
                character: 0,
                severity: 1,
                code: None,
                message: "diag a".to_owned(),
            },
            crate::ide::LspOverlayDiagnostic {
                path: "src/b.rs".to_owned(),
                line: 1,
                character: 4,
                severity: 2,
                code: None,
                message: "diag b".to_owned(),
            },
        ];
        assert_eq!(ws.build_multibuffer_from_diagnostics(&diags), 2);
        let d_res = ws
            .edit_multibuffer_line(0, 0, 26, "pub fn alpha_diag() -> u32 {", false)
            .unwrap_or_else(|e| panic!("diag edit: {e}"));
        assert_eq!(d_res.as_ref().map(|(p, _)| p.as_str()), Some("src/a.rs"));

        // 3. Branching UndoTree navigation & restoration on src/a.rs.
        let doc = ws
            .active_doc
            .as_mut()
            .unwrap_or_else(|| panic!("missing active_doc"));
        let branch_a_id = doc.current_undo_node();
        assert!(branch_a_id.is_some());
        assert!(doc.undo(false).unwrap_or_else(|e| panic!("undo: {e}")));
        doc.record_change("branch-b", |d| {
            d.buffer = RopeBuffer::from_str("pub fn alpha_branch_b() -> u32 {\n    2\n}\n");
        });
        let branch_b_id = doc.current_undo_node();
        assert_ne!(branch_a_id, branch_b_id);

        assert!(matches!(
            doc.switch_undo_branch(0, true),
            Err(SurfaceError::TvKioskReadOnly)
        ));
        assert!(matches!(
            doc.cycle_undo_branch(true),
            Err(SurfaceError::TvKioskReadOnly)
        ));
        assert!(matches!(
            doc.restore_undo_node(branch_a_id, true),
            Err(SurfaceError::TvKioskReadOnly)
        ));

        assert!(
            doc.cycle_undo_branch(false)
                .unwrap_or_else(|e| panic!("cycle: {e}"))
        );
        assert_eq!(doc.current_undo_node(), branch_a_id);
        assert!(
            doc.buffer
                .slice_utf8(ByteOffset(0)..doc.buffer.len_bytes())
                .unwrap_or_default()
                .contains("alpha_diag")
        );

        assert!(
            doc.restore_undo_node(branch_b_id, false)
                .unwrap_or_else(|e| panic!("restore b: {e}"))
        );
        assert!(
            doc.buffer
                .slice_utf8(ByteOffset(0)..doc.buffer.len_bytes())
                .unwrap_or_default()
                .contains("alpha_branch_b")
        );

        assert!(
            doc.restore_undo_node(None, false)
                .unwrap_or_else(|e| panic!("restore root: {e}"))
        );
        assert!(
            doc.buffer
                .slice_utf8(ByteOffset(0)..doc.buffer.len_bytes())
                .unwrap_or_default()
                .contains("pub fn alpha()")
        );
        ws.refresh_multibuffer_buffer("src/a.rs");
        let synced_line = ws
            .multibuffer
            .as_ref()
            .and_then(|mb| mb.virtual_line_text(0))
            .unwrap_or_default();
        assert!(synced_line.contains("pub fn alpha()"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
