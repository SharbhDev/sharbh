//! Fail-closed workspace explorer, fuzzy quick-open, `RopeBuffer` editor, and pure-Rust previews.

use crate::security::{MAX_MARKDOWN_PREVIEW_BYTES, PreviewRenderOutput, PreviewRenderer};
#[cfg(not(target_arch = "wasm32"))]
use srx_editor::search_workspace_fs;
use srx_editor::{
    ByteOffset, CursorSelection, DeclarativeMacro, DefaultModalEngine, DeleteDir, DiffOp,
    EditorDiagnostic, EditorMacroOp, EditorSession, FoldIndex, GitIgnoreRules, KeymapMode,
    LineEnding, MAX_MACRO_FUEL_MS, MAX_MULTI_CURSOR_LIMIT, MAX_UNDO_BYTES, MacroRecorder,
    MacroReplayError, ModalEngine, ModalKey, ModalOutcome, ModelineSettings, MonotonicClock,
    MotionUnit, MultiBuffer, MultiCursorState, ReplaceOptions, ReplaceReport, RopeBuffer,
    SearchMatch, SearchQuery, SoftUndoStack, TextBuffer, TextEdit, TokenQuality, TokenSpan,
    TokenStore, UndoTree, WorkspaceSearchConfig, WorkspaceSearchMatch, WorkspaceSearchStats,
    auto_close_pair, compute_auto_indent, compute_line_diff, find_matching_bracket,
    is_likely_binary, parse_modeline, score_fuzzy, search_buffer,
};
use srx_kit::{SurfaceError, WorkspaceSplitState};
use srx_policy::{LinearSecretMatcher, ScrubStatus, SecretMatcher};
use srx_proto::CharOffset;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum number of files indexed by [`WorkspaceExplorer::scan_dir`].
pub const MAX_WORKSPACE_FILES: usize = 2_048;
/// Maximum directory depth traversed by [`WorkspaceExplorer::scan_dir`].
pub const MAX_SCAN_DEPTH: usize = 10;
/// Maximum file size opened in [`EditorDocument`] (`512 KiB`).
pub const MAX_EDITOR_FILE_BYTES: u64 = 512 * 1024;
/// Maximum file size read by [`preview_confined`] (`10 MiB`).
pub const MAX_PREVIEW_FILE_BYTES: u64 = 10 * 1024 * 1024;
/// Maximum `.gitignore` file size parsed at workspace root (`256 KiB`).
const MAX_ROOT_GITIGNORE_BYTES: u64 = 256 * 1024;
/// Number of lines shown per page in the desktop editor viewport.
pub const DEFAULT_EDITOR_PAGE_LINES: usize = 40;
/// Maximum line count eagerly folded/diffed on `EditorDocument::open_confined` (Wave 3).
pub const EAGER_DERIVED_MAX_LINES: usize = 200;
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
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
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
        || rel_path
            .chars()
            .any(|c| c.is_control() || is_bidi_override(c))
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
    pub gutter_marks: BTreeMap<usize, GutterMarkKind>,
    pub session: EditorSession,
    pub expected_blake3: [u8; 32],
    edit_ts_seq: u64,
    soft_undo_stack: SoftUndoStack,
    macro_recorder: MacroRecorder,
    pub last_macro: Option<DeclarativeMacro>,
    replaying_macro: bool,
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
            doc.populate_token_store_window(EAGER_DERIVED_MAX_LINES);
        }
        Ok(doc)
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
        self.folds.recompute(&self.buffer);
        self.populate_token_store_window(4_000);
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
        let indent = compute_auto_indent(trimmed, 4, true);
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
        let (edits, after) = self
            .cursors
            .build_indent_edits(&self.buffer, indent, "    ")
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
                let edits = srx_editor::reindent_edits(&self.buffer, range, "    ")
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

    /// Reverts the most recent transaction in [`UndoTree`].
    pub fn undo(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let restored = self
            .undo_tree
            .undo(&mut self.buffer)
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

    /// Reapplies the next transaction in [`UndoTree`].
    pub fn redo(&mut self, kiosk_tv: bool) -> Result<bool, SurfaceError> {
        if kiosk_tv {
            return Err(SurfaceError::TvKioskReadOnly);
        }
        let restored = self
            .undo_tree
            .redo(&mut self.buffer)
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

    /// Atomically saves the buffer to `root/rel_path` after kiosk, protected-path, secret, and symlink checks.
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
        let bytes = self.buffer.to_bytes();
        let matcher = LinearSecretMatcher::default();
        if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
            return Err(SurfaceError::SecretBlocked);
        }
        let target = resolve_confined_path(root, &self.rel_path)?;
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
    let bytes = read_capped_regular_file(&target, MAX_PREVIEW_FILE_BYTES, rel_path)?;
    let size_bytes = bytes.len() as u64;
    let ext_kind = classify_extension(rel_path);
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
                    },
                )
            }
        }
    };

    Ok(WorkspacePreviewPayload {
        rel_path: rel_path.to_owned(),
        kind,
        size_bytes,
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
            if files.contains_key(&hit.rel_path) || is_sensitive_search_path(&hit.rel_path) {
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
        Ok(report)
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

    /// Opens a confined file into `active_doc` and/or `active_preview` based on its kind.
    pub fn open_file(&mut self, rel_path: &str) -> Result<FilePreviewKind, SurfaceError> {
        let Some(ref root) = self.root else {
            return Err(SurfaceError::Platform(
                "no workspace directory configured".to_owned(),
            ));
        };
        let kind = classify_extension(rel_path);
        match kind {
            FilePreviewKind::Code => {
                let doc = EditorDocument::open_confined(root, rel_path)?;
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
                let doc = EditorDocument::open_confined(root, rel_path)?;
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

    /// Persists dirty open documents through `srx_kit::hotexit` after secret scanning.
    ///
    /// Dirty buffers containing secrets are omitted and never written to disk.
    pub fn save_hot_exit(
        &self,
        hot_exit_dir: &Path,
        profile_path: &str,
        now_unix_ms: u64,
    ) -> Result<usize, SurfaceError> {
        let matcher = LinearSecretMatcher::default();
        let mut entries = Vec::new();
        for (path, doc) in &self.open_docs {
            if !doc.dirty {
                continue;
            }
            let bytes = doc.buffer.to_bytes();
            if let ScrubStatus::SecretFound { .. } = matcher.scan(&bytes) {
                continue;
            }
            let mut base_blake3_hex = String::with_capacity(64);
            for b in doc.expected_blake3 {
                use std::fmt::Write;
                let _ = write!(&mut base_blake3_hex, "{b:02x}");
            }
            entries.push(srx_kit::HotExitDeltaEntry {
                doc_id: path.clone(),
                path: Some(path.clone()),
                base_blake3_hex,
                delta_bytes: bytes,
                updated_unix_ms: now_unix_ms,
            });
        }
        let manifest = srx_kit::HotExitManifest {
            schema_version: srx_kit::HOT_EXIT_SCHEMA_VERSION,
            profile_hash: srx_kit::profile_hash_8hex(profile_path),
            entries,
        };
        let saved_count = manifest.entries.len();
        srx_kit::write_manifest_atomic(
            hot_exit_dir,
            &manifest,
            srx_kit::HOT_EXIT_MAX_BUFFER_DESKTOP_BYTES,
        )
        .map_err(|e| SurfaceError::Platform(format!("hot-exit write failed: {e}")))?;
        Ok(saved_count)
    }

    /// Restores dirty buffers from `hot_exit_dir`, quarantining corrupt manifests cleanly.
    pub fn restore_hot_exit(&mut self, hot_exit_dir: &Path) -> Result<usize, SurfaceError> {
        let now_unix_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let Some(manifest) = srx_kit::read_manifest_or_quarantine(hot_exit_dir, now_unix_secs)
            .map_err(|e| SurfaceError::Platform(format!("hot-exit read failed: {e}")))?
        else {
            return Ok(0);
        };
        let mut restored = 0usize;
        for entry in manifest.entries {
            let rel_path = entry.path.unwrap_or(entry.doc_id);
            let Ok(buffer) = RopeBuffer::from_bytes(&entry.delta_bytes) else {
                continue;
            };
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
            restored = restored.saturating_add(1);
        }
        Ok(restored)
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

        let saved = match ws.save_hot_exit(&hot_dir, "/profile/default", 1_700_000_000_000) {
            Ok(n) => n,
            Err(err) => panic!("save_hot_exit failed: {err}"),
        };
        assert_eq!(saved, 1);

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
        let saved = ws
            .save_hot_exit(&hot_dir, "/profile/default", 1_700_000_000_000)
            .unwrap_or_else(|e| panic!("save_hot_exit: {e}"));
        assert_eq!(saved, 1);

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
            content.push_str(&format!("pub fn item_{idx}() -> usize {{ {idx} }}\n"));
        }
        std::fs::write(dir.join("large.rs"), &content).unwrap_or_else(|e| panic!("write: {e}"));

        let mut doc = EditorDocument::open_confined(&dir, "large.rs")
            .unwrap_or_else(|e| panic!("open large.rs: {e}"));
        assert!(doc.derived_dirty);
        assert_eq!(doc.derived_token_lines, EAGER_DERIVED_MAX_LINES);
        let line0 = "pub fn item_0() -> usize { 0 }";
        let cached = doc.cached_syntax_highlights_for_line(0, line0);
        assert!(
            cached.iter().any(|(r, role)| &line0[r.clone()] == "pub"
                && *role == crate::syntax::SyntaxRole::Keyword)
        );
        assert!(doc.ensure_derived_fresh());
        assert!(!doc.derived_dirty);
        assert!(!doc.ensure_derived_fresh());
        assert!(doc.derived_token_lines >= 350);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
