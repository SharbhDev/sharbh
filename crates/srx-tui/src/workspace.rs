//! Confined pure-Rust workspace search and windowed file reader for `srx-tui`.

use crate::TuiError;
#[cfg(not(target_arch = "wasm32"))]
use srx_editor::search_workspace_fs;
use srx_editor::{SearchQuery, WorkspaceSearchConfig, is_likely_binary};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

/// Maximum search matches returned by [`search_tui_workspace`].
pub const MAX_TUI_SEARCH_MATCHES: usize = 50;
/// Maximum candidate files walked by [`search_tui_workspace`].
pub const MAX_TUI_SEARCH_FILES: usize = 10_000;
/// Maximum single file size scanned by [`search_tui_workspace`] (`2 MiB`).
pub const MAX_TUI_SEARCH_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum total bytes scanned by [`search_tui_workspace`] (`32 MiB`).
pub const MAX_TUI_SEARCH_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum regular file size read by [`read_tui_file_window`] (`256 KiB`).
pub const MAX_TUI_FILE_BYTES: u64 = 256 * 1024;
/// Default maximum line count returned by [`read_tui_file_window`].
pub const DEFAULT_TUI_VIEW_LINES: usize = 40;
/// Maximum byte length accepted for a workspace search query.
pub const MAX_TUI_SEARCH_QUERY_BYTES: usize = 512;
/// Maximum byte length accepted for a relative workspace path.
pub const MAX_TUI_REL_PATH_BYTES: usize = 1_024;
/// Maximum path segment depth accepted for a relative workspace path.
pub const MAX_TUI_PATH_DEPTH: usize = 64;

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

/// Single bounded workspace search hit for terminal display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiSearchHit {
    pub rel_path: String,
    pub line: u64,
    pub preview: String,
}

/// Windowed UTF-8 excerpt from a confined regular workspace file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TuiFileExcerpt {
    pub rel_path: String,
    pub start_line: usize,
    pub total_lines: usize,
    pub lines: Vec<(usize, String)>,
}

/// Returns `true` for sensitive paths excluded from terminal search and file viewing.
pub fn is_sensitive_path(rel_path: &str) -> bool {
    srx_policy::is_sensitive_search_path(rel_path)
}

/// Runs bounded two-pass workspace search via `srx-editor`, skipping ignored and sensitive paths.
///
/// Returns `(hits, files_scanned, truncated)`.
pub fn search_tui_workspace(
    root: &Path,
    query: &str,
    case_sensitive: bool,
) -> Result<(Vec<TuiSearchHit>, usize, bool), TuiError> {
    if query.is_empty() {
        return Ok((Vec::new(), 0, false));
    }
    if query.len() > MAX_TUI_SEARCH_QUERY_BYTES {
        return Err(TuiError::RenderFailed {
            detail: format!("search query exceeds {MAX_TUI_SEARCH_QUERY_BYTES} bytes"),
        });
    }
    if query
        .chars()
        .any(|c| c == '\0' || c.is_control() || crate::app::is_bidi_control(c))
    {
        return Err(TuiError::RenderFailed {
            detail: "search query contains forbidden control or bidi characters".to_owned(),
        });
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (root, case_sensitive);
        Err(TuiError::RenderFailed {
            detail: "workspace search is unavailable on wasm32".to_owned(),
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let mut search_query = SearchQuery::literal(query.to_owned());
        search_query.case_sensitive = case_sensitive;
        search_query.max_results = MAX_TUI_SEARCH_MATCHES;
        let config = WorkspaceSearchConfig {
            query: search_query,
            respect_gitignore: true,
            include_hidden: false,
            max_file_bytes: MAX_TUI_SEARCH_FILE_BYTES,
            max_total_bytes: MAX_TUI_SEARCH_TOTAL_BYTES,
            max_matches_per_file: 16,
            max_files: MAX_TUI_SEARCH_FILES,
            ..WorkspaceSearchConfig::default()
        };
        let report = search_workspace_fs(root, &config).map_err(|e| TuiError::RenderFailed {
            detail: format!("workspace search failed: {e}"),
        })?;
        let mut hits: Vec<TuiSearchHit> = report
            .matches
            .into_iter()
            .filter(|m| !is_sensitive_path(&m.rel_path))
            .map(|m| TuiSearchHit {
                rel_path: m.rel_path,
                line: m.line,
                preview: m.preview,
            })
            .collect();
        let exceeded = hits.len() > MAX_TUI_SEARCH_MATCHES;
        if exceeded {
            hits.truncate(MAX_TUI_SEARCH_MATCHES);
        }
        let truncated = report.stats.truncated || exceeded;
        Ok((hits, report.stats.files_scanned, truncated))
    }
}

fn validate_rel_segments(rel_path: &str) -> Result<Vec<&str>, TuiError> {
    if rel_path.is_empty()
        || rel_path.len() > MAX_TUI_REL_PATH_BYTES
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::app::is_bidi_control(c))
    {
        return Err(TuiError::RenderFailed {
            detail: format!("invalid workspace path '{rel_path}'"),
        });
    }
    let mut segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.ends_with('.') || seg.ends_with(' ') {
            return Err(TuiError::RenderFailed {
                detail: format!("path escapes workspace root: '{rel_path}'"),
            });
        }
        segments.push(seg);
        if segments.len() > MAX_TUI_PATH_DEPTH {
            return Err(TuiError::RenderFailed {
                detail: format!("path exceeds max depth ({MAX_TUI_PATH_DEPTH}): '{rel_path}'"),
            });
        }
    }
    if segments.is_empty() {
        return Err(TuiError::RenderFailed {
            detail: "workspace path cannot be empty".to_owned(),
        });
    }
    if is_sensitive_path(rel_path) {
        return Err(TuiError::RenderFailed {
            detail: format!("sensitive path blocked: '{rel_path}'"),
        });
    }
    Ok(segments)
}

fn open_regular_nofollow(path: &Path) -> Result<File, TuiError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK)
            .open(path)
            .map_err(|e| TuiError::RenderFailed {
                detail: format!("cannot open file safely: {e}"),
            })
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|e| TuiError::RenderFailed {
            detail: format!("cannot open file: {e}"),
        })
    }
}

/// Reads a bounded UTF-8 window from a regular non-symlink file beneath `root`.
pub fn read_tui_file_window(
    root: &Path,
    rel_path: &str,
    start_line_1based: usize,
    max_lines: usize,
) -> Result<TuiFileExcerpt, TuiError> {
    let segments = validate_rel_segments(rel_path)?;
    let root_meta = fs::symlink_metadata(root).map_err(|e| TuiError::RenderFailed {
        detail: format!("cannot stat workspace root: {e}"),
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(TuiError::RenderFailed {
            detail: "workspace root must be a regular non-symlink directory".to_owned(),
        });
    }
    let canon_root = fs::canonicalize(root).map_err(|e| TuiError::RenderFailed {
        detail: format!("cannot canonicalize workspace root: {e}"),
    })?;

    let mut cur = canon_root.clone();
    let last_idx = segments.len() - 1;
    let mut pre_target_meta = None;
    for (idx, seg) in segments.iter().enumerate() {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| TuiError::RenderFailed {
            detail: format!("cannot inspect '{rel_path}': {e}"),
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(TuiError::RenderFailed {
                detail: format!("symlink path blocked: '{rel_path}'"),
            });
        }
        if idx < last_idx {
            if !ft.is_dir() {
                return Err(TuiError::RenderFailed {
                    detail: format!("parent path is not a directory: '{rel_path}'"),
                });
            }
        } else {
            if !ft.is_file() {
                return Err(TuiError::RenderFailed {
                    detail: format!("target is not a regular file: '{rel_path}'"),
                });
            }
            if meta.len() > MAX_TUI_FILE_BYTES {
                return Err(TuiError::RenderFailed {
                    detail: format!("file exceeds {MAX_TUI_FILE_BYTES} byte limit: '{rel_path}'"),
                });
            }
            pre_target_meta = Some(meta);
        }
    }

    let canonical = fs::canonicalize(&cur).map_err(|e| TuiError::RenderFailed {
        detail: format!("cannot canonicalize '{rel_path}': {e}"),
    })?;
    if !canonical.starts_with(&canon_root) {
        return Err(TuiError::RenderFailed {
            detail: format!("canonical path escapes workspace root: '{rel_path}'"),
        });
    }

    let file = open_regular_nofollow(&canonical)?;
    let open_meta = file.metadata().map_err(|e| TuiError::RenderFailed {
        detail: format!("cannot stat opened file '{rel_path}': {e}"),
    })?;
    if !open_meta.file_type().is_file() {
        return Err(TuiError::RenderFailed {
            detail: format!("opened target is not a regular file: '{rel_path}'"),
        });
    }
    #[cfg(unix)]
    if let Some(pre) = pre_target_meta {
        use std::os::unix::fs::MetadataExt;
        if (open_meta.dev(), open_meta.ino()) != (pre.dev(), pre.ino()) {
            return Err(TuiError::RenderFailed {
                detail: format!("target changed between stat and open: '{rel_path}'"),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = pre_target_meta;
    if open_meta.len() > MAX_TUI_FILE_BYTES {
        return Err(TuiError::RenderFailed {
            detail: format!("file exceeds {MAX_TUI_FILE_BYTES} byte limit: '{rel_path}'"),
        });
    }

    let mut bytes = Vec::new();
    file.take(MAX_TUI_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| TuiError::RenderFailed {
            detail: format!("cannot read '{rel_path}': {e}"),
        })?;
    if (bytes.len() as u64) > MAX_TUI_FILE_BYTES {
        return Err(TuiError::RenderFailed {
            detail: format!("file grew beyond {MAX_TUI_FILE_BYTES} byte limit: '{rel_path}'"),
        });
    }
    if is_likely_binary(&bytes) {
        return Err(TuiError::RenderFailed {
            detail: format!("binary file blocked in text view: '{rel_path}'"),
        });
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| TuiError::RenderFailed {
        detail: format!("file is not valid UTF-8: '{rel_path}'"),
    })?;

    let all_lines: Vec<&str> = text.lines().collect();
    let total_lines = all_lines.len();
    let start_line = start_line_1based.max(1);
    let cap = max_lines.clamp(1, DEFAULT_TUI_VIEW_LINES);
    let start_idx = start_line.saturating_sub(1).min(total_lines);
    let lines = all_lines
        .iter()
        .skip(start_idx)
        .take(cap)
        .enumerate()
        .map(|(offset, content)| (start_idx + offset + 1, (*content).to_owned()))
        .collect();

    Ok(TuiFileExcerpt {
        rel_path: rel_path.to_owned(),
        start_line,
        total_lines,
        lines,
    })
}

#[cfg(test)]
mod tests {
    use super::read_tui_file_window;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn read_tui_file_window_reads_regular_and_blocks_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-tui-ws-test-{}-{nanos}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let file = dir.join("lib.rs");
        let _ = fs::write(&file, "line1\nline2\nline3\n");
        let excerpt = read_tui_file_window(&dir, "lib.rs", 2, 2)
            .unwrap_or_else(|e| panic!("expected excerpt: {e}"));
        assert_eq!(excerpt.total_lines, 3);
        assert_eq!(
            excerpt.lines,
            vec![(2, "line2".to_owned()), (3, "line3".to_owned())]
        );

        #[cfg(unix)]
        {
            let link = dir.join("link.rs");
            let _ = std::os::unix::fs::symlink(&file, &link);
            assert!(read_tui_file_window(&dir, "link.rs", 1, 5).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
