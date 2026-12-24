//! Built-in language registry (`16` core languages) and passive toolchain detector (`FF-152`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero script execution when probing repositories.

use crate::store::is_bidi_override;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};

fn is_invisible_format(c: char) -> bool {
    is_bidi_override(c)
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{17B4}'
                | '\u{17B5}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200D}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2060}'..='\u{2065}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

fn is_unsafe_hint_char(c: char) -> bool {
    c.is_control()
        || is_invisible_format(c)
        || matches!(
            c,
            ';' | '|' | '&' | '`' | '$' | '<' | '>' | '\0' | '\r' | '\n'
        )
}

fn sanitize_version_hint(raw: &str, max_len: usize) -> Option<String> {
    let without_comment = raw.split('#').next().unwrap_or(raw).trim();
    if without_comment.is_empty()
        || without_comment.len() > max_len
        || without_comment.chars().any(is_unsafe_hint_char)
    {
        return None;
    }
    Some(without_comment.to_owned())
}

/// Maximum bytes read from a passive toolchain manifest file (`64 KiB`).
pub const MAX_TOOLCHAIN_MANIFEST_BYTES: u64 = 64 * 1024;

/// Static language configuration inspired by modern tree-sitter + LSP editors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanguageConfig {
    pub id: &'static str,
    pub name: &'static str,
    pub extensions: &'static [&'static str],
    pub line_comment: &'static str,
    pub block_comment: Option<(&'static str, &'static str)>,
    pub brackets: &'static [(&'static str, &'static str)],
    pub tab_size: usize,
    pub hard_tabs: bool,
    pub lsp_binary: Option<&'static str>,
    pub lsp_args: &'static [&'static str],
    pub toolchain_files: &'static [&'static str],
}

/// Built-in registry of `16` core languages.
pub const BUILTIN_LANGUAGES: &[LanguageConfig] = &[
    LanguageConfig {
        id: "rust",
        name: "Rust",
        extensions: &["rs"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]"), ("(", ")"), ("<", ">")],
        tab_size: 4,
        hard_tabs: false,
        lsp_binary: Some("rust-analyzer"),
        lsp_args: &[],
        toolchain_files: &["rust-toolchain.toml", "rust-toolchain", "Cargo.toml"],
    },
    LanguageConfig {
        id: "typescript",
        name: "TypeScript",
        extensions: &["ts", "tsx", "mts", "cts"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]"), ("(", ")"), ("<", ">")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: Some("typescript-language-server"),
        lsp_args: &["--stdio"],
        toolchain_files: &["tsconfig.json", "package.json", ".nvmrc"],
    },
    LanguageConfig {
        id: "javascript",
        name: "JavaScript",
        extensions: &["js", "jsx", "mjs", "cjs"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]"), ("(", ")")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: Some("typescript-language-server"),
        lsp_args: &["--stdio"],
        toolchain_files: &["package.json", ".nvmrc", ".node-version"],
    },
    LanguageConfig {
        id: "python",
        name: "Python",
        extensions: &["py", "pyi"],
        line_comment: "#",
        block_comment: None,
        brackets: &[("{", "}"), ("[", "]"), ("(", ")")],
        tab_size: 4,
        hard_tabs: false,
        lsp_binary: Some("pyright-langserver"),
        lsp_args: &["--stdio"],
        toolchain_files: &[".python-version", "pyproject.toml"],
    },
    LanguageConfig {
        id: "go",
        name: "Go",
        extensions: &["go"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]"), ("(", ")")],
        tab_size: 4,
        hard_tabs: true,
        lsp_binary: Some("gopls"),
        lsp_args: &["serve"],
        toolchain_files: &["go.mod", "go.work"],
    },
    LanguageConfig {
        id: "c",
        name: "C",
        extensions: &["c", "h"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]"), ("(", ")")],
        tab_size: 4,
        hard_tabs: false,
        lsp_binary: Some("clangd"),
        lsp_args: &[],
        toolchain_files: &["compile_commands.json", "CMakeLists.txt"],
    },
    LanguageConfig {
        id: "cpp",
        name: "C++",
        extensions: &["cc", "cpp", "cxx", "hh", "hpp", "hxx"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]"), ("(", ")"), ("<", ">")],
        tab_size: 4,
        hard_tabs: false,
        lsp_binary: Some("clangd"),
        lsp_args: &[],
        toolchain_files: &["compile_commands.json", "CMakeLists.txt"],
    },
    LanguageConfig {
        id: "json",
        name: "JSON",
        extensions: &["json", "jsonc"],
        line_comment: "//",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("[", "]")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: None,
        lsp_args: &[],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "toml",
        name: "TOML",
        extensions: &["toml"],
        line_comment: "#",
        block_comment: None,
        brackets: &[("{", "}"), ("[", "]")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: Some("taplo"),
        lsp_args: &["lsp", "stdio"],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "yaml",
        name: "YAML",
        extensions: &["yaml", "yml"],
        line_comment: "#",
        block_comment: None,
        brackets: &[("{", "}"), ("[", "]")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: Some("yaml-language-server"),
        lsp_args: &["--stdio"],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "markdown",
        name: "Markdown",
        extensions: &["md", "markdown"],
        line_comment: "",
        block_comment: None,
        brackets: &[("(", ")"), ("[", "]")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: Some("marksman"),
        lsp_args: &["server"],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "html",
        name: "HTML",
        extensions: &["html", "htm"],
        line_comment: "",
        block_comment: Some(("<!--", "-->")),
        brackets: &[("<", ">"), ("(", ")")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: None,
        lsp_args: &[],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "css",
        name: "CSS",
        extensions: &["css", "scss"],
        line_comment: "",
        block_comment: Some(("/*", "*/")),
        brackets: &[("{", "}"), ("(", ")")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: None,
        lsp_args: &[],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "shell",
        name: "Shell",
        extensions: &["sh", "bash", "zsh"],
        line_comment: "#",
        block_comment: None,
        brackets: &[("{", "}"), ("[", "]"), ("(", ")")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: Some("bash-language-server"),
        lsp_args: &["start"],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "sql",
        name: "SQL",
        extensions: &["sql"],
        line_comment: "--",
        block_comment: Some(("/*", "*/")),
        brackets: &[("(", ")")],
        tab_size: 2,
        hard_tabs: false,
        lsp_binary: None,
        lsp_args: &[],
        toolchain_files: &[],
    },
    LanguageConfig {
        id: "zig",
        name: "Zig",
        extensions: &["zig"],
        line_comment: "//",
        block_comment: None,
        brackets: &[("{", "}"), ("[", "]"), ("(", ")")],
        tab_size: 4,
        hard_tabs: false,
        lsp_binary: Some("zls"),
        lsp_args: &[],
        toolchain_files: &["build.zig", "build.zig.zon"],
    },
];

/// Looks up a language configuration by canonical ID.
pub fn language_by_id(id: &str) -> Option<&'static LanguageConfig> {
    let lower = id.trim().to_ascii_lowercase();
    BUILTIN_LANGUAGES.iter().find(|lang| lang.id == lower)
}

/// Detects a [`LanguageConfig`] using an optional passive modeline hint or file extension.
pub fn detect_language(path: &str, modeline_ft: Option<&str>) -> Option<&'static LanguageConfig> {
    if let Some(ft) = modeline_ft {
        let lower = ft.trim().to_ascii_lowercase();
        let mapped = match lower.as_str() {
            "rs" => "rust",
            "ts" | "typescriptreact" => "typescript",
            "js" | "javascriptreact" => "javascript",
            "py" => "python",
            "c++" => "cpp",
            "sh" | "bash" | "zsh" => "shell",
            other => other,
        };
        if let Some(cfg) = language_by_id(mapped) {
            return Some(cfg);
        }
    }
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())?;
    BUILTIN_LANGUAGES
        .iter()
        .find(|lang| lang.extensions.contains(&ext.as_str()))
}

/// Passive toolchain metadata detected from repository manifest files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainInfo {
    pub language_id: String,
    pub source_file: String,
    pub version_hint: Option<String>,
}

/// Selects and caches detected passive toolchains for a workspace root.
#[derive(Debug, Clone, Default)]
pub struct ToolchainSelector {
    detected: Vec<ToolchainInfo>,
    active: std::collections::BTreeMap<String, String>,
}

impl ToolchainSelector {
    /// Scans `workspace_root` passively (zero subprocesses, symlink-safe capped reads).
    pub fn scan_workspace(workspace_root: &Path) -> Self {
        let mut detected = Vec::new();
        if workspace_root.as_os_str().is_empty()
            || workspace_root
                .to_string_lossy()
                .chars()
                .any(|c| c.is_control() || is_invisible_format(c))
            || workspace_root
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Self {
                detected,
                active: std::collections::BTreeMap::new(),
            };
        }
        let Ok(root_meta) = fs::symlink_metadata(workspace_root) else {
            return Self {
                detected,
                active: std::collections::BTreeMap::new(),
            };
        };
        if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
            return Self {
                detected,
                active: std::collections::BTreeMap::new(),
            };
        }
        for lang in BUILTIN_LANGUAGES {
            for &rel in lang.toolchain_files {
                let candidate = workspace_root.join(rel);
                let Ok(meta) = fs::symlink_metadata(&candidate) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    continue;
                }
                let hint = read_capped_text(&candidate, MAX_TOOLCHAIN_MANIFEST_BYTES)
                    .and_then(|text| extract_version_hint(rel, &text));
                detected.push(ToolchainInfo {
                    language_id: lang.id.to_owned(),
                    source_file: rel.to_owned(),
                    version_hint: hint,
                });
            }
        }
        Self {
            detected,
            active: std::collections::BTreeMap::new(),
        }
    }

    /// Returns all passively detected toolchains.
    pub fn detected(&self) -> &[ToolchainInfo] {
        &self.detected
    }

    /// Sets the active toolchain label for `language_id`.
    pub fn select_active(&mut self, language_id: &str, version_hint: &str) -> bool {
        if language_by_id(language_id).is_none() {
            return false;
        }
        let Some(clean) = sanitize_version_hint(version_hint, 128) else {
            return false;
        };
        self.active.insert(language_id.to_ascii_lowercase(), clean);
        true
    }

    /// Returns the active or first detected toolchain hint for `language_id`.
    pub fn active_for(&self, language_id: &str) -> Option<&str> {
        let key = language_id.to_ascii_lowercase();
        if let Some(chosen) = self.active.get(&key) {
            return Some(chosen.as_str());
        }
        self.detected
            .iter()
            .find(|t| t.language_id == key)
            .and_then(|t| t.version_hint.as_deref())
    }
}

fn read_capped_text(path: &Path, max_bytes: u64) -> Option<String> {
    let pre = fs::symlink_metadata(path).ok()?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() || pre.len() > max_bytes {
        return None;
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        opts.custom_flags(0x0100 | 0x0004); // O_NOFOLLOW | O_NONBLOCK
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        opts.custom_flags(0o100000 | 0o004000); // O_NOFOLLOW | O_NONBLOCK
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        opts.custom_flags(0o400000 | 0o004000); // O_NOFOLLOW | O_NONBLOCK
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (meta.dev(), meta.ino()) != (pre.dev(), pre.ino()) {
            return None;
        }
    }
    let mut buf = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut buf)
        .ok()?;
    if (buf.len() as u64) > max_bytes || buf.chars().any(|c| c == '\0' || is_invisible_format(c)) {
        return None;
    }
    Some(buf)
}

fn extract_version_hint(file_name: &str, text: &str) -> Option<String> {
    let first_non_empty = |t: &str| {
        t.lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .and_then(|l| sanitize_version_hint(l, 64))
    };
    match file_name {
        ".python-version" | ".nvmrc" | ".node-version" | "rust-toolchain" => first_non_empty(text),
        "rust-toolchain.toml" => text.lines().find_map(|l| {
            let trimmed = l.trim();
            let rest = trimmed.strip_prefix("channel")?.trim().strip_prefix('=')?;
            let val = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            sanitize_version_hint(val, 64)
        }),
        "go.mod" => text.lines().find_map(|l| {
            let rest = l.trim().strip_prefix("go ")?;
            sanitize_version_hint(rest, 64)
        }),
        "Cargo.toml" => text.lines().find_map(|l| {
            let trimmed = l.trim();
            let rest = trimmed
                .strip_prefix("rust-version")?
                .trim()
                .strip_prefix('=')?;
            let val = rest
                .split('#')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            sanitize_version_hint(val, 64)
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_capped_text_enforces_cap_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!(
            "srx-index-lang-read-{}-{stamp}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let ok = dir.join(".python-version");
        if let Err(e) = fs::write(&ok, "3.12.2\n") {
            panic!("write failed: {e}");
        }
        assert_eq!(read_capped_text(&ok, 64).as_deref(), Some("3.12.2\n"));
        assert_eq!(read_capped_text(&ok, 3), None);

        #[cfg(unix)]
        {
            let link = dir.join("link-version");
            if let Err(e) = std::os::unix::fs::symlink(&ok, &link) {
                panic!("symlink failed: {e}");
            }
            assert_eq!(read_capped_text(&link, 64), None);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
