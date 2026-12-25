//! Clean-room `K-INV-15`-compliant Zed Editor and Zed Delta state and slash workflows for
//! `srx-tui` (`/zed`, `/delta`).
//!
//! Pure data + `srx-kit` JSONC importers: zero `srx-vcs`, zero `rusqlite`, zero `tokio`,
//! zero proprietary `delta.dev` / `zed.dev` / `zed.industries` endpoints.

use srx_kit::{
    ImportedZedThemeFamily, SettingScope, ZedBaseKeymap, ZedDebugConfig, ZedKeymapBinding,
    ZedLayoutStyle, ZedSettings, ZedSnippetCatalog, ZedThemeMode, import_zed_debug_jsonc,
    import_zed_keymap_jsonc, import_zed_settings_jsonc, import_zed_snippets_jsonc,
    merge_zed_settings,
};
use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Component, Path};

/// Maximum causal provenance operations cached in `srx-tui`.
pub const MAX_TUI_DELTA_OPS: usize = 512;
/// Maximum virtual worktrees tracked in `srx-tui`.
pub const MAX_TUI_DELTA_WORKTREES: usize = 64;
/// Maximum anchored review comments tracked in `srx-tui`.
pub const MAX_TUI_DELTA_COMMENTS: usize = 256;
const MAX_TUI_IGNORED_UNSAFE_KEYS: usize = 256;
const MAX_ZED_FILE_BYTES: u64 = 256 * 1024;
const FORBIDDEN_CLOUD_HOSTS: &[&str] = &["delta.dev", "zed.dev", "zed.industries"];

#[cfg(unix)]
const UNIX_O_NOFOLLOW: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

#[cfg(unix)]
const UNIX_O_NONBLOCK: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

fn is_bidi_or_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn trim_token_punct(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '<' | '>'
        )
    })
}

fn matches_secret_prefix(candidate: &str) -> bool {
    const CASE_SENSITIVE_PREFIXES: &[&str] = &[
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "AKIA",
        "ASIA",
        "AIza",
    ];
    if CASE_SENSITIVE_PREFIXES
        .iter()
        .any(|p| candidate.starts_with(p))
    {
        return true;
    }
    candidate.to_ascii_lowercase().starts_with("bearer")
}

fn is_secret_token(raw_tok: &str) -> bool {
    let trimmed = trim_token_punct(raw_tok);
    if matches_secret_prefix(trimmed) {
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once('=')
        && matches_secret_prefix(trim_token_punct(rhs))
    {
        return true;
    }
    if let Some((_, rhs)) = trimmed.split_once(':')
        && matches_secret_prefix(trim_token_punct(rhs))
    {
        return true;
    }
    false
}

fn is_bearer_label(raw_tok: &str) -> bool {
    trim_token_punct(raw_tok)
        .trim_end_matches(':')
        .eq_ignore_ascii_case("bearer")
}

fn scrub_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    let _ = chars.next();
                }
                None => {}
            }
            continue;
        }
        if is_bidi_or_invisible(c) || c.is_control() {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    let mut toks = Vec::new();
    let mut redact_next = false;
    for tok in out.split_whitespace() {
        if redact_next {
            toks.push("[REDACTED]");
            redact_next = false;
            continue;
        }
        if is_bearer_label(tok) {
            toks.push("[REDACTED]");
            redact_next = true;
        } else if is_secret_token(tok) {
            toks.push("[REDACTED]");
        } else {
            toks.push(tok);
        }
    }
    toks.join(" ")
}

fn validate_clean_id(id: &str, label: &str) -> Result<(), String> {
    if id.is_empty()
        || id.len() > 128
        || id == "."
        || id == ".."
        || id.contains("..")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!("invalid {label}"));
    }
    Ok(())
}

fn validate_tui_rel_path(path: &str) -> Result<(), String> {
    if path.is_empty()
        || path.len() > 1_024
        || path.starts_with('/')
        || path.ends_with('/')
        || path.contains('\\')
        || path.contains(':')
        || path
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || path
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
    {
        return Err("invalid Delta file path".to_owned());
    }
    Ok(())
}

fn parse_relay_host(authority: &str) -> Result<&str, String> {
    if authority.is_empty() {
        return Err("invalid relay URL".to_owned());
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inner, after)) = rest.split_once(']') else {
            return Err("invalid relay URL".to_owned());
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid relay URL".to_owned());
        }
        if !after.is_empty() {
            let Some(port_s) = after.strip_prefix(':') else {
                return Err("invalid relay URL".to_owned());
            };
            let port: u16 = port_s.parse().map_err(|_| "invalid relay URL".to_owned())?;
            if port == 0 {
                return Err("invalid relay URL".to_owned());
            }
        }
        inner
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err("invalid relay URL".to_owned());
        }
        let host = if let Some((h, port_s)) = authority.split_once(':') {
            if port_s.contains(':') {
                return Err("invalid relay URL".to_owned());
            }
            let port: u16 = port_s.parse().map_err(|_| "invalid relay URL".to_owned())?;
            if port == 0 {
                return Err("invalid relay URL".to_owned());
            }
            h
        } else {
            authority
        };
        if host.is_empty()
            || host.starts_with('.')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        {
            return Err("invalid relay URL".to_owned());
        }
        host
    };
    Ok(host)
}

fn validate_self_hosted_relay_url(relay_url: &str) -> Result<String, String> {
    let trimmed = relay_url.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| {
            c.is_control()
                || is_bidi_or_invisible(c)
                || c.is_whitespace()
                || matches!(c, '@' | '\\' | '?' | '#' | '&')
        })
    {
        return Err("invalid relay URL".to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_https, rest) = if let Some(r) = lower.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = lower.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("relay URL must use https:// or loopback http://".to_owned());
    };
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, p),
        None => (rest, ""),
    };
    if path_rest.split('/').any(|seg| seg == "..") {
        return Err("invalid relay URL".to_owned());
    }
    let host = parse_relay_host(authority)?;
    let host_norm = host.trim_end_matches('.');
    if host_norm.is_empty() {
        return Err("invalid relay URL".to_owned());
    }
    if host_norm
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified())
    {
        return Err("invalid relay URL".to_owned());
    }
    if FORBIDDEN_CLOUD_HOSTS
        .iter()
        .any(|h| host_norm == *h || host_norm.ends_with(&format!(".{h}")))
    {
        return Err("proprietary Zed/Delta Cloud endpoints are refused".to_owned());
    }
    if !is_https {
        let is_loopback = host_norm == "localhost"
            || host_norm
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback());
        if !is_loopback {
            return Err("relay URL must use https:// or loopback http://".to_owned());
        }
    }
    Ok(trimmed.to_owned())
}

fn is_safe_import_dir(dir: &Path) -> bool {
    !dir.as_os_str().is_empty()
        && !dir.components().any(|c| matches!(c, Component::ParentDir))
        && !dir
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible(c))
}

fn read_regular_capped(path: &Path) -> Option<String> {
    let pre = fs::symlink_metadata(path).ok()?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() || pre.len() > MAX_ZED_FILE_BYTES
    {
        return None;
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    let post = file.metadata().ok()?;
    if !post.file_type().is_file() || post.len() > MAX_ZED_FILE_BYTES {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return None;
        }
    }
    let mut buf = Vec::new();
    file.take(MAX_ZED_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_ZED_FILE_BYTES {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// One causal provenance operation cached inside [`TuiZedDeltaState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDeltaOp {
    pub op_id: u64,
    pub worktree_id: String,
    pub author_label: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub summary: String,
}

/// Lightweight virtual worktree pointer inside [`TuiZedDeltaState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDeltaWorktree {
    pub id: String,
    pub name: String,
    pub head_op_id: u64,
    pub thread_id: String,
}

/// Anchored review comment cached inside [`TuiZedDeltaState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TuiDeltaComment {
    pub id: u64,
    pub file_path: String,
    pub line_1based: usize,
    pub author: String,
    pub body: String,
    pub resolved: bool,
}

/// Headless Zed + Zed Delta state backing `/zed` and `/delta` commands in `srx-tui`.
#[derive(Clone, Debug)]
pub struct TuiZedDeltaState {
    pub settings: ZedSettings,
    pub keymap_bindings: Vec<ZedKeymapBinding>,
    pub debug_configs: Vec<ZedDebugConfig>,
    pub snippets: ZedSnippetCatalog,
    pub imported_theme: Option<ImportedZedThemeFamily>,
    pub ignored_unsafe_keys: Vec<String>,
    pub workspace_trusted: bool,
    pub show_inline_blame: bool,
    pub active_thread_id: String,
    pub active_worktree_id: String,
    pub last_share_link: Option<String>,
    next_op_id: u64,
    next_vwt_seq: u64,
    next_comment_id: u64,
    pub ops: VecDeque<TuiDeltaOp>,
    pub worktrees: BTreeMap<String, TuiDeltaWorktree>,
    pub comments: Vec<TuiDeltaComment>,
}

impl Default for TuiZedDeltaState {
    fn default() -> Self {
        let mut worktrees = BTreeMap::new();
        worktrees.insert(
            "vwt-main".to_owned(),
            TuiDeltaWorktree {
                id: "vwt-main".to_owned(),
                name: "main".to_owned(),
                head_op_id: 0,
                thread_id: "thread-main".to_owned(),
            },
        );
        Self {
            settings: ZedSettings::default(),
            keymap_bindings: Vec::new(),
            debug_configs: Vec::new(),
            snippets: ZedSnippetCatalog::default(),
            imported_theme: None,
            ignored_unsafe_keys: Vec::new(),
            workspace_trusted: false,
            show_inline_blame: false,
            active_thread_id: "thread-main".to_owned(),
            active_worktree_id: "vwt-main".to_owned(),
            last_share_link: None,
            next_op_id: 1,
            next_vwt_seq: 1,
            next_comment_id: 1,
            ops: VecDeque::new(),
            worktrees,
            comments: Vec::new(),
        }
    }
}

impl TuiZedDeltaState {
    /// Returns a compact header badge string when Zed config or Delta state is active.
    pub fn header_badge(&self) -> String {
        format!(
            "Delta:{} ({})",
            self.active_worktree_id,
            self.settings.layout_style.label()
        )
    }

    fn push_ignored_keys(&mut self, keys: Vec<String>) {
        for key in keys {
            if self.ignored_unsafe_keys.len() >= MAX_TUI_IGNORED_UNSAFE_KEYS {
                break;
            }
            let clean = scrub_text(&key, 128);
            if !clean.is_empty() && !self.ignored_unsafe_keys.contains(&clean) {
                self.ignored_unsafe_keys.push(clean);
            }
        }
    }

    /// Passively imports regular non-symlink `.zed/*.json` files from `dir/.zed/`.
    pub fn import_workspace_dir(&mut self, dir: &Path) -> usize {
        if !is_safe_import_dir(dir) {
            return 0;
        }
        let zed_dir = dir.join(".zed");
        let Ok(meta) = fs::symlink_metadata(&zed_dir) else {
            return 0;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return 0;
        }
        let mut count = 0usize;
        if let Some(raw) = read_regular_capped(&zed_dir.join("settings.json"))
            && let Ok(imported) = import_zed_settings_jsonc(&raw, SettingScope::Workspace)
        {
            self.push_ignored_keys(imported.ignored_unsafe_keys);
            self.settings =
                merge_zed_settings(&self.settings, &imported.settings, self.workspace_trusted);
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("keymap.json"))
            && let Ok(bindings) = import_zed_keymap_jsonc(&raw)
        {
            self.keymap_bindings = bindings;
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("debug.json"))
            && let Ok(dbg) = import_zed_debug_jsonc(&raw)
        {
            self.push_ignored_keys(dbg.ignored_unsafe_keys);
            self.debug_configs = dbg.configs;
            count += 1;
        }
        if let Some(raw) = read_regular_capped(&zed_dir.join("snippets.json"))
            && let Ok(cat) = import_zed_snippets_jsonc(&raw)
        {
            self.snippets = cat;
            count += 1;
        }
        count
    }

    /// Hydrates sanitized Delta provenance, worktrees, and comments from `srxd`.
    pub fn apply_daemon_snapshot(&mut self, snap: &srx_proto::DeltaSnapshotResp) {
        self.active_worktree_id = scrub_text(&snap.active_worktree_id, 64);
        self.worktrees.clear();
        for wt in snap.worktrees.iter().take(MAX_TUI_DELTA_WORKTREES) {
            let clean_id = scrub_text(&wt.id, 64);
            if clean_id.is_empty() {
                continue;
            }
            self.worktrees.insert(
                clean_id.clone(),
                TuiDeltaWorktree {
                    id: clean_id,
                    name: scrub_text(&wt.name, 64),
                    head_op_id: wt.head_op_id,
                    thread_id: scrub_text(&wt.thread_id, 64),
                },
            );
        }
        if self.worktrees.is_empty() {
            self.worktrees.insert(
                "vwt-main".to_owned(),
                TuiDeltaWorktree {
                    id: "vwt-main".to_owned(),
                    name: "main".to_owned(),
                    head_op_id: 0,
                    thread_id: "thread-main".to_owned(),
                },
            );
        }
        if self.active_worktree_id.is_empty()
            || !self.worktrees.contains_key(&self.active_worktree_id)
        {
            self.active_worktree_id = if self.worktrees.contains_key("vwt-main") {
                "vwt-main".to_owned()
            } else {
                self.worktrees
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_else(|| "vwt-main".to_owned())
            };
        }
        self.ops.clear();
        let mut max_op = 0u64;
        for op in snap.ops.iter().rev().take(MAX_TUI_DELTA_OPS).rev() {
            max_op = max_op.max(op.op_id);
            self.ops.push_back(TuiDeltaOp {
                op_id: op.op_id,
                worktree_id: scrub_text(&op.worktree_id, 64),
                author_label: scrub_text(&op.author_label, 64),
                file_path: scrub_text(&op.file_path, 256),
                line_start: op.line_start,
                line_end: op.line_end,
                summary: scrub_text(&op.summary, 256),
            });
        }
        self.next_op_id = max_op.saturating_add(1);
        self.comments.clear();
        let mut max_c = 0u64;
        for c in snap.comments.iter().take(MAX_TUI_DELTA_COMMENTS) {
            max_c = max_c.max(c.id);
            self.comments.push(TuiDeltaComment {
                id: c.id,
                file_path: scrub_text(&c.file_path, 256),
                line_1based: c.line_1based,
                author: scrub_text(&c.author, 64),
                body: scrub_text(&c.body, 256),
                resolved: c.resolved,
            });
        }
        self.next_comment_id = max_c.saturating_add(1);
    }

    /// Executes a `/zed <subcommand>` action with trust and kiosk enforcement.
    pub fn run_zed_command(&mut self, args: &str, kiosk: bool) -> Result<String, String> {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("status");
        match sub {
            "status" => Ok(format!(
                "[zed] layout={} keymap={} theme={} tab={} relnum={} blame={} trusted={} unsafe_stripped={}",
                self.settings.layout_style.label(),
                self.settings.base_keymap.label(),
                self.settings.theme.mode.label(),
                self.settings.tab_size,
                self.settings.relative_line_numbers,
                self.show_inline_blame,
                self.workspace_trusted,
                self.ignored_unsafe_keys.len()
            )),
            "import" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let dir = parts.next().unwrap_or(".");
                let dir_path = Path::new(dir);
                if !is_safe_import_dir(dir_path) {
                    return Err("invalid import directory path".to_owned());
                }
                let loaded = self.import_workspace_dir(dir_path);
                let safe_dir = scrub_text(dir, 256);
                Ok(format!(
                    "[zed] imported {loaded} config file(s) from {safe_dir}"
                ))
            }
            "layout" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.layout_style = match self.settings.layout_style {
                    ZedLayoutStyle::Classic => ZedLayoutStyle::AgenticDelta,
                    ZedLayoutStyle::AgenticDelta => ZedLayoutStyle::Classic,
                };
                Ok(format!(
                    "[zed] layout={}",
                    self.settings.layout_style.label()
                ))
            }
            "keymap" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.base_keymap = match self.settings.base_keymap {
                    ZedBaseKeymap::VSCode => ZedBaseKeymap::JetBrains,
                    ZedBaseKeymap::JetBrains => ZedBaseKeymap::SublimeText,
                    ZedBaseKeymap::SublimeText => ZedBaseKeymap::Atom,
                    ZedBaseKeymap::Atom => ZedBaseKeymap::Emacs,
                    ZedBaseKeymap::Emacs => ZedBaseKeymap::TextMate,
                    ZedBaseKeymap::TextMate => ZedBaseKeymap::None,
                    ZedBaseKeymap::None => ZedBaseKeymap::VSCode,
                };
                Ok(format!(
                    "[zed] keymap={}",
                    self.settings.base_keymap.label()
                ))
            }
            "theme-mode" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.theme.mode = match self.settings.theme.mode {
                    ZedThemeMode::System => ZedThemeMode::Dark,
                    ZedThemeMode::Dark => ZedThemeMode::Light,
                    ZedThemeMode::Light => ZedThemeMode::System,
                };
                Ok(format!(
                    "[zed] theme-mode={}",
                    self.settings.theme.mode.label()
                ))
            }
            "relnum" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.settings.relative_line_numbers = !self.settings.relative_line_numbers;
                Ok(format!(
                    "[zed] relative_line_numbers={}",
                    self.settings.relative_line_numbers
                ))
            }
            "blame" => {
                self.show_inline_blame = !self.show_inline_blame;
                Ok(format!("[zed] inline_blame={}", self.show_inline_blame))
            }
            "trust" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                self.workspace_trusted = true;
                Ok("[zed] workspace marked trusted".to_owned())
            }
            "task" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                if !self.workspace_trusted {
                    return Err("untrusted workspace: run /zed trust first".to_owned());
                }
                Ok("[zed] task dispatch authorized for trusted workspace".to_owned())
            }
            "debug" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                if !self.workspace_trusted {
                    return Err("untrusted workspace: run /zed trust first".to_owned());
                }
                Ok(format!(
                    "[zed] debug ready ({} imported config(s))",
                    self.debug_configs.len()
                ))
            }
            other => Err(format!(
                "unknown /zed subcommand: {}",
                scrub_text(other, 64)
            )),
        }
    }

    /// Executes a `/delta <subcommand>` action with immutable rewind and cloud-refusal guards.
    pub fn run_delta_command(&mut self, args: &str, kiosk: bool) -> Result<String, String> {
        let mut parts = args.split_whitespace();
        let sub = parts.next().unwrap_or("status");
        match sub {
            "status" => Ok(format!(
                "[delta] worktree={} ops={} worktrees={} comments={}",
                self.active_worktree_id,
                self.ops.len(),
                self.worktrees.len(),
                self.comments.len()
            )),
            "ops" => {
                if self.ops.is_empty() {
                    return Ok("[delta] no recorded causal ops yet".to_owned());
                }
                let lines = self
                    .ops
                    .iter()
                    .rev()
                    .take(5)
                    .map(|o| {
                        format!(
                            "#{} {} {}:{}..{} {}",
                            o.op_id,
                            o.author_label,
                            o.file_path,
                            o.line_start,
                            o.line_end,
                            o.summary
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | ");
                Ok(format!("[delta] {lines}"))
            }
            "fork" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let name = scrub_text(parts.next().unwrap_or("branch"), 64);
                if name.is_empty() || self.worktrees.len() >= MAX_TUI_DELTA_WORKTREES {
                    return Err("cannot fork virtual worktree".to_owned());
                }
                let base = self
                    .worktrees
                    .get(&self.active_worktree_id)
                    .map_or(0, |w| w.head_op_id);
                self.next_vwt_seq = self.next_vwt_seq.saturating_add(1);
                let id = format!("vwt-{}", self.next_vwt_seq);
                self.worktrees.insert(
                    id.clone(),
                    TuiDeltaWorktree {
                        id: id.clone(),
                        name: name.clone(),
                        head_op_id: base,
                        thread_id: self.active_thread_id.clone(),
                    },
                );
                self.active_worktree_id = id.clone();
                Ok(format!(
                    "[delta] forked virtual worktree {id} ({name}) at op {base}"
                ))
            }
            "switch" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let target = parts.next().unwrap_or("");
                if !self.worktrees.contains_key(target) {
                    return Err(format!(
                        "unknown virtual worktree: {}",
                        scrub_text(target, 64)
                    ));
                }
                self.active_worktree_id = target.to_owned();
                Ok(format!("[delta] switched to {target}"))
            }
            "rewind" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let op_id: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "usage: /delta rewind <op_id>".to_owned())?;
                if op_id != 0 && !self.ops.iter().any(|o| o.op_id == op_id) {
                    return Err(format!("unknown op_id: {op_id}"));
                }
                if let Some(wt) = self.worktrees.get_mut(&self.active_worktree_id) {
                    wt.head_op_id = op_id;
                }
                Ok(format!(
                    "[delta] rewound {} to op {op_id} ({} immutable ops preserved)",
                    self.active_worktree_id,
                    self.ops.len()
                ))
            }
            "blame" => {
                let target = parts.next().unwrap_or("");
                let Some((file, line_s)) = target.rsplit_once(':') else {
                    return Err("usage: /delta blame <file>:<line>".to_owned());
                };
                validate_tui_rel_path(file)?;
                let line: usize = line_s
                    .parse()
                    .map_err(|_| "invalid blame line number".to_owned())?;
                if let Some(op) =
                    self.ops.iter().rev().find(|o| {
                        o.file_path == file && (o.line_start..=o.line_end).contains(&line)
                    })
                {
                    Ok(format!(
                        "[delta] blame {file}:{line} -> {} (op #{}): {}",
                        op.author_label, op.op_id, op.summary
                    ))
                } else {
                    Ok(format!("[delta] no provenance at {file}:{line}"))
                }
            }
            "comment" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let target = parts.next().unwrap_or("");
                let Some((file, line_s)) = target.rsplit_once(':') else {
                    return Err("usage: /delta comment <file>:<line> <text>".to_owned());
                };
                validate_tui_rel_path(file)?;
                let line: usize = line_s
                    .parse()
                    .map_err(|_| "invalid comment line number".to_owned())?;
                let body = scrub_text(&parts.collect::<Vec<_>>().join(" "), 256);
                if line == 0 || body.is_empty() || self.comments.len() >= MAX_TUI_DELTA_COMMENTS {
                    return Err("invalid review comment".to_owned());
                }
                let id = self.next_comment_id;
                self.next_comment_id = self.next_comment_id.saturating_add(1);
                self.comments.push(TuiDeltaComment {
                    id,
                    file_path: file.to_owned(),
                    line_1based: line,
                    author: "tui".to_owned(),
                    body,
                    resolved: false,
                });
                Ok(format!("[delta] added comment #{id} at {file}:{line}"))
            }
            "resolve" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let id: u64 = parts
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| "usage: /delta resolve <id>".to_owned())?;
                let Some(c) = self.comments.iter_mut().find(|c| c.id == id) else {
                    return Err(format!("comment not found: {id}"));
                };
                c.resolved = true;
                Ok(format!("[delta] resolved comment #{id}"))
            }
            "share" => {
                if kiosk {
                    return Err("TV kiosk is read-only".to_owned());
                }
                let thread_id = parts.next().unwrap_or(&self.active_thread_id);
                validate_clean_id(thread_id, "thread_id")?;
                let relay_url = parts
                    .next()
                    .ok_or_else(|| "usage: /delta share <thread_id> <relay_url>".to_owned())?;
                let clean_relay = validate_self_hosted_relay_url(relay_url)?;
                let link = format!("srx://thread/{thread_id}?relay={clean_relay}");
                self.last_share_link = Some(link.clone());
                Ok(format!("[delta] share {link}"))
            }
            other => Err(format!(
                "unknown /delta subcommand: {}",
                scrub_text(other, 64)
            )),
        }
    }
}

#[cfg(test)]
mod zed_hardening_tests {
    use super::*;

    #[test]
    fn scrub_text_strips_ansi_and_unicode_tags_before_secret_redaction() {
        let obfuscated = "token sk-\u{E0061}1234567890123456789012345";
        let scrubbed = scrub_text(obfuscated, 256);
        assert_eq!(scrubbed, "token [REDACTED]");

        let ansi = "\x1b[31mhello\x1b[0m \x1b]0;title\x07world";
        assert_eq!(scrub_text(ansi, 256), "hello world");
    }

    #[test]
    fn relay_url_rejects_unspecified_ips_parent_traversal_and_tags() {
        assert!(validate_self_hosted_relay_url("https://0.0.0.0/relay").is_err());
        assert!(validate_self_hosted_relay_url("https://[::]/relay").is_err());
        assert!(validate_self_hosted_relay_url("https://relay.example.com/../secret").is_err());
        assert!(validate_self_hosted_relay_url("https://relay.example.com/ok\u{E0061}").is_err());
        assert!(validate_self_hosted_relay_url("https://relay.example.com/ws").is_ok());
    }
}
