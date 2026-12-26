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
use srx_policy::{
    LinearSecretMatcher, SecretMatcher, is_invisible_format, validate_relay_authority,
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

fn scrub_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for c in raw.chars() {
        if is_invisible_format(c) || c.is_control() {
            continue;
        }
        if out.len().saturating_add(c.len_utf8()) > max_bytes {
            break;
        }
        out.push(c);
    }
    let (redacted, _) = LinearSecretMatcher::new().redact(&out);
    redacted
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
            .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err("invalid Delta file path".to_owned());
    }
    Ok(())
}

fn validate_self_hosted_relay_url(relay_url: &str) -> Result<String, String> {
    validate_relay_authority(relay_url.trim())
        .map(|validated| validated.canonical_url)
        .map_err(|err| err.to_string())
}

fn is_safe_import_dir(dir: &Path) -> bool {
    !dir.as_os_str().is_empty()
        && !dir.components().any(|c| matches!(c, Component::ParentDir))
        && !dir
            .to_string_lossy()
            .chars()
            .any(|c| c.is_control() || is_invisible_format(c))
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

/// Validated `/collab` slash command action dispatched to `srxd` (`0x00D0..=0x00D4`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TuiCollabAction {
    Join {
        thread_id: String,
        relay_url: Option<String>,
    },
    Leave {
        room_id: String,
    },
    Follow {
        target_node_id: Option<[u8; 32]>,
    },
    Voice {
        room_id: String,
        muted: bool,
        deafened: bool,
    },
    Cursors {
        room_id: String,
    },
}

fn parse_hex_node_id(raw: &str) -> Result<[u8; 32], String> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("node_id must be 64 hexadecimal characters".to_owned());
    }
    let mut out = [0u8; 32];
    for (idx, pair) in raw.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(pair).map_err(|_| "invalid hex node_id".to_owned())?;
        out[idx] = u8::from_str_radix(s, 16).map_err(|_| "invalid hex node_id".to_owned())?;
    }
    Ok(out)
}

/// Parses and validates a `/collab` command against TV kiosk and relay SSRF policies.
pub fn parse_tui_collab_command(arg: &str, kiosk: bool) -> Result<TuiCollabAction, String> {
    let mut parts = arg.split_whitespace();
    let sub = parts
        .next()
        .ok_or_else(|| "usage: /collab <join|leave|follow|voice|cursors> ...".to_owned())?;
    match sub {
        "join" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let thread_id = parts
                .next()
                .ok_or_else(|| "usage: /collab join <thread_id> [relay_url]".to_owned())?;
            validate_clean_id(thread_id, "thread_id")?;
            let relay_url = match parts.next() {
                Some(raw) => Some(validate_self_hosted_relay_url(raw)?),
                None => None,
            };
            Ok(TuiCollabAction::Join {
                thread_id: thread_id.to_owned(),
                relay_url,
            })
        }
        "leave" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let room_id = parts
                .next()
                .ok_or_else(|| "usage: /collab leave <room_id>".to_owned())?;
            validate_clean_id(room_id, "room_id")?;
            Ok(TuiCollabAction::Leave {
                room_id: room_id.to_owned(),
            })
        }
        "follow" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let target = parts
                .next()
                .ok_or_else(|| "usage: /collab follow <node_id_hex|off>".to_owned())?;
            let target_node_id =
                if target.eq_ignore_ascii_case("off") || target.eq_ignore_ascii_case("none") {
                    None
                } else {
                    Some(parse_hex_node_id(target)?)
                };
            Ok(TuiCollabAction::Follow { target_node_id })
        }
        "voice" => {
            if kiosk {
                return Err("TV kiosk is read-only".to_owned());
            }
            let room_id = parts.next().ok_or_else(|| {
                "usage: /collab voice <room_id> <mute|unmute|deafen|undeafen>".to_owned()
            })?;
            validate_clean_id(room_id, "room_id")?;
            let mode = parts.next().ok_or_else(|| {
                "usage: /collab voice <room_id> <mute|unmute|deafen|undeafen>".to_owned()
            })?;
            let (muted, deafened) = match mode {
                "mute" => (true, false),
                "unmute" | "undeafen" => (false, false),
                "deafen" => (true, true),
                other => {
                    return Err(format!(
                        "unknown voice mode '{}'; expected mute|unmute|deafen|undeafen",
                        scrub_text(other, 32)
                    ));
                }
            };
            Ok(TuiCollabAction::Voice {
                room_id: room_id.to_owned(),
                muted,
                deafened,
            })
        }
        "cursors" => {
            let room_id = match parts.next() {
                Some(raw) if !raw.is_empty() => {
                    validate_clean_id(raw, "room_id")?;
                    raw.to_owned()
                }
                _ => String::new(),
            };
            Ok(TuiCollabAction::Cursors { room_id })
        }
        other => Err(format!(
            "unknown /collab subcommand: {}",
            scrub_text(other, 64)
        )),
    }
}
