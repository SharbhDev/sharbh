//! Zero-`unsafe` desktop OS shell adapters (`desktop` feature, `FF-071`, `FF-072`, `FF-075`, `FF-079`).
//!
//! Uses documented CLI/OS seams only; zero Objective-C/AppKit runtime swizzles.

use crate::SysError;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Allowlisted external editor executables for `ExternalLauncher` (`FF-075`).
pub const ALLOWED_EXTERNAL_EDITORS: &[&str] = &[
    "code", "cursor", "zed", "nvim", "vim", "helix", "hx", "emacs", "subl", "idea",
];

/// Allowlisted OS opener executables permitted by [`ExternalLauncher::spawn_detached`].
pub const ALLOWED_OS_OPENERS: &[&str] = &["open", "xdg-open", "explorer", "rundll32"];

/// Notification payload scrubbed of control characters before OS dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesktopNotification {
    pub title: String,
    pub body: String,
    pub silent: bool,
}

/// Sink trait for injectable DND-aware desktop notification tests.
pub trait NotificationSink: Send + Sync {
    fn is_dnd_active(&self) -> bool;
    fn send(&self, notice: &DesktopNotification) -> Result<(), SysError>;
}

/// DND-aware desktop notifier (`FF-072`).
pub struct DesktopNotifier {
    sink: Arc<dyn NotificationSink>,
}

impl DesktopNotifier {
    /// Creates a notifier wrapping `sink`.
    pub fn new(sink: Arc<dyn NotificationSink>) -> Self {
        Self { sink }
    }

    /// Dispatches a notification unless Do Not Disturb is active. Returns `true` if sent.
    pub fn notify(&self, title: &str, body: &str, urgent: bool) -> Result<bool, SysError> {
        if self.sink.is_dnd_active() && !urgent {
            return Ok(false);
        }
        let clean_title = sanitize_notice_text(title, 128);
        let clean_body = sanitize_notice_text(body, 512);
        if clean_title.is_empty() {
            return Err(SysError::Io(
                "notification title must be non-empty".to_owned(),
            ));
        }
        self.sink.send(&DesktopNotification {
            title: clean_title,
            body: clean_body,
            silent: !urgent,
        })?;
        Ok(true)
    }
}

fn sanitize_notice_text(input: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' => match chars.peek().copied() {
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
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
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
            _ => {
                if (ch.is_control() && ch != ' ') || crate::is_bidi_or_invisible(ch) {
                    continue;
                }
                if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                    break;
                }
                out.push(ch);
            }
        }
    }
    out.trim().to_owned()
}

/// Backend trait for keep-awake sleep-inhibition assertions (`FF-072`).
pub trait PowerAssertionBackend: Send + Sync {
    fn acquire(&self, reason: &str) -> Result<u64, SysError>;
    fn release(&self, token: u64);
}

/// RAII keep-awake assertion that automatically releases on drop (`FF-072`).
pub struct KeepAwakeGuard {
    backend: Arc<dyn PowerAssertionBackend>,
    token: Option<u64>,
}

impl KeepAwakeGuard {
    /// Acquires a sleep-inhibition assertion tied to this guard's lifetime.
    pub fn acquire(
        backend: Arc<dyn PowerAssertionBackend>,
        reason: &str,
    ) -> Result<Self, SysError> {
        let clean = sanitize_notice_text(reason, 128);
        if clean.is_empty() {
            return Err(SysError::Io(
                "keep-awake reason must be non-empty".to_owned(),
            ));
        }
        let token = backend.acquire(&clean)?;
        Ok(Self {
            backend,
            token: Some(token),
        })
    }

    /// Releases the assertion early if still held.
    pub fn release(mut self) {
        if let Some(tok) = self.token.take() {
            self.backend.release(tok);
        }
    }
}

impl Drop for KeepAwakeGuard {
    fn drop(&mut self) {
        if let Some(tok) = self.token.take() {
            self.backend.release(tok);
        }
    }
}

/// Window-focus-scoped clipboard trait (`FF-079`).
pub trait ClipboardBackend: Send + Sync {
    fn read_text(&self) -> Result<String, SysError>;
    fn write_text(&self, text: &str) -> Result<(), SysError>;
}

/// In-memory clipboard fake for deterministic tests (`FF-069`).
#[derive(Default)]
pub struct MemoryClipboard {
    buf: Mutex<String>,
}

impl ClipboardBackend for MemoryClipboard {
    fn read_text(&self) -> Result<String, SysError> {
        self.buf
            .lock()
            .map(|g| g.clone())
            .map_err(|_| SysError::Io("clipboard lock poisoned".to_owned()))
    }

    fn write_text(&self, text: &str) -> Result<(), SysError> {
        if text.len() > 256 * 1024 {
            return Err(SysError::Io(
                "clipboard payload exceeds 256 KiB cap".to_owned(),
            ));
        }
        let mut g = self
            .buf
            .lock()
            .map_err(|_| SysError::Io("clipboard lock poisoned".to_owned()))?;
        *g = text.to_owned();
        Ok(())
    }
}

/// Focus-gated clipboard wrapper (`FF-079`).
pub struct OsClipboard {
    backend: Arc<dyn ClipboardBackend>,
}

impl OsClipboard {
    /// Creates a clipboard adapter wrapping `backend`.
    pub fn new(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self { backend }
    }

    /// Reads clipboard text only when the window holds focus.
    pub fn read_if_focused(&self, window_focused: bool) -> Result<String, SysError> {
        if !window_focused {
            return Err(SysError::Unsupported(
                "clipboard read denied without window focus".to_owned(),
            ));
        }
        self.backend.read_text()
    }

    /// Writes clipboard text only when the window holds focus.
    pub fn write_if_focused(&self, window_focused: bool, text: &str) -> Result<(), SysError> {
        if !window_focused {
            return Err(SysError::Unsupported(
                "clipboard write denied without window focus".to_owned(),
            ));
        }
        self.backend.write_text(text)
    }
}

/// Confined external editor, viewer, and file-manager launch command builder (`FF-075`).
pub struct ExternalLauncher;

/// Returns `true` when `rel_path` targets a sensitive credential or repo-config path.
pub fn is_sensitive_launch_path(rel_path: &str) -> bool {
    let normalized = rel_path.replace('\\', "/").to_ascii_lowercase();
    let segs: Vec<&str> = normalized
        .split('/')
        .map(|s| s.trim().trim_end_matches('.'))
        .filter(|s| !s.is_empty())
        .collect();
    if segs
        .windows(2)
        .any(|w| w[0] == ".git" && matches!(w[1], "config" | "hooks" | "credentials"))
    {
        return true;
    }
    segs.iter().any(|seg| {
        *seg == ".env"
            || seg.starts_with(".env.")
            || seg.starts_with("secrets.")
            || seg.ends_with(".env")
            || seg.ends_with(".secrets")
            || matches!(
                *seg,
                ".envrc"
                    | ".ssh"
                    | ".aws"
                    | ".azure"
                    | ".gcp"
                    | ".gnupg"
                    | ".kube"
                    | ".docker"
                    | ".srx"
                    | ".pgpass"
                    | ".my.cnf"
                    | ".vault-token"
                    | ".htpasswd"
                    | ".secret"
                    | ".secrets"
                    | ".git-credentials"
                    | ".netrc"
                    | ".npmrc"
                    | ".pypirc"
                    | "authorized_keys"
                    | "known_hosts"
                    | "credentials.json"
                    | "service-account.json"
                    | "application_default_credentials.json"
                    | "id_rsa"
                    | "id_ed25519"
                    | "id_ecdsa"
                    | "id_dsa"
                    | "id_ed25519_sk"
                    | "id_ecdsa_sk"
            )
            || seg.ends_with(".pem")
            || seg.ends_with(".key")
            || seg.ends_with(".p8")
            || seg.ends_with(".p12")
            || seg.ends_with(".pfx")
            || seg.ends_with(".jks")
            || seg.ends_with(".jwk")
            || seg.ends_with(".kdb")
            || seg.ends_with(".kdbx")
            || seg.ends_with(".ppk")
            || seg.ends_with(".keychain")
            || seg.ends_with(".keychain-db")
    })
}

fn is_safe_launcher_bin(bin: &str) -> bool {
    !bin.is_empty()
        && bin.len() <= 128
        && !bin.starts_with('-')
        && !bin.chars().any(|c| {
            c == '/'
                || c == '\\'
                || c == '\0'
                || c.is_control()
                || c.is_whitespace()
                || crate::is_bidi_or_invisible(c)
                || matches!(
                    c,
                    ':' | ';' | '&' | '|' | '$' | '`' | '"' | '\'' | '<' | '>'
                )
        })
}

impl ExternalLauncher {
    /// Builds a safe `(program, args)` launch vector for an allowlisted external editor.
    /// Places `--` before the target path so filenames starting with `-` cannot act as flags.
    pub fn editor_command(
        editor_bin: &str,
        workspace_root: &Path,
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SysError> {
        let bin = editor_bin.trim();
        if !ALLOWED_EXTERNAL_EDITORS.contains(&bin) {
            return Err(SysError::Unsupported(format!(
                "external editor '{bin}' is not in allowlist"
            )));
        }
        let target = confine_target(workspace_root, rel_path)?;
        Ok((
            bin.to_owned(),
            vec!["--".to_owned(), target.to_string_lossy().into_owned()],
        ))
    }

    /// Builds a safe `(program, args)` launch vector checked against a user-global allowlist.
    ///
    /// Callers must pass only user-global (or `OrgMdm`-intersected) allowlists, never repo-local
    /// config values (`INV-SURF-02`). Places `--` before the confined target path.
    pub fn launcher_command(
        launcher_bin: &str,
        user_global_allowlist: &[String],
        workspace_root: &Path,
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SysError> {
        let bin = launcher_bin.trim();
        if !is_safe_launcher_bin(bin) {
            return Err(SysError::Unsupported(format!(
                "invalid external launcher binary '{bin}'"
            )));
        }
        let allowed = user_global_allowlist.iter().any(|entry| {
            let trimmed = entry.trim();
            is_safe_launcher_bin(trimmed) && trimmed == bin
        });
        if !allowed {
            return Err(SysError::Unsupported(format!(
                "external launcher '{bin}' is not in user-global allowlist"
            )));
        }
        let target = confine_target(workspace_root, rel_path)?;
        Ok((
            bin.to_owned(),
            vec!["--".to_owned(), target.to_string_lossy().into_owned()],
        ))
    }

    /// Builds a safe OS reveal command (`open -R`, `xdg-open`, or `explorer /select,`).
    pub fn reveal_command(
        workspace_root: &Path,
        rel_path: &str,
    ) -> Result<(String, Vec<String>), SysError> {
        let target = confine_target(workspace_root, rel_path)?;
        let target_str = target.to_string_lossy().into_owned();
        #[cfg(target_os = "macos")]
        {
            Ok(("open".to_owned(), vec!["-R".to_owned(), target_str]))
        }
        #[cfg(target_os = "windows")]
        {
            Ok(("explorer".to_owned(), vec![format!("/select,{target_str}")]))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let dir = target
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or(target_str);
            Ok(("xdg-open".to_owned(), vec![dir]))
        }
    }

    /// Builds a confined OS system-browser launch vector for `http://` or `https://` URLs.
    ///
    /// When `airgap_local` is `true`, only loopback hosts (`localhost`, `*.localhost`,
    /// `127.0.0.1`, `::1`) pass without DNS resolution.
    pub fn system_browser_command(
        url: &str,
        airgap_local: bool,
    ) -> Result<(String, Vec<String>), SysError> {
        if url.is_empty()
            || url.len() > 2048
            || url != url.trim()
            || url.starts_with('-')
            || url.contains("%00")
            || url.chars().any(|c| {
                c.is_whitespace()
                    || c.is_control()
                    || crate::is_bidi_or_invisible(c)
                    || matches!(c, '\\' | '"' | '<' | '>' | '`' | '{' | '}' | '|')
            })
        {
            return Err(SysError::Unsupported(
                "invalid system browser URL".to_owned(),
            ));
        }
        let rest = url
            .strip_prefix("https://")
            .or_else(|| url.strip_prefix("http://"))
            .ok_or_else(|| {
                SysError::Unsupported("only http:// and https:// URLs are allowed".to_owned())
            })?;
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if authority.is_empty() || authority.contains('@') {
            return Err(SysError::Unsupported(
                "empty authority or userinfo rejected in system browser URL".to_owned(),
            ));
        }
        let host = if let Some(after_open) = authority.strip_prefix('[') {
            let Some(close_idx) = after_open.find(']') else {
                return Err(SysError::Unsupported(
                    "malformed IPv6 host in system browser URL".to_owned(),
                ));
            };
            let tail = &after_open[close_idx + 1..];
            if !tail.is_empty()
                && !tail.strip_prefix(':').is_some_and(|p| {
                    !p.is_empty()
                        && !p.starts_with('0')
                        && p.bytes().all(|b| b.is_ascii_digit())
                        && p.parse::<u16>().is_ok_and(|port| port > 0)
                })
            {
                return Err(SysError::Unsupported(
                    "malformed port in system browser URL".to_owned(),
                ));
            }
            let inner = &after_open[..close_idx];
            if inner.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(SysError::Unsupported(
                    "invalid IPv6 host in system browser URL".to_owned(),
                ));
            }
            inner
        } else {
            match authority.rsplit_once(':') {
                Some((h, port))
                    if !port.is_empty()
                        && !port.starts_with('0')
                        && port.bytes().all(|b| b.is_ascii_digit())
                        && port.parse::<u16>().is_ok_and(|p| p > 0) =>
                {
                    h
                }
                Some(_) => {
                    return Err(SysError::Unsupported(
                        "malformed port in system browser URL".to_owned(),
                    ));
                }
                None => authority,
            }
        };
        if host.is_empty() {
            return Err(SysError::Unsupported(
                "empty host in system browser URL".to_owned(),
            ));
        }
        let is_loopback = if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
            v6.is_loopback()
        } else {
            if host.len() > 253
                || host.starts_with('.')
                || host.ends_with('.')
                || host.contains("..")
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
                || host.split('.').any(|lbl| {
                    lbl.is_empty() || lbl.len() > 63 || lbl.starts_with('-') || lbl.ends_with('-')
                })
            {
                return Err(SysError::Unsupported(
                    "invalid host in system browser URL".to_owned(),
                ));
            }
            let host_lc = host.to_ascii_lowercase();
            host_lc == "localhost" || host_lc == "127.0.0.1" || host_lc.ends_with(".localhost")
        };
        if airgap_local && !is_loopback {
            return Err(SysError::Unsupported(
                "AirgapLocal blocks non-loopback system browser URLs".to_owned(),
            ));
        }
        #[cfg(target_os = "macos")]
        {
            Ok(("open".to_owned(), vec![url.to_owned()]))
        }
        #[cfg(target_os = "windows")]
        {
            Ok((
                "rundll32".to_owned(),
                vec!["url.dll,FileProtocolHandler".to_owned(), url.to_owned()],
            ))
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Ok(("xdg-open".to_owned(), vec![url.to_owned()]))
        }
    }

    /// Spawns an allowlisted OS opener with null stdio and validated arguments.
    ///
    /// The call returns as soon as the child starts. A named reaper thread waits for the
    /// child, so the opener does not stay in the process table as a zombie.
    pub fn spawn_detached(bin: &str, args: &[String]) -> Result<(), SysError> {
        if !ALLOWED_OS_OPENERS.contains(&bin) {
            return Err(SysError::Unsupported(format!(
                "OS opener '{bin}' is not in allowlist"
            )));
        }
        for arg in args {
            if arg.is_empty()
                || arg.len() > 4_096
                || arg
                    .chars()
                    .any(|c| c == '\0' || c.is_control() || crate::is_bidi_or_invisible(c))
            {
                return Err(SysError::Unsupported(
                    "invalid argument for OS opener".to_owned(),
                ));
            }
        }
        let mut cmd = std::process::Command::new(bin);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        spawn_and_reap(cmd)
            .map(|_| ())
            .map_err(|e| SysError::Io(e.to_string()))
    }
}

/// Starts a reaper thread, then spawns `cmd`, and returns the child pid.
///
/// The reaper thread starts before the child. If the thread cannot start, the function
/// returns that error and spawns nothing, so a child never runs without a reaper. The
/// reaper waits for the child and then exits.
fn spawn_and_reap(mut cmd: std::process::Command) -> std::io::Result<u32> {
    let (tx, rx) = std::sync::mpsc::channel::<std::process::Child>();
    std::thread::Builder::new()
        .name("srx-opener-reap".to_owned())
        .spawn(move || {
            if let Ok(mut child) = rx.recv() {
                let _ = child.wait();
            }
        })?;
    let child = cmd.spawn()?;
    let pid = child.id();
    // `send` fails only when the reaper is gone; then wait inline so no zombie remains.
    if let Err(unsent) = tx.send(child) {
        let mut child = unsent.0;
        let _ = child.wait();
    }
    Ok(pid)
}

fn confine_target(workspace_root: &Path, rel_path: &str) -> Result<PathBuf, SysError> {
    let root_str = workspace_root.to_string_lossy();
    if workspace_root.as_os_str().is_empty()
        || root_str.trim().is_empty()
        || root_str.starts_with('-')
        || root_str
            .chars()
            .any(|c| c == '\0' || c.is_control() || crate::is_bidi_or_invisible(c))
        || workspace_root
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(SysError::PathTraversal(format!(
            "invalid workspace_root '{}'",
            workspace_root.display()
        )));
    }
    if let Ok(root_meta) = std::fs::symlink_metadata(workspace_root)
        && (root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir())
    {
        return Err(SysError::PathTraversal(format!(
            "workspace_root is a symlink or not a directory: '{}'",
            workspace_root.display()
        )));
    }
    if rel_path.trim().is_empty()
        || rel_path.trim() != rel_path
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.contains(':')
        || rel_path
            .chars()
            .any(|c| c.is_control() || crate::is_bidi_or_invisible(c))
    {
        return Err(SysError::PathTraversal(
            "empty, untrimmed, backslash, drive-prefixed, or control/invisible target path"
                .to_owned(),
        ));
    }
    let rel = Path::new(rel_path);
    if rel.is_absolute() {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    let mut cur = workspace_root.to_path_buf();
    let mut normal_count = 0usize;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                if crate::is_windows_reserved_name(&seg_str)
                    || seg_str.ends_with('.')
                    || seg_str.starts_with(' ')
                    || seg_str.ends_with(' ')
                {
                    return Err(SysError::PathTraversal(rel_path.to_owned()));
                }
                cur.push(seg);
                if let Ok(meta) = std::fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(SysError::PathTraversal(format!(
                        "symlinked target component '{}'",
                        cur.display()
                    )));
                }
                normal_count += 1;
            }
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) | Component::RootDir => {
                return Err(SysError::PathTraversal(rel_path.to_owned()));
            }
        }
    }
    if normal_count == 0 {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    if is_sensitive_launch_path(rel_path) {
        return Err(SysError::Unsupported(format!(
            "external launch denied for sensitive path '{rel_path}'"
        )));
    }
    if cur.to_string_lossy().starts_with('-') {
        return Err(SysError::PathTraversal(rel_path.to_owned()));
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    struct FakeSink {
        dnd: AtomicBool,
        sent: Mutex<Vec<DesktopNotification>>,
    }

    impl NotificationSink for FakeSink {
        fn is_dnd_active(&self) -> bool {
            self.dnd.load(Ordering::SeqCst)
        }
        fn send(&self, notice: &DesktopNotification) -> Result<(), SysError> {
            self.sent
                .lock()
                .map_err(|_| SysError::Io("lock".to_owned()))?
                .push(notice.clone());
            Ok(())
        }
    }

    struct FakePower {
        active: AtomicU64,
    }

    impl PowerAssertionBackend for FakePower {
        fn acquire(&self, _reason: &str) -> Result<u64, SysError> {
            Ok(self.active.fetch_add(1, Ordering::SeqCst) + 1)
        }
        fn release(&self, _token: u64) {
            self.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn desktop_notifier_respects_dnd_and_scrubs_controls() -> Result<(), SysError> {
        let sink = Arc::new(FakeSink {
            dnd: AtomicBool::new(true),
            sent: Mutex::new(Vec::new()),
        });
        let notifier = DesktopNotifier::new(sink.clone());
        assert!(!notifier.notify("Build\nDone", "ok", false)?);
        assert!(notifier.notify("Alert\t!", "urgent", true)?);
        let guard = sink
            .sent
            .lock()
            .map_err(|_| SysError::Io("lock".to_owned()))?;
        assert_eq!(guard.len(), 1);
        assert_eq!(guard[0].title, "Alert!");
        Ok(())
    }

    #[test]
    fn keep_awake_releases_on_drop_and_clipboard_requires_focus() -> Result<(), SysError> {
        let power = Arc::new(FakePower {
            active: AtomicU64::new(0),
        });
        {
            let _g = KeepAwakeGuard::acquire(power.clone(), "running tests")?;
            assert_eq!(power.active.load(Ordering::SeqCst), 1);
        }
        assert_eq!(power.active.load(Ordering::SeqCst), 0);

        let clip = OsClipboard::new(Arc::new(MemoryClipboard::default()));
        assert!(clip.write_if_focused(false, "secret").is_err());
        clip.write_if_focused(true, "hello")?;
        assert_eq!(clip.read_if_focused(true)?, "hello");

        let root = Path::new("/tmp/ws");
        assert!(ExternalLauncher::editor_command("rm", root, "src/lib.rs").is_err());
        assert!(ExternalLauncher::editor_command("code", root, "../etc/passwd").is_err());
        let (prog, args) = ExternalLauncher::editor_command("zed", root, "src/lib.rs")?;
        assert_eq!(prog, "zed");
        assert_eq!(
            args,
            vec![
                "--".to_owned(),
                root.join("src/lib.rs").to_string_lossy().into_owned()
            ]
        );
        // Reject sensitive paths and enforce user-global allowlist with `--`.
        for bad_path in [
            ".env",
            ".env.local",
            ".ssh/id_ed25519",
            ".git/config",
            "certs/server.pem",
            "keys/private.key",
        ] {
            assert!(
                ExternalLauncher::editor_command("code", root, bad_path).is_err(),
                "expected sensitive path denial for {bad_path}"
            );
            assert!(
                ExternalLauncher::reveal_command(root, bad_path).is_err(),
                "expected reveal denial for {bad_path}"
            );
        }
        let allowlist = vec!["open-viewer".to_owned(), "-bad".to_owned()];
        assert!(
            ExternalLauncher::launcher_command("rm", &allowlist, root, "assets/doc.pdf").is_err()
        );
        assert!(
            ExternalLauncher::launcher_command("-bad", &allowlist, root, "assets/doc.pdf").is_err()
        );
        assert!(
            ExternalLauncher::launcher_command("open-viewer", &allowlist, root, "assets/.env")
                .is_err()
        );
        let (lprog, largs) = ExternalLauncher::launcher_command(
            "open-viewer",
            &allowlist,
            root,
            "assets/-flag.pdf",
        )?;
        assert_eq!(lprog, "open-viewer");
        assert_eq!(
            largs,
            vec![
                "--".to_owned(),
                root.join("assets/-flag.pdf").to_string_lossy().into_owned()
            ]
        );
        Ok(())
    }

    #[test]
    fn hardens_notice_ansi_bidi_and_launcher_path_confinement() -> Result<(), SysError> {
        assert_eq!(
            sanitize_notice_text("Hi \x1b[31mred\x1b[0m \u{202E}ok", 128),
            "Hi red ok"
        );
        let root = Path::new("/tmp/ws");
        assert!(ExternalLauncher::editor_command("zed", Path::new(""), "-o/tmp/pwn").is_err());
        assert!(ExternalLauncher::editor_command("zed", Path::new("-ws"), "src/lib.rs").is_err());
        assert!(ExternalLauncher::editor_command("zed", root, "..\\etc\\passwd").is_err());
        assert!(ExternalLauncher::editor_command("zed", root, "C:boot.ini").is_err());
        assert!(ExternalLauncher::editor_command("zed", root, "src/CON.txt").is_err());
        assert!(ExternalLauncher::editor_command("zed", root, "src/a\u{202E}b.rs").is_err());
        Ok(())
    }

    #[test]
    fn system_browser_command_enforces_scheme_authority_and_airgap() -> Result<(), SysError> {
        for ok_url in [
            "http://localhost:3000/app",
            "http://feat-1.localhost:8080/",
            "http://127.0.0.1:4000",
            "http://[::1]:5000/health",
        ] {
            let (bin, args) = ExternalLauncher::system_browser_command(ok_url, true)?;
            assert!(!bin.is_empty());
            assert_eq!(args.last().map(String::as_str), Some(ok_url));
        }
        assert!(ExternalLauncher::system_browser_command("https://example.com", true).is_err());
        assert!(ExternalLauncher::system_browser_command("https://example.com", false).is_ok());
        assert!(
            ExternalLauncher::system_browser_command("https://evil.localhost.example", true)
                .is_err()
        );
        for bad_url in [
            "",
            " javascript:alert(1)",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,hi",
            "http://user@localhost:3000",
            "http://localhost:3000\n",
            "http://localhost:3000/\u{202E}",
            "-flag",
            "http://localhost:notaport",
        ] {
            assert!(
                ExternalLauncher::system_browser_command(bad_url, false).is_err(),
                "expected rejection for {bad_url:?}"
            );
        }
        let too_long = format!("https://example.com/{}", "a".repeat(2050));
        assert!(ExternalLauncher::system_browser_command(&too_long, false).is_err());
        Ok(())
    }

    #[test]
    fn batch_ax_blocks_dot_git_dot_bypass_bad_bins_and_malformed_browser_urls() {
        let root = Path::new("/tmp/ws");
        for bad_path in [
            ".git/./config",
            ".git//config",
            ".git/hooks/pre-commit",
            ".netrc",
            "certs/store.p12",
        ] {
            assert!(
                ExternalLauncher::editor_command("zed", root, bad_path).is_err(),
                "expected sensitive path rejection for {bad_path:?}"
            );
        }
        let allowlist = vec!["open -a evil".to_owned(), "vim\u{202E}".to_owned()];
        assert!(
            ExternalLauncher::launcher_command("open -a evil", &allowlist, root, "a.rs").is_err()
        );
        assert!(
            ExternalLauncher::launcher_command("vim\u{202E}", &allowlist, root, "a.rs").is_err()
        );
        for bad_url in [
            "http://localhost:0",
            "http://localhost:99999",
            "http://[not-ipv6]/",
            "http://foo..localhost/",
            "http://localhost\\@evil.com",
            "http://example.com/\"evil\"",
            "http://bad;host/x",
        ] {
            assert!(
                ExternalLauncher::system_browser_command(bad_url, true).is_err(),
                "expected airgap rejection for {bad_url:?}"
            );
            assert!(
                ExternalLauncher::system_browser_command(bad_url, false).is_err(),
                "expected rejection for {bad_url:?}"
            );
        }
    }

    #[test]
    fn spawn_detached_rejects_unlisted_bins_and_bad_args() {
        let valid_arg = vec!["https://example.com".to_owned()];
        for bad_bin in ["sh", "/bin/sh", "rm", "open "] {
            assert!(
                ExternalLauncher::spawn_detached(bad_bin, &valid_arg).is_err(),
                "expected rejection for {bad_bin:?}"
            );
        }
        assert!(ExternalLauncher::spawn_detached("open", &[String::new()]).is_err());
        assert!(ExternalLauncher::spawn_detached("open", &["a\nb".to_owned()]).is_err());
        assert!(ExternalLauncher::spawn_detached("open", &["a\u{202E}b".to_owned()]).is_err());
        assert!(ExternalLauncher::spawn_detached("open", &["a\u{200B}b".to_owned()]).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn spawn_and_reap_leaves_no_zombie() {
        let pid = spawn_and_reap(std::process::Command::new("true"))
            .unwrap_or_else(|e| panic!("spawn true: {e}"));
        let mut stat = String::new();
        for _ in 0..40 {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let out = std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .unwrap_or_else(|e| panic!("ps: {e}"));
            stat = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if stat.is_empty() {
                return;
            }
        }
        panic!("child {pid} was not reaped after 2 s; ps stat {stat:?}");
    }
}
