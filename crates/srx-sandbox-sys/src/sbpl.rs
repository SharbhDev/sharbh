//! macOS Seatbelt (SBPL) profile generator with read-only `plan/**` and config protection.

const PROTECTED_SUBDIRS: &[&str] = &["plan", ".git", ".githooks", ".srx", ".agents"];
const MAX_SBPL_PATH_BYTES: usize = 4_096;

/// Input parameters for macOS Seatbelt profile generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbplConfig {
    pub worktree_root: String,
    pub read_only_mounts: Vec<String>,
    pub writable_dirs: Vec<String>,
    pub deny_network: bool,
    pub allow_loopback_port: Option<u16>,
    pub allow_loopback_bind: bool,
    pub allow_network_bind: bool,
    pub allow_network_inbound: bool,
    pub allow_udp: bool,
    pub allow_unix_socket_dir: Option<String>,
    pub allow_metal: bool,
    pub metal_cache_dir: Option<String>,
}

fn is_invisible_or_bidi(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

fn escape_sbpl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() || is_invisible_or_bidi(c) => {}
            other => out.push(other),
        }
    }
    out
}

fn is_safe_abs_subpath(raw: &str, allow_root: bool) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_SBPL_PATH_BYTES
        || raw.trim() != raw
        || raw
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
    {
        return false;
    }
    if !raw.starts_with('/') || raw.contains('\\') {
        return false;
    }
    if raw.split('/').any(|seg| seg == "." || seg == "..") {
        return false;
    }
    if !allow_root && raw.bytes().all(|b| b == b'/') {
        return false;
    }
    true
}

fn expand_canonical_variants(raw: &str, allow_root: bool) -> Vec<String> {
    if !is_safe_abs_subpath(raw, allow_root) {
        return Vec::new();
    }
    let mut variants = vec![raw.to_owned()];
    if let Ok(canonical) = std::fs::canonicalize(raw) {
        let canon_str = canonical.to_string_lossy().into_owned();
        if !is_safe_abs_subpath(&canon_str, allow_root) {
            return Vec::new();
        }
        if canon_str != raw {
            variants.push(canon_str);
        }
    }
    variants
}

/// Generates a minimal default-deny macOS Seatbelt profile.
///
/// Keeps `plan/**`, `.git/**`, `.githooks/**`, `.srx/**`, and `.agents/**` read-only
/// inside the worktree and restricts Mach lookups.
pub fn generate_sbpl_profile(cfg: &SbplConfig) -> String {
    let wt_variants = expand_canonical_variants(&cfg.worktree_root, false);

    let mut lines = vec![
        "(version 1)".to_owned(),
        "(deny default)".to_owned(),
        "(allow process-exec)".to_owned(),
        "(allow process-fork)".to_owned(),
        "(allow signal (target self))".to_owned(),
        "(allow sysctl-read)".to_owned(),
        "(allow file-read-metadata)".to_owned(),
        "(allow file-read* (literal \"/\") (subpath \"/usr\") (subpath \"/bin\") (subpath \"/System\") (subpath \"/Library\") (subpath \"/private/var/db/dyld\") (literal \"/dev/null\") (literal \"/dev/urandom\") (literal \"/dev/tty\"))".to_owned(),
    ];

    // Emit all allow file-write* rules BEFORE deny file-write* rules so macOS SBPL
    // last-match-wins semantics keep protected subdirs and read-only mounts immutable.
    // When `writable_dirs` is non-empty, keep `worktree_root` read-only and grant writes
    // strictly to validated `writable_dirs`.
    for wt in &wt_variants {
        let escaped = escape_sbpl_string(wt);
        lines.push(format!("(allow file-read* (subpath \"{escaped}\"))"));
        if cfg.writable_dirs.is_empty() {
            lines.push(format!("(allow file-write* (subpath \"{escaped}\"))"));
        }
    }
    for wdir in &cfg.writable_dirs {
        for variant in expand_canonical_variants(wdir, false) {
            let escaped = escape_sbpl_string(&variant);
            lines.push(format!(
                "(allow file-read* file-write* (subpath \"{escaped}\"))"
            ));
        }
    }

    lines.push("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))".to_owned());
    lines.push("(allow mach-lookup (global-name \"com.apple.system.logger\") (global-name \"com.apple.CoreServices.coreservicesd\"))".to_owned());

    if cfg.allow_metal {
        lines.push(
            "(allow iokit-open (iokit-user-client-class \"AGXDeviceUserClient\") (iokit-user-client-class \"AGXSharedUserClient\") (iokit-user-client-class \"IOAccelerator\"))".to_owned(),
        );
        lines.push("(allow mach-lookup (global-name \"com.apple.MTLCompilerService\"))".to_owned());
    }
    if let Some(dir) = &cfg.metal_cache_dir {
        for variant in expand_canonical_variants(dir, false) {
            let escaped = escape_sbpl_string(&variant);
            lines.push(format!(
                "(allow file-read* file-write* (subpath \"{escaped}\"))"
            ));
        }
    }

    if cfg.deny_network {
        lines.push("(deny network*)".to_owned());
        if let Some(port) = cfg.allow_loopback_port
            && port > 0
        {
            lines.push(format!(
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            ));
        }
        if cfg.allow_loopback_bind {
            lines.push("(allow network-bind (local tcp \"localhost:*\"))".to_owned());
            lines.push("(allow network-inbound (local tcp \"localhost:*\"))".to_owned());
        }
        if let Some(dir) = &cfg.allow_unix_socket_dir {
            for variant in expand_canonical_variants(dir, false) {
                let escaped = escape_sbpl_string(&variant);
                lines.push(format!(
                    "(allow network-bind (local unix-socket (subpath \"{escaped}\")))"
                ));
                lines.push(format!(
                    "(allow network-inbound (local unix-socket (subpath \"{escaped}\")))"
                ));
                lines.push(format!(
                    "(allow network-outbound (remote unix-socket (subpath \"{escaped}\")))"
                ));
                lines.push(format!(
                    "(allow file-read* file-write* (subpath \"{escaped}\"))"
                ));
            }
        }
    } else {
        lines.push("(deny network*)".to_owned());
        if cfg.allow_udp {
            lines.push("(allow network-outbound (remote ip))".to_owned());
        } else {
            lines.push("(allow network-outbound (remote tcp))".to_owned());
        }
        // Deny ambient Unix sockets and unpinned loopback targets after the broad outbound allow.
        // Seatbelt SBPL accepts only `*` or `localhost` as the host token in `(remote ip ...)`;
        // `"localhost:*"` covers both `127.0.0.1` and `::1`.
        lines.push("(deny network-outbound (remote unix-socket))".to_owned());
        lines.push("(deny network-outbound (remote ip \"localhost:*\"))".to_owned());
        if let Some(port) = cfg.allow_loopback_port
            && port > 0
        {
            lines.push(format!(
                "(allow network-outbound (remote tcp \"localhost:{port}\"))"
            ));
        }
        if let Some(dir) = &cfg.allow_unix_socket_dir {
            for variant in expand_canonical_variants(dir, false) {
                let escaped = escape_sbpl_string(&variant);
                lines.push(format!(
                    "(allow network-bind (local unix-socket (subpath \"{escaped}\")))"
                ));
                lines.push(format!(
                    "(allow network-inbound (local unix-socket (subpath \"{escaped}\")))"
                ));
                lines.push(format!(
                    "(allow network-outbound (remote unix-socket (subpath \"{escaped}\")))"
                ));
                lines.push(format!(
                    "(allow file-read* file-write* (subpath \"{escaped}\"))"
                ));
            }
        }
        if cfg.allow_network_bind {
            if cfg.allow_udp {
                lines.push("(allow network-bind (local ip))".to_owned());
            } else {
                lines.push("(allow network-bind (local tcp))".to_owned());
            }
        } else if cfg.allow_loopback_bind {
            lines.push("(allow network-bind (local tcp \"localhost:*\"))".to_owned());
        }
        if cfg.allow_network_inbound {
            if cfg.allow_udp {
                lines.push("(allow network-inbound (local ip))".to_owned());
            } else {
                lines.push("(allow network-inbound (local tcp))".to_owned());
            }
        } else if cfg.allow_loopback_bind {
            lines.push("(allow network-inbound (local tcp \"localhost:*\"))".to_owned());
        }
    }

    // Read-only mounts and protected worktree subdirs must come AFTER all write allows.
    for ro in &cfg.read_only_mounts {
        for variant in expand_canonical_variants(ro, true) {
            let escaped = escape_sbpl_string(&variant);
            lines.push(format!("(allow file-read* (subpath \"{escaped}\"))"));
            lines.push(format!("(deny file-write* (subpath \"{escaped}\"))"));
        }
    }
    for wt in &wt_variants {
        for sub in PROTECTED_SUBDIRS {
            let sub_path = format!("{}/{}", wt.trim_end_matches('/'), sub);
            let sub_escaped = escape_sbpl_string(&sub_path);
            lines.push(format!("(deny file-write* (subpath \"{sub_escaped}\"))"));
        }
    }

    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_cfg(worktree_root: &str) -> SbplConfig {
        SbplConfig {
            worktree_root: worktree_root.to_owned(),
            read_only_mounts: Vec::new(),
            writable_dirs: Vec::new(),
            deny_network: true,
            allow_loopback_port: None,
            allow_loopback_bind: false,
            allow_network_bind: false,
            allow_network_inbound: false,
            allow_udp: false,
            allow_unix_socket_dir: None,
            allow_metal: false,
            metal_cache_dir: None,
        }
    }

    #[test]
    fn rejects_dot_root_escape_non_ascii_controls_invisibles_and_oversized_paths() {
        let huge = format!("/tmp/{}", "a".repeat(MAX_SBPL_PATH_BYTES + 1));
        for bad in [
            "/.",
            "/./",
            "/tmp/./wt",
            " /tmp/wt",
            "/tmp/wt\u{0085}",
            "/tmp/wt\u{202E}",
            "/tmp/wt\u{200B}",
            "/tmp/wt\u{E0041}",
            huge.as_str(),
        ] {
            let profile = generate_sbpl_profile(&base_cfg(bad));
            assert!(
                !profile.contains("(allow file-write* (subpath"),
                "expected no write allow for {bad:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn fails_closed_when_worktree_symlink_resolves_to_root() {
        let dir = std::env::temp_dir().join(format!(
            "srx-sbpl-root-link-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        if std::fs::create_dir_all(&dir).is_err() {
            return;
        }
        let link = dir.join("root-link");
        if std::os::unix::fs::symlink("/", &link).is_ok() {
            let link_str = link.to_string_lossy().into_owned();
            let profile = generate_sbpl_profile(&base_cfg(&link_str));
            assert!(!profile.contains(&link_str));
            assert!(!profile.contains("(allow file-write* (subpath"));
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
