//! Canonicalizing helper-binary discovery across sibling, `libexec`, and `PATH` layouts.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

fn is_valid_bin_name(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || name.starts_with('-')
        || name.starts_with('.')
        || name.ends_with('.')
        || crate::is_windows_reserved_name(name)
    {
        return false;
    }
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Appends `.exe` on Windows when missing; returns `name` unchanged on Unix.
#[must_use]
pub fn platform_bin_name(name: &str) -> String {
    if cfg!(windows) && !name.to_ascii_lowercase().ends_with(".exe") {
        format!("{name}.exe")
    } else {
        name.to_owned()
    }
}

fn is_safe_executable_meta(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode();
        (mode & 0o111) != 0 && (mode & 0o002) == 0 && (mode & 0o6000) == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn is_not_world_writable(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o002) == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

/// Verifies that `path` is a regular non-symlink executable (not world-writable on Unix).
#[must_use]
pub fn is_safe_helper_file(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.file_type().is_file() && is_safe_executable_meta(&meta)
}

fn has_unsafe_path_chars_or_parent_dir(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
        || path.to_string_lossy().chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{FEFF}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

/// Verifies that `path` resolves to a regular executable (following `PATH`/Homebrew symlinks).
#[must_use]
pub fn is_safe_path_executable(path: &Path) -> bool {
    if has_unsafe_path_chars_or_parent_dir(path) {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() || !is_safe_executable_meta(&meta) {
        return false;
    }
    if let Ok(canon) = fs::canonicalize(path)
        && let Some(parent) = canon.parent()
        && let Ok(pmeta) = fs::metadata(parent)
        && !is_not_world_writable(&pmeta)
    {
        return false;
    }
    true
}

fn is_safe_path_dir(dir: &Path) -> bool {
    if !dir.is_absolute() || has_unsafe_path_chars_or_parent_dir(dir) {
        return false;
    }
    let Ok(meta) = fs::metadata(dir) else {
        return false;
    };
    meta.file_type().is_dir() && is_not_world_writable(&meta)
}

fn is_safe_override_dir(dir: &Path) -> bool {
    if has_unsafe_path_chars_or_parent_dir(dir) {
        return false;
    }
    let Ok(meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    !meta.file_type().is_symlink() && meta.file_type().is_dir() && is_not_world_writable(&meta)
}

/// Resolves a helper binary using explicit inputs for deterministic testing and offline callers.
///
/// Order:
/// 1. `SRX_LIBEXEC_DIR` override (regular non-symlink directory, not world-writable on Unix).
/// 2. Canonicalized `exe_path` parent, then raw `exe_path` parent:
///    - sibling (`<dir>/<bin>`)
///    - Cargo `deps/` (`<target>/deps/` -> `<target>/<bin>`)
///    - Cargo `build/<pkg>/<hash>/out/` -> `<profile>/<bin>`
///    - `<prefix>/libexec/sharbh/<bin>`
///    - `<prefix>/libexec/<bin>`
///    - `<prefix>/lib/sharbh/<bin>`
/// 3. `PATH` fallback (following symlinks for Homebrew/system links).
#[must_use]
pub fn resolve_helper_bin_from(
    name: &str,
    exe_path: Option<&Path>,
    libexec_override: Option<&Path>,
    path_var: Option<&OsStr>,
) -> Option<PathBuf> {
    if !is_valid_bin_name(name) {
        return None;
    }
    let bin_name = platform_bin_name(name);

    if let Some(dir) = libexec_override
        && dir.is_absolute()
        && is_safe_override_dir(dir)
    {
        let cand = dir.join(&bin_name);
        if is_safe_helper_file(&cand) {
            return Some(cand);
        }
    }

    if let Some(exe) = exe_path {
        let mut parent_dirs: Vec<PathBuf> = Vec::with_capacity(2);
        if let Ok(canon) = fs::canonicalize(exe)
            && let Some(parent) = canon.parent()
        {
            parent_dirs.push(parent.to_path_buf());
        }
        if let Some(parent) = exe.parent() {
            let raw = parent.to_path_buf();
            if !parent_dirs.contains(&raw) {
                parent_dirs.push(raw);
            }
        }

        for dir in parent_dirs {
            let sibling = dir.join(&bin_name);
            if is_safe_helper_file(&sibling) {
                return Some(sibling);
            }
            if dir.file_name().is_some_and(|n| n == "deps")
                && let Some(parent) = dir.parent()
            {
                let cand = parent.join(&bin_name);
                if is_safe_helper_file(&cand) {
                    return Some(cand);
                }
            }
            if dir.file_name().is_some_and(|n| n == "out")
                && let Some(build_dir) = dir.parent().and_then(Path::parent).and_then(Path::parent)
                && build_dir.file_name().is_some_and(|n| n == "build")
                && let Some(profile_dir) = build_dir.parent()
            {
                let cand = profile_dir.join(&bin_name);
                if is_safe_helper_file(&cand) {
                    return Some(cand);
                }
            }
            if let Some(prefix) = dir.parent() {
                let libexec_dir = prefix.join("libexec");
                if is_safe_override_dir(&libexec_dir) {
                    let libexec_pkg_dir = libexec_dir.join("sharbh");
                    if is_safe_override_dir(&libexec_pkg_dir) {
                        let libexec_pkg = libexec_pkg_dir.join(&bin_name);
                        if is_safe_helper_file(&libexec_pkg) {
                            return Some(libexec_pkg);
                        }
                    }
                    let libexec_flat = libexec_dir.join(&bin_name);
                    if is_safe_helper_file(&libexec_flat) {
                        return Some(libexec_flat);
                    }
                }
                let lib_dir = prefix.join("lib");
                if is_safe_override_dir(&lib_dir) {
                    let lib_pkg_dir = lib_dir.join("sharbh");
                    if is_safe_override_dir(&lib_pkg_dir) {
                        let lib_pkg = lib_pkg_dir.join(&bin_name);
                        if is_safe_helper_file(&lib_pkg) {
                            return Some(lib_pkg);
                        }
                    }
                }
            }
        }
    }

    if let Some(pv) = path_var {
        for dir in std::env::split_paths(pv) {
            if !is_safe_path_dir(&dir) {
                continue;
            }
            let cand = dir.join(&bin_name);
            if is_safe_path_executable(&cand) {
                return Some(cand);
            }
        }
    }
    None
}

/// Resolves a Sharbh helper binary from the current process environment.
#[must_use]
pub fn resolve_helper_bin(name: &str) -> Option<PathBuf> {
    let exe = std::env::current_exe().ok();
    let libexec_override = std::env::var_os("SRX_LIBEXEC_DIR").filter(|v| !v.is_empty());
    let path_var = std::env::var_os("PATH");
    resolve_helper_bin_from(
        name,
        exe.as_deref(),
        libexec_override.as_deref().map(Path::new),
        path_var.as_deref(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-sys-libexec-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
        dir
    }

    fn write_exec(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("mkdir {}: {e}", parent.display()));
        }
        fs::write(path, b"#!/bin/sh\n").unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|e| panic!("chmod {}: {e}", path.display()));
        }
    }

    #[cfg(unix)]
    #[test]
    fn resolves_homebrew_symlink_to_cellar_libexec() {
        let root = make_temp_dir("brew");
        let cellar_bin = root.join("opt/homebrew/Cellar/sharbh/0.1.0-alpha.1/bin/srx");
        let cellar_srxd = root.join("opt/homebrew/Cellar/sharbh/0.1.0-alpha.1/libexec/sharbh/srxd");
        let cellar_pty = root.join("opt/homebrew/Cellar/sharbh/0.1.0-alpha.1/libexec/srx-pty");
        write_exec(&cellar_bin);
        write_exec(&cellar_srxd);
        write_exec(&cellar_pty);

        let link_dir = root.join("opt/homebrew/bin");
        fs::create_dir_all(&link_dir).unwrap_or_else(|e| panic!("mkdir link dir: {e}"));
        let link = link_dir.join("srx");
        std::os::unix::fs::symlink(&cellar_bin, &link)
            .unwrap_or_else(|e| panic!("symlink {}: {e}", link.display()));

        let want_srxd =
            fs::canonicalize(&cellar_srxd).unwrap_or_else(|e| panic!("canonicalize srxd: {e}"));
        let want_pty =
            fs::canonicalize(&cellar_pty).unwrap_or_else(|e| panic!("canonicalize pty: {e}"));

        assert_eq!(
            resolve_helper_bin_from("srxd", Some(&link), None, None),
            Some(want_srxd)
        );
        assert_eq!(
            resolve_helper_bin_from("srx-pty", Some(&link), None, None),
            Some(want_pty)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sibling_takes_precedence_over_libexec_and_path() {
        let root = make_temp_dir("precedence");
        let exe = root.join("prefix/bin/srx");
        let sibling = root.join("prefix/bin").join(platform_bin_name("srxd"));
        let libexec = root
            .join("prefix/libexec/sharbh")
            .join(platform_bin_name("srxd"));
        let path_dir = root.join("pathbin");
        let in_path = path_dir.join(platform_bin_name("srxd"));
        write_exec(&exe);
        write_exec(&sibling);
        write_exec(&libexec);
        write_exec(&in_path);

        let want = fs::canonicalize(&sibling).unwrap_or_else(|e| panic!("canonicalize: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", Some(&exe), None, Some(path_dir.as_os_str())),
            Some(want)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn libexec_override_accepts_safe_dir_and_rejects_symlink_or_world_writable() {
        use std::os::unix::fs::PermissionsExt;

        let root = make_temp_dir("override");
        let safe_dir = root.join("safe");
        let safe_bin = safe_dir.join("srxd");
        write_exec(&safe_bin);
        fs::set_permissions(&safe_dir, fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("chmod safe dir: {e}"));

        assert_eq!(
            resolve_helper_bin_from("srxd", None, Some(&safe_dir), None),
            Some(safe_bin.clone())
        );

        let link_dir = root.join("linkdir");
        std::os::unix::fs::symlink(&safe_dir, &link_dir)
            .unwrap_or_else(|e| panic!("symlink override dir: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", None, Some(&link_dir), None),
            None
        );

        let writable_dir = root.join("writable");
        let writable_bin = writable_dir.join("srxd");
        write_exec(&writable_bin);
        fs::set_permissions(&writable_dir, fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod writable dir: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", None, Some(&writable_dir), None),
            None
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolves_cargo_deps_layout() {
        let root = make_temp_dir("cargo-deps");
        let exe = root.join("target/debug/deps/srx_integration");
        let helper = root.join("target/debug").join(platform_bin_name("srxd"));
        write_exec(&exe);
        write_exec(&helper);

        let want = fs::canonicalize(&helper).unwrap_or_else(|e| panic!("canonicalize: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", Some(&exe), None, None),
            Some(want)
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_invalid_binary_names() {
        for bad in ["", ".", "..", "../srxd", "a/b", "a\\b", "srx$d"] {
            assert_eq!(resolve_helper_bin_from(bad, None, None, None), None);
        }
    }

    #[test]
    fn helper_and_dir_checks_reject_directories_and_missing_paths() {
        let root = make_temp_dir("checks");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&root, fs::Permissions::from_mode(0o755))
                .unwrap_or_else(|e| panic!("chmod root: {e}"));
        }
        let bin = root.join(platform_bin_name("srxd"));
        write_exec(&bin);
        let missing = root.join("does-not-exist");

        assert!(is_safe_helper_file(&bin));
        assert!(is_safe_path_executable(&bin));
        assert!(!is_safe_helper_file(&root));
        assert!(!is_safe_path_executable(&root));
        assert!(!is_safe_helper_file(&missing));
        assert!(!is_safe_path_executable(&missing));

        assert!(is_safe_path_dir(&root));
        assert!(is_safe_override_dir(&root));
        assert!(!is_safe_path_dir(&bin));
        assert!(!is_safe_override_dir(&bin));
        assert!(!is_safe_path_dir(Path::new("relative/path")));
        assert!(!is_safe_override_dir(&missing));

        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn path_fallback_follows_symlinks_and_rejects_bad_modes() {
        use std::os::unix::fs::PermissionsExt;

        let root = make_temp_dir("path-fallback");
        let real_bin = root.join("real/srxd");
        write_exec(&real_bin);
        let path_dir = root.join("bin");
        fs::create_dir_all(&path_dir).unwrap_or_else(|e| panic!("mkdir path dir: {e}"));
        let path_link = path_dir.join("srxd");
        std::os::unix::fs::symlink(&real_bin, &path_link)
            .unwrap_or_else(|e| panic!("symlink path link: {e}"));

        assert_eq!(
            resolve_helper_bin_from("srxd", None, None, Some(path_dir.as_os_str())),
            Some(path_link)
        );

        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o644))
            .unwrap_or_else(|e| panic!("chmod 644: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", None, None, Some(path_dir.as_os_str())),
            None
        );

        fs::set_permissions(&real_bin, fs::Permissions::from_mode(0o777))
            .unwrap_or_else(|e| panic!("chmod 777: {e}"));
        assert_eq!(
            resolve_helper_bin_from("srxd", None, None, Some(path_dir.as_os_str())),
            None
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_leading_dot_bin_name_and_parent_traversal_or_invisible_override_dir() {
        let root = make_temp_dir("harden-names");
        let bin = root.join(platform_bin_name("srxd"));
        write_exec(&bin);

        assert_eq!(
            resolve_helper_bin_from(".srxd", None, Some(&root), None),
            None
        );
        let trav = root.join("sub").join("..");
        assert!(!is_safe_override_dir(&trav));
        assert!(!is_safe_path_dir(&trav));
        let bidi = root.join("dir\u{202E}bad");
        assert!(!is_safe_override_dir(&bidi));
        assert!(!is_safe_path_dir(&bidi));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ww_dir = root.join("ww");
            let ww_bin = ww_dir.join("srxd");
            write_exec(&ww_bin);
            fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777))
                .unwrap_or_else(|e| panic!("chmod ww_dir: {e}"));
            let safe_path_dir = root.join("safe-bin");
            fs::create_dir_all(&safe_path_dir).unwrap_or_else(|e| panic!("mkdir safe-bin: {e}"));
            let link = safe_path_dir.join("srxd");
            std::os::unix::fs::symlink(&ww_bin, &link)
                .unwrap_or_else(|e| panic!("symlink ww_bin: {e}"));
            assert!(!is_safe_path_executable(&link));
            assert_eq!(
                resolve_helper_bin_from("srxd", None, None, Some(safe_path_dir.as_os_str())),
                None
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
