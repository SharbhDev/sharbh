use super::{create_tar_gz, create_tar_zst, dir_size_bytes, reset_dir, run_cmd, run_cmd_bounded};
use crate::dispatch::command_exists;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_DEB_MEMBER_BYTES: u64 = 512 * 1024 * 1024;
static NEXT_DEB_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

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

pub(super) fn read_regular_bytes_nofollow_capped(
    path: &Path,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let pre =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "Refusing to read symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "File '{}' ({} B) exceeds {max_bytes} B cap.",
            path.display(),
            pre.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|e| format!("Cannot stat opened {}: {e}", path.display()))?;
    if !post.file_type().is_file() {
        return Err(format!(
            "Opened '{}' is not a regular file.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!(
                "File '{}' changed between stat and open.",
                path.display()
            ));
        }
    }
    if post.len() > max_bytes {
        return Err(format!(
            "File '{}' ({} B) exceeds {max_bytes} B cap.",
            path.display(),
            post.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "File '{}' exceeded {max_bytes} B cap during read.",
            path.display()
        ));
    }
    Ok(buf)
}

pub(super) fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("Cannot stat {}: {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.file_type().is_dir() {
        return Err(format!(
            "Output directory '{}' must be a non-symlink directory.",
            parent.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid output file name: {}", path.display()))?;
    let seq = NEXT_DEB_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("Cannot create temp file {}: {e}", tmp.display()))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot write {}: {err}", path.display()));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "Refusing to overwrite symlink or non-regular file '{}'.",
            path.display()
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot install {}: {err}", path.display()));
    }
    Ok(())
}

pub fn semver_to_deb_version(version: &str) -> String {
    match version.split_once('-') {
        Some((core, pre)) => format!("{core}~{pre}"),
        None => version.to_owned(),
    }
}

pub fn semver_to_rpm_version_release(version: &str) -> (String, String) {
    match version.split_once('-') {
        Some((core, pre)) => (core.to_owned(), format!("0.1.{pre}")),
        None => (version.to_owned(), "1".to_owned()),
    }
}

pub fn semver_to_arch_pkgver(version: &str) -> String {
    version.replace('-', "_")
}

pub fn semver_to_msi_version(version: &str) -> String {
    let (core, pre) = match version.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (version, None),
    };
    let rev = match pre {
        None => 0u32,
        Some(p) => {
            if let Some(n) = p.strip_prefix("alpha.") {
                n.parse::<u32>().unwrap_or(1)
            } else if let Some(n) = p.strip_prefix("beta.") {
                100u32.saturating_add(n.parse::<u32>().unwrap_or(1))
            } else if let Some(n) = p.strip_prefix("rc.") {
                200u32.saturating_add(n.parse::<u32>().unwrap_or(1))
            } else {
                1
            }
        }
    };
    format!("{core}.{rev}")
}

pub fn deb_arch_for_triple(triple: &str) -> &'static str {
    if triple.starts_with("aarch64-") {
        "arm64"
    } else {
        "amd64"
    }
}

pub fn rpm_arch_for_triple(triple: &str) -> &'static str {
    if triple.starts_with("aarch64-") {
        "aarch64"
    } else {
        "x86_64"
    }
}

const MAX_RECURSION_DEPTH: usize = 32;

pub(super) fn validate_package_version(version: &str) -> Result<(), String> {
    if version != version.trim() {
        return Err(format!(
            "Package version '{version}' must not have leading or trailing whitespace."
        ));
    }
    crate::release::parse_semver(version)?;
    Ok(())
}

pub(super) fn validate_arch_token(arch: &str) -> Result<(), String> {
    if arch.is_empty() || arch.len() > 32 || arch.starts_with('-') {
        return Err(format!("Invalid package architecture token '{arch}'."));
    }
    if !arch
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "Package architecture token '{arch}' contains invalid characters."
        ));
    }
    Ok(())
}

pub(super) fn validate_bin_name(bin: &str) -> Result<(), String> {
    if bin.is_empty() || bin.len() > 64 || bin.starts_with('-') || bin.starts_with('.') {
        return Err(format!("Invalid package binary name '{bin}'."));
    }
    if !bin
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(format!(
            "Package binary name '{bin}' contains invalid characters."
        ));
    }
    Ok(())
}

pub fn write_ar_archive(out_path: &Path, members: &[(&str, &[u8])]) -> Result<(), String> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"!<arch>\n");
    for (name, data) in members {
        if name.is_empty() || name.len() > 16 {
            return Err(format!(
                "ar member name '{name}' must be between 1 and 16 ASCII bytes."
            ));
        }
        if !name.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "ar member name '{name}' must contain only printable ASCII non-whitespace bytes."
            ));
        }
        if data.len() > 9_999_999_999 {
            return Err(format!(
                "ar member '{name}' size {} exceeds 10-digit header limit.",
                data.len()
            ));
        }
        let header = format!(
            "{name:<16}{mtime:<12}{uid:<6}{gid:<6}{mode:<8}{size:<10}`\n",
            mtime = 0,
            uid = 0,
            gid = 0,
            mode = "100644",
            size = data.len()
        );
        if header.len() != 60 {
            return Err(format!(
                "ar member '{name}' produced malformed header length {}.",
                header.len()
            ));
        }
        buf.extend_from_slice(header.as_bytes());
        buf.extend_from_slice(data);
        if data.len() % 2 == 1 {
            buf.push(b'\n');
        }
    }
    write_atomic_nofollow(out_path, &buf)
        .map_err(|e| format!("Cannot write {}: {e}", out_path.display()))
}

pub fn build_deb(
    stage_root: &Path,
    out_deb: &Path,
    version: &str,
    deb_arch: &str,
) -> Result<(), String> {
    validate_package_version(version)?;
    validate_arch_token(deb_arch)?;
    let deb_ver = semver_to_deb_version(version);
    let installed_kib = dir_size_bytes(stage_root).div_ceil(1024).max(1);
    let work_dir = out_deb
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".tmp-deb-{deb_arch}"));
    let control_dir = work_dir.join("control");
    reset_dir(&control_dir)?;

    let control = format!(
        "Package: sharbh\n\
Version: {deb_ver}\n\
Section: devel\n\
Priority: optional\n\
Architecture: {deb_arch}\n\
Maintainer: Sarvex Jatasra <sarvex.jatasra@gmail.com>\n\
Homepage: https://sharbh.dev\n\
Installed-Size: {installed_kib}\n\
Description: Modular pure-Rust Agentic Development Environment\n\
\x20Pure-Rust daemon, sandbox, PTY, CLI, TUI, and agent workspace binaries.\n"
    );
    write_atomic_nofollow(&control_dir.join("control"), control.as_bytes())
        .map_err(|e| format!("Cannot write Debian control file: {e}"))?;

    let control_tgz = work_dir.join("control.tar.gz");
    let data_tgz = work_dir.join("data.tar.gz");
    create_tar_gz(&control_dir, &control_tgz)?;
    create_tar_gz(stage_root, &data_tgz)?;

    let control_bytes = read_regular_bytes_nofollow_capped(&control_tgz, MAX_DEB_MEMBER_BYTES)
        .map_err(|e| format!("Cannot read control.tar.gz: {e}"))?;
    let data_bytes = read_regular_bytes_nofollow_capped(&data_tgz, MAX_DEB_MEMBER_BYTES)
        .map_err(|e| format!("Cannot read data.tar.gz: {e}"))?;

    write_ar_archive(
        out_deb,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control_bytes),
            ("data.tar.gz", &data_bytes),
        ],
    )?;

    if command_exists("dpkg-deb") {
        let mut verify = Command::new("dpkg-deb");
        verify.args(["--info"]).arg(out_deb);
        let out = run_cmd_bounded(&mut verify, Duration::from_secs(30), 256 * 1024, 64 * 1024)
            .map_err(|e| format!("Failed to run dpkg-deb --info: {e}"))?;
        if !out.status.success() {
            let _ = fs::remove_dir_all(&work_dir);
            return Err(format!(
                "dpkg-deb --info rejected {}: {}",
                out_deb.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    let _ = fs::remove_dir_all(&work_dir);
    Ok(())
}

pub fn build_arch_pkg(
    stage_root: &Path,
    out_pkg: &Path,
    version: &str,
    arch: &str,
) -> Result<(), String> {
    validate_package_version(version)?;
    validate_arch_token(arch)?;
    if !command_exists("zstd") {
        return Err("zstd not found; cannot create Arch .pkg.tar.zst package.".to_owned());
    }
    let pkgver = semver_to_arch_pkgver(version);
    let size = dir_size_bytes(stage_root);
    let builddate = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pkginfo = format!(
        "pkgname = sharbh\n\
         pkgbase = sharbh\n\
         pkgver = {pkgver}-1\n\
         pkgdesc = Modular pure-Rust Agentic Development Environment\n\
         url = https://sharbh.dev\n\
         builddate = {builddate}\n\
         packager = Sarvex Jatasra <sarvex.jatasra@gmail.com>\n\
         size = {size}\n\
         arch = {arch}\n\
         license = Apache-2.0\n"
    );
    write_atomic_nofollow(&stage_root.join(".PKGINFO"), pkginfo.as_bytes())
        .map_err(|e| format!("Cannot write .PKGINFO: {e}"))?;
    let res = create_tar_zst(stage_root, out_pkg);
    let _ = fs::remove_file(stage_root.join(".PKGINFO"));
    res
}

pub fn render_rpm_spec(version: &str, rpm_arch: &str, bin_names: &[&str]) -> String {
    let (rpm_ver, rpm_rel) = semver_to_rpm_version_release(version);
    let mut files_lines = String::new();
    for bin in bin_names {
        files_lines.push_str(&format!("/usr/bin/{bin}\n"));
    }
    format!(
        "Name: sharbh\n\
         Version: {rpm_ver}\n\
         Release: {rpm_rel}\n\
         Summary: Modular pure-Rust Agentic Development Environment\n\
         License: Apache-2.0\n\
         URL: https://sharbh.dev\n\
         BuildArch: {rpm_arch}\n\
         AutoReqProv: no\n\
         %global __strip /bin/true\n\
         %global debug_package %{{nil}}\n\n\
         %description\n\
         Pure-Rust daemon, sandbox, PTY, CLI, TUI, and agent workspace binaries.\n\n\
         %install\n\
         mkdir -p %{{buildroot}}\n\
         cp -a %{{_sourcedir}}/root/* %{{buildroot}}/\n\n\
         %files\n\
         {files_lines}\
         %doc /usr/share/doc/sharbh/*\n"
    )
}

fn collect_stage_rel_files(
    root: &Path,
    cur: &Path,
    depth: usize,
    out: &mut Vec<String>,
) -> Result<(), String> {
    if depth > MAX_RECURSION_DEPTH {
        return Err(format!(
            "Directory recursion limit ({MAX_RECURSION_DEPTH}) exceeded at {}.",
            cur.display()
        ));
    }
    for entry in fs::read_dir(cur)
        .map_err(|e| format!("Cannot read {}: {e}", cur.display()))?
        .flatten()
    {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            collect_stage_rel_files(root, &path, depth + 1, out)?;
        } else if meta.file_type().is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix failed for {}: {e}", path.display()))?;
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str.chars().any(|c| c.is_control()) {
                return Err(format!("Refusing control character in RPM path: {rel_str}"));
            }
            out.push(rel_str);
        }
    }
    Ok(())
}

pub fn render_rpm_spec_for_stage(
    version: &str,
    rpm_arch: &str,
    stage_root: &Path,
) -> Result<String, String> {
    let (rpm_ver, rpm_rel) = semver_to_rpm_version_release(version);
    let mut rel_files = Vec::new();
    collect_stage_rel_files(stage_root, stage_root, 0, &mut rel_files)?;
    rel_files.sort();
    let mut files_lines = String::new();
    for rel in rel_files {
        if rel.starts_with("usr/share/doc/") {
            files_lines.push_str(&format!("%doc /{rel}\n"));
        } else {
            files_lines.push_str(&format!("/{rel}\n"));
        }
    }
    Ok(format!(
        "Name: sharbh\n\
         Version: {rpm_ver}\n\
         Release: {rpm_rel}\n\
         Summary: Modular pure-Rust Agentic Development Environment\n\
         License: Apache-2.0\n\
         URL: https://sharbh.dev\n\
         BuildArch: {rpm_arch}\n\
         AutoReqProv: no\n\
         %global __strip /bin/true\n\
         %global debug_package %{{nil}}\n\n\
         %description\n\
         Pure-Rust daemon, sandbox, PTY, CLI, TUI, and agent workspace binaries.\n\n\
         %install\n\
         mkdir -p %{{buildroot}}\n\
         cp -a %{{_sourcedir}}/root/* %{{buildroot}}/\n\n\
         %files\n\
         {files_lines}"
    ))
}

pub fn build_rpm(
    stage_root: &Path,
    out_rpm: &Path,
    version: &str,
    rpm_arch: &str,
    bin_names: &[&str],
) -> Result<bool, String> {
    validate_package_version(version)?;
    validate_arch_token(rpm_arch)?;
    for bin in bin_names {
        validate_bin_name(bin)?;
    }
    if !command_exists("rpmbuild") {
        return Ok(false);
    }
    let topdir = out_rpm
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".tmp-rpm-{rpm_arch}"));
    for sub in ["BUILD", "RPMS", "SOURCES/root", "SPECS", "SRPMS"] {
        reset_dir(&topdir.join(sub))?;
    }
    copy_dir_recursive(stage_root, &topdir.join("SOURCES/root"), 0)?;

    let spec_path = topdir.join("SPECS/sharbh.spec");
    let spec_content = render_rpm_spec_for_stage(version, rpm_arch, stage_root)?;
    write_atomic_nofollow(&spec_path, spec_content.as_bytes())
        .map_err(|e| format!("Cannot write sharbh.spec: {e}"))?;

    let mut cmd = Command::new("rpmbuild");
    cmd.arg("-bb")
        .arg("--define")
        .arg(format!("_topdir {}", topdir.display()))
        .args(["--target", rpm_arch])
        .arg(&spec_path);
    let build_res = run_cmd(cmd, "rpmbuild");
    if let Err(err) = build_res {
        let _ = fs::remove_dir_all(&topdir);
        return Err(err);
    }

    let rpm_file = find_first_with_ext(&topdir.join("RPMS"), "rpm", 0)
        .ok_or_else(|| "rpmbuild succeeded but no .rpm file was found.".to_owned())?;
    if let Some(parent) = out_rpm.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create {}: {e}", parent.display()))?;
    }
    fs::copy(&rpm_file, out_rpm)
        .map_err(|e| format!("Cannot copy RPM to {}: {e}", out_rpm.display()))?;
    let _ = fs::remove_dir_all(&topdir);
    Ok(true)
}

fn copy_dir_recursive(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_RECURSION_DEPTH {
        return Err(format!(
            "Directory recursion limit ({MAX_RECURSION_DEPTH}) exceeded at {}.",
            src.display()
        ));
    }
    fs::create_dir_all(dst).map_err(|e| format!("Cannot create {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src)
        .map_err(|e| format!("Cannot read {}: {e}", src.display()))?
        .flatten()
    {
        let from = entry.path();
        let meta = match fs::symlink_metadata(&from) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let to = dst.join(entry.file_name());
        if meta.file_type().is_dir() {
            copy_dir_recursive(&from, &to, depth + 1)?;
        } else if meta.file_type().is_file() {
            fs::copy(&from, &to)
                .map_err(|e| format!("Cannot copy {} to {}: {e}", from.display(), to.display()))?;
        }
    }
    Ok(())
}

fn find_first_with_ext(dir: &Path, ext: &str, depth: usize) -> Option<PathBuf> {
    if depth > MAX_RECURSION_DEPTH {
        return None;
    }
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            if let Some(found) = find_first_with_ext(&path, ext, depth + 1) {
                return Some(found);
            }
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some(ext)
        {
            return Some(path);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_bytes_nofollow_capped_enforces_limit() {
        let dir = std::env::temp_dir().join(format!("srx-deb-cap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let file = dir.join("member.bin");
        write_atomic_nofollow(&file, b"abcdef")
            .unwrap_or_else(|e| panic!("write_atomic_nofollow failed: {e}"));
        let ok = read_regular_bytes_nofollow_capped(&file, 6)
            .unwrap_or_else(|e| panic!("read failed: {e}"));
        assert_eq!(ok, b"abcdef");
        let err = read_regular_bytes_nofollow_capped(&file, 3)
            .err()
            .unwrap_or_else(|| panic!("expected cap error"));
        assert!(err.contains("exceeds 3 B cap"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn write_ar_archive_and_reader_reject_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("srx-deb-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let sentinel = dir.join("sentinel.bin");
        fs::write(&sentinel, b"keep").unwrap_or_else(|e| panic!("write sentinel: {e}"));
        let link = dir.join("out.deb");
        symlink(&sentinel, &link).unwrap_or_else(|e| panic!("symlink: {e}"));

        let write_err = write_ar_archive(&link, &[("debian-binary", b"2.0\n")])
            .err()
            .unwrap_or_else(|| panic!("expected symlink rejection on write"));
        assert!(write_err.contains("symlink"));
        let after = fs::read(&sentinel).unwrap_or_else(|e| panic!("read sentinel: {e}"));
        assert_eq!(after, b"keep");

        let read_err = read_regular_bytes_nofollow_capped(&link, 1024)
            .err()
            .unwrap_or_else(|| panic!("expected symlink rejection on read"));
        assert!(read_err.contains("symlink"));

        let _ = fs::remove_dir_all(&dir);
    }
}
