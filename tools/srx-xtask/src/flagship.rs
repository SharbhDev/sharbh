//! Pure-Rust budget, airlock, and cross-repo `src/core/` parity checks for `srx-flagship`.

use crate::sha256::sha256_file;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const FLAGSHIP_MAX_SLOC: usize = 50_000;
pub const FLAGSHIP_SYS_MAX_SLOC: usize = 200;
pub const FLAGSHIP_GLSL_MAX_BYTES: usize = 49_152;
pub const FLAGSHIP_WASM_GZIP_HARD_CAP: usize = 512_000;
pub const FLAGSHIP_BOOT_JS_GZIP_HARD_CAP: usize = 12_288;

const FLAGSHIP_CMD_TIMEOUT: Duration = Duration::from_secs(300);
const GZIP_CMD_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_FLAGSHIP_WALK_DEPTH: usize = 64;
const MAX_FLAGSHIP_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FLAGSHIP_WASM_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FLAGSHIP_BOOT_BYTES: u64 = 256 * 1024;
static FLAGSHIP_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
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
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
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
}

fn run_command_status_bounded(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    cmd.stdin(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed spawning {label}: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("{label} failed ({status})."));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{label} timed out after {}s.", timeout.as_secs()));
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed waiting for {label}: {e}"));
            }
        }
    }
}

fn read_regular_bytes_capped(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular file: {}",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Cannot open {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path is not a regular file: {}",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "File {} exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    Ok(buf)
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let bytes = read_regular_bytes_capped(path, max_bytes)?;
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 in {}: {e}", path.display()))
}

fn copy_regular_atomic_nofollow(src: &Path, dst: &Path, max_bytes: u64) -> Result<(), String> {
    let bytes = read_regular_bytes_capped(src, max_bytes)?;
    match fs::symlink_metadata(dst) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing to overwrite symlink or non-regular destination: {}",
                dst.display()
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", dst.display())),
    }
    let seq = FLAGSHIP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.tmp.{}.{seq}",
        dst.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact"),
        std::process::id()
    );
    let tmp_path = dst.with_file_name(tmp_name);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("Failed creating temp file {}: {e}", tmp_path.display()))?;
    if let Err(e) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("Failed writing {}: {e}", tmp_path.display()));
    }
    drop(file);
    fs::rename(&tmp_path, dst).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "Failed renaming {} to {}: {e}",
            tmp_path.display(),
            dst.display()
        )
    })
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("help");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        "build" => cmd_build(repo_root, parse_out_dir(repo_root, rest)?),
        "check" => cmd_check(repo_root, parse_out_dir(repo_root, rest)?),
        "sync" => cmd_sync(repo_root),
        "-h" | "--help" | "help" => {
            println!("Usage: cargo xtask flagship <build|check|sync> [--out-dir <dir>] [--check]");
            Ok(())
        }
        other => Err(format!(
            "Unknown flagship subcommand '{other}'. Use build, check, or sync."
        )),
    }
}

fn parse_out_dir(repo_root: &Path, args: &[String]) -> Result<PathBuf, String> {
    let mut out = repo_root.join("target/flagship");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value for '--out-dir'.".to_owned())?;
                if val.is_empty()
                    || val.starts_with('-')
                    || val.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
                {
                    return Err(format!("Invalid value for '--out-dir': '{val}'."));
                }
                let p = PathBuf::from(val);
                if p.components().any(|c| matches!(c, Component::ParentDir)) {
                    return Err(format!(
                        "Parent traversal ('..') forbidden in '--out-dir': '{val}'."
                    ));
                }
                out = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            "--check" => {}
            other => return Err(format!("Unknown flag '{other}' for flagship.")),
        }
        i += 1;
    }
    Ok(out)
}

fn cmd_build(repo_root: &Path, out_dir: PathBuf) -> Result<(), String> {
    let sys_manifest = repo_root.join("tools/srx-flagship-sys/Cargo.toml");
    let lib_manifest = repo_root.join("tools/srx-flagship/Cargo.toml");
    let cargo = crate::dispatch::resolved_cargo_program();
    let mut build_cmd = Command::new(&cargo);
    build_cmd
        .args([
            "build",
            "--manifest-path",
            &sys_manifest.to_string_lossy(),
            "--target",
            "wasm32-unknown-unknown",
            "--release",
        ])
        .current_dir(repo_root);
    if let Some(bin_dir) = cargo.parent() {
        let rustc = bin_dir.join(if cfg!(windows) { "rustc.exe" } else { "rustc" });
        if rustc.is_file() {
            build_cmd.env("RUSTC", rustc);
        }
    }
    run_command_status_bounded(
        &mut build_cmd,
        FLAGSHIP_CMD_TIMEOUT,
        "srx-flagship-sys WASM build",
    )?;
    fs::create_dir_all(&out_dir).map_err(|e| format!("Cannot create out dir: {e}"))?;
    let src_wasm = repo_root
        .join("tools/srx-flagship-sys/target/wasm32-unknown-unknown/release/srx_flagship_sys.wasm");
    let dst_wasm = out_dir.join("srx_flagship.wasm");
    copy_regular_atomic_nofollow(&src_wasm, &dst_wasm, MAX_FLAGSHIP_WASM_BYTES)?;
    let dst_boot = out_dir.join("boot.js");
    let mut boot_cmd = Command::new(&cargo);
    boot_cmd
        .args([
            "run",
            "--manifest-path",
            &lib_manifest.to_string_lossy(),
            "--bin",
            "srx-flagship-boot",
            "--",
            "--out",
            &dst_boot.to_string_lossy(),
        ])
        .current_dir(repo_root);
    run_command_status_bounded(&mut boot_cmd, FLAGSHIP_CMD_TIMEOUT, "srx-flagship-boot")?;
    cmd_check(repo_root, out_dir)
}

fn cmd_check(repo_root: &Path, out_dir: PathBuf) -> Result<(), String> {
    let eng_src = repo_root.join("tools/srx-flagship/src");
    let sys_src = repo_root.join("tools/srx-flagship-sys/src");
    let eng_sloc = count_rs_sloc(&eng_src, 0)?;
    let sys_sloc = count_rs_sloc(&sys_src, 0)?;
    let total_sloc = eng_sloc + sys_sloc;
    if total_sloc > FLAGSHIP_MAX_SLOC {
        return Err(format!(
            "srx-flagship SLOC {total_sloc} exceeds {FLAGSHIP_MAX_SLOC} cap."
        ));
    }
    if sys_sloc > FLAGSHIP_SYS_MAX_SLOC {
        return Err(format!(
            "srx-flagship-sys SLOC {sys_sloc} exceeds {FLAGSHIP_SYS_MAX_SLOC} cap."
        ));
    }
    let shaders_rs = eng_src.join("core/webgl2/shaders.rs");
    let shader_src = read_regular_utf8_capped(&shaders_rs, MAX_FLAGSHIP_SOURCE_BYTES)?;
    let glsl_bytes = measure_glsl_bytes(&shader_src);
    if glsl_bytes > FLAGSHIP_GLSL_MAX_BYTES {
        return Err(format!(
            "srx-flagship GLSL {glsl_bytes} B exceeds {FLAGSHIP_GLSL_MAX_BYTES} B cap."
        ));
    }
    let wasm = out_dir.join("srx_flagship.wasm");
    match fs::symlink_metadata(&wasm) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing symlink or non-regular WASM artifact: {}",
                wasm.display()
            ));
        }
        Ok(_) => {
            let wasm_bytes = read_regular_bytes_capped(&wasm, MAX_FLAGSHIP_WASM_BYTES)?;
            if !wasm_bytes.starts_with(b"\0asm") {
                return Err(format!(
                    "{} does not start with valid WASM magic bytes.",
                    wasm.display()
                ));
            }
            let gz = gzip_bytes_len(&wasm_bytes)?;
            if gz > FLAGSHIP_WASM_GZIP_HARD_CAP {
                return Err(format!(
                    "srx_flagship.wasm gzip {gz} B exceeds {FLAGSHIP_WASM_GZIP_HARD_CAP} B cap."
                ));
            }
            println!("OK: wasm_gzip={gz}B");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", wasm.display())),
    }
    let boot = out_dir.join("boot.js");
    match fs::symlink_metadata(&boot) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "Refusing symlink or non-regular boot.js artifact: {}",
                boot.display()
            ));
        }
        Ok(_) => {
            let text = read_regular_utf8_capped(&boot, MAX_FLAGSHIP_BOOT_BYTES)?;
            for banned in [
                ".style.",
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
                "new Function",
            ] {
                if text.contains(banned) {
                    return Err(format!("boot.js contains banned pattern '{banned}'."));
                }
            }
            let gz = gzip_bytes_len(text.as_bytes())?;
            if gz > FLAGSHIP_BOOT_JS_GZIP_HARD_CAP {
                return Err(format!(
                    "boot.js gzip {gz} B exceeds {FLAGSHIP_BOOT_JS_GZIP_HARD_CAP} B cap."
                ));
            }
            println!("OK: boot_gzip={gz}B");
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("Cannot stat {}: {e}", boot.display())),
    }
    println!(
        "OK: flagship check passed (sloc={total_sloc}/{FLAGSHIP_MAX_SLOC}, sys={sys_sloc}/{FLAGSHIP_SYS_MAX_SLOC}, glsl={glsl_bytes}B/{FLAGSHIP_GLSL_MAX_BYTES}B)."
    );
    Ok(())
}

fn cmd_sync(repo_root: &Path) -> Result<(), String> {
    let canonical = repo_root.join("tools/srx-flagship/src/core");
    let base_map = hash_tree(&canonical, &canonical, 0)?;
    let siblings = [
        (
            "shulni",
            repo_root.join("shulni/crates/sn-flagship/src/core"),
        ),
        (
            "prangri",
            repo_root.join("prangri/crates/pn-flagship/src/core"),
        ),
    ];
    let mut checked = 0usize;
    for (name, dir) in siblings {
        if !dir.is_dir() {
            println!(
                "SKIP: {name} src/core not yet scaffolded ({})",
                dir.display()
            );
            continue;
        }
        let sib_map = hash_tree(&dir, &dir, 0)?;
        if sib_map != base_map {
            return Err(format!(
                "Flagship src/core drift detected between sharbh ({} files) and {name} ({} files).",
                base_map.len(),
                sib_map.len()
            ));
        }
        checked += 1;
        println!(
            "OK: {name} src/core matches sharbh ({} files).",
            sib_map.len()
        );
    }
    println!(
        "OK: flagship sync check passed ({} canonical files, {checked} sibling repos verified).",
        base_map.len()
    );
    Ok(())
}

fn hash_tree(root: &Path, dir: &Path, depth: usize) -> Result<BTreeMap<String, String>, String> {
    if depth > MAX_FLAGSHIP_WALK_DEPTH {
        return Err(format!(
            "Directory nesting exceeded {MAX_FLAGSHIP_WALK_DEPTH} under {}",
            dir.display()
        ));
    }
    let mut out = BTreeMap::new();
    let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            return Err(format!("Symlink forbidden in src/core: {}", path.display()));
        }
        if ft.is_dir() {
            out.extend(hash_tree(root, &path, depth + 1)?);
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let digest =
                sha256_file(&path).map_err(|e| format!("Cannot hash {}: {e}", path.display()))?;
            out.insert(rel, digest);
        }
    }
    Ok(out)
}

fn count_rs_sloc(dir: &Path, depth: usize) -> Result<usize, String> {
    if depth > MAX_FLAGSHIP_WALK_DEPTH {
        return Err(format!(
            "Directory nesting exceeded {MAX_FLAGSHIP_WALK_DEPTH} under {}",
            dir.display()
        ));
    }
    let mut total = 0usize;
    let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read {}: {e}", dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            return Err(format!(
                "Symlink forbidden in source tree: {}",
                path.display()
            ));
        }
        if ft.is_dir() {
            total += count_rs_sloc(&path, depth + 1)?;
        } else if ft.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = read_regular_utf8_capped(&path, MAX_FLAGSHIP_SOURCE_BYTES)?;
            for line in text.lines() {
                let t = line.trim();
                if t.starts_with("#[cfg(test)]") {
                    break;
                }
                if !t.is_empty() && !t.starts_with("//") {
                    total += 1;
                }
            }
        }
    }
    Ok(total)
}

fn measure_glsl_bytes(src: &str) -> usize {
    let mut total = 0usize;
    let mut in_shader = false;
    for line in src.lines() {
        let t = line.trim();
        if t.contains("#version 300 es") {
            in_shader = true;
        }
        if in_shader {
            total += line.len() + 1;
            if t.contains("\"#;") || t.ends_with("\";") {
                in_shader = false;
            }
        }
    }
    total
}

fn gzip_bytes_len(bytes: &[u8]) -> Result<usize, String> {
    let max_out = bytes.len().saturating_add(4096).max(65_536);
    let mut child = Command::new("gzip")
        .args(["-9", "-n", "-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed spawning gzip: {e}"))?;
    let payload = bytes.to_vec();
    let writer = child.stdin.take().map(|mut stdin| {
        thread::spawn(move || -> Result<(), String> {
            stdin
                .write_all(&payload)
                .map_err(|e| format!("Failed writing gzip stdin: {e}"))
        })
    });
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "Missing gzip stdout pipe.".to_owned())?;
    let reader = thread::spawn(move || -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        stdout
            .by_ref()
            .take((max_out as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading gzip stdout: {e}"))?;
        if buf.len() > max_out {
            return Err(format!("gzip output exceeded {max_out} byte safety cap."));
        }
        Ok(buf)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= GZIP_CMD_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "gzip timed out after {}s.",
                        GZIP_CMD_TIMEOUT.as_secs()
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed waiting for gzip: {e}"));
            }
        }
    };
    if let Some(handle) = writer {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err("gzip stdin writer thread panicked.".to_owned()),
        }
    }
    let out = match reader.join() {
        Ok(Ok(buf)) => buf,
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err("gzip stdout reader thread panicked.".to_owned()),
    };
    if !status.success() {
        return Err(format!("gzip failed ({status})."));
    }
    Ok(out.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "srx-xtask-flagship-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn seed_min_flagship_repo(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
        let shader_dir = root.join("tools/srx-flagship/src/core/webgl2");
        let sys_dir = root.join("tools/srx-flagship-sys/src");
        fs::create_dir_all(&shader_dir)?;
        fs::create_dir_all(&sys_dir)?;
        fs::write(
            shader_dir.join("shaders.rs"),
            "pub const S: &str = \"#version 300 es\\nvoid main(){}\";\n",
        )?;
        fs::write(sys_dir.join("lib.rs"), "pub fn ok() -> u32 { 1 }\n")?;
        Ok(())
    }

    #[test]
    fn parse_out_dir_rejects_flags_control_chars_and_parent_traversal()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = Path::new("/repo");
        for bad in ["-evil", "", "foo/../bar", "a\nb", "a\0b", ".."] {
            let args = vec!["--out-dir".to_owned(), bad.to_owned()];
            assert!(
                parse_out_dir(root, &args).is_err(),
                "expected parse_out_dir to reject '{bad}'"
            );
        }
        let ok = parse_out_dir(root, &["--out-dir".to_owned(), "target/custom".to_owned()])?;
        assert_eq!(ok, root.join("target/custom"));
        Ok(())
    }

    #[test]
    fn cmd_check_rejects_symlink_bad_wasm_magic_and_banned_boot_js()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_dir("check")?;
        seed_min_flagship_repo(&root)?;
        let out = root.join("out");
        fs::create_dir_all(&out)?;

        // Valid baseline passes.
        fs::write(out.join("srx_flagship.wasm"), b"\0asm\x01\0\0\0")?;
        fs::write(out.join("boot.js"), b"export const ok=1;\n")?;
        cmd_check(&root, out.clone())?;

        // Bad WASM magic fails.
        fs::write(out.join("srx_flagship.wasm"), b"NOTWASM!")?;
        assert!(cmd_check(&root, out.clone()).is_err());
        fs::write(out.join("srx_flagship.wasm"), b"\0asm\x01\0\0\0")?;

        // Banned boot.js patterns fail.
        for bad in [
            "el.style.color='red';",
            "el.innerHTML='x';",
            "el.outerHTML='x';",
            "el.insertAdjacentHTML('beforeend','x');",
            "document.write('x');",
            "eval('1');",
            "new Function('return 1')();",
        ] {
            fs::write(out.join("boot.js"), bad)?;
            assert!(
                cmd_check(&root, out.clone()).is_err(),
                "expected cmd_check to reject boot.js containing '{bad}'"
            );
        }

        // Symlinked boot.js fails on unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real_boot = root.join("real_boot.js");
            fs::write(&real_boot, b"export const ok=1;\n")?;
            fs::remove_file(out.join("boot.js"))?;
            symlink(&real_boot, out.join("boot.js"))?;
            assert!(cmd_check(&root, out.clone()).is_err());
        }

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn count_rs_sloc_rejects_symlinks_and_stops_at_cfg_test()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_dir("sloc")?;
        fs::write(
            dir.join("lib.rs"),
            "// comment\npub fn a() {}\n\n#[cfg(test)]\nmod tests {\n    fn t() {}\n}\n",
        )?;
        assert_eq!(count_rs_sloc(&dir, 0)?, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let ext = temp_dir("sloc-ext")?;
            let ext_rs = ext.join("extra.rs");
            fs::write(&ext_rs, "pub fn x() {}\n")?;
            symlink(&ext_rs, dir.join("sym.rs"))?;
            assert!(count_rs_sloc(&dir, 0).is_err());
            let _ = fs::remove_dir_all(&ext);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn gzip_bytes_len_is_deterministic_and_compresses_payload()
    -> Result<(), Box<dyn std::error::Error>> {
        let data = vec![b'A'; 4096];
        let n1 = gzip_bytes_len(&data)?;
        let n2 = gzip_bytes_len(&data)?;
        assert_eq!(n1, n2);
        assert!(n1 > 0 && n1 < data.len());
        Ok(())
    }
}
