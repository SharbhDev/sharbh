use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

const ARCADE_CMD_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_ARCADE_WALK_DEPTH: usize = 64;
const MAX_ARCADE_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ARCADE_WASM_BYTES: u64 = 16 * 1024 * 1024;
static ARCADE_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
        .map_err(|e| format!("Failed to spawn {label}: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("{label} failed (exit status {status})."));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {}s.",
                        timeout.as_secs().max(1)
                    ));
                }
                thread::sleep(Duration::from_millis(10));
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path changed between stat and open: {}",
                path.display()
            ));
        }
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
    String::from_utf8(bytes).map_err(|e| format!("Non-UTF-8 file {}: {e}", path.display()))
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
    let seq = ARCADE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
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
        opts.custom_flags(unix_o_nofollow());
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

/// Hard non-test SLOC ceiling for the M22 6-game engine and hardened CLI (`srx-arcade` + `srx-arcade-sys`).
pub const ARCADE_MAX_SLOC: usize = 3_000;
/// Hard non-test SLOC ceiling for the unsafe FFI leaf (`srx-arcade-sys`).
pub const ARCADE_SYS_MAX_SLOC: usize = 200;
/// Hard GLSL ES 3.00 source byte ceiling.
pub const ARCADE_GLSL_MAX_BYTES: usize = 5_120;
/// Target gzip ceiling for M1 and M2 `.wasm` (`160 KiB`).
pub const ARCADE_WASM_GZIP_TARGET: usize = 163_840;
/// Hard gzip ceiling for `.wasm` (`500 KiB`).
pub const ARCADE_WASM_GZIP_HARD_CAP: usize = 512_000;
/// Hard gzip ceiling for emitted `boot.js` (`4 KiB`).
pub const ARCADE_BOOT_JS_GZIP_HARD_CAP: usize = 4_096;

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("help");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        "build" => cmd_build(repo_root, parse_out_dir(repo_root, rest)?),
        "check" => cmd_check(repo_root, parse_out_dir(repo_root, rest)?),
        "-h" | "--help" | "help" => {
            println!("Usage: cargo xtask arcade <build|check> [--out-dir <dir>]");
            Ok(())
        }
        other => Err(format!(
            "Unknown arcade subcommand '{other}'. Use build or check."
        )),
    }
}

fn parse_out_dir(repo_root: &Path, args: &[String]) -> Result<PathBuf, String> {
    let mut out = repo_root.join("target/arcade");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "Missing value for '--out-dir'.".to_owned())?;
                if val.trim().is_empty()
                    || val.chars().any(|c| {
                        c == '\0'
                            || c.is_control()
                            || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
                    })
                {
                    return Err("Invalid '--out-dir' value.".to_owned());
                }
                let p = PathBuf::from(val);
                out = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            other => return Err(format!("Unknown flag '{other}' for arcade.")),
        }
        i += 1;
    }
    Ok(out)
}

fn cmd_build(repo_root: &Path, out_dir: PathBuf) -> Result<(), String> {
    let sys_manifest = repo_root.join("crates/srx-arcade-sys/Cargo.toml");
    let engine_manifest = repo_root.join("crates/srx-arcade/Cargo.toml");
    if let Ok(meta) = fs::symlink_metadata(&out_dir)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "Refusing symlink or non-directory output dir: {}",
            out_dir.display()
        ));
    }
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Failed to create {}: {e}", out_dir.display()))?;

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
        ARCADE_CMD_TIMEOUT,
        "cargo build for srx-arcade-sys (wasm32-unknown-unknown)",
    )?;

    let built_wasm = repo_root
        .join("crates/srx-arcade-sys/target/wasm32-unknown-unknown/release/srx_arcade_sys.wasm");
    if !built_wasm.is_file() {
        return Err(format!(
            "Expected WASM artifact missing: {}",
            built_wasm.display()
        ));
    }
    let staged_wasm = out_dir.join("srx_arcade.wasm");
    copy_regular_atomic_nofollow(&built_wasm, &staged_wasm, MAX_ARCADE_WASM_BYTES)?;

    let staged_boot = out_dir.join("boot.js");
    let mut boot_cmd = Command::new(&cargo);
    boot_cmd
        .args([
            "run",
            "--quiet",
            "--manifest-path",
            &engine_manifest.to_string_lossy(),
            "--",
            "--out",
            &staged_boot.to_string_lossy(),
        ])
        .current_dir(repo_root);
    run_command_status_bounded(
        &mut boot_cmd,
        ARCADE_CMD_TIMEOUT,
        "srx-arcade boot.js emitter",
    )?;

    let wasm_len = fs::metadata(&staged_wasm).map(|m| m.len()).unwrap_or(0);
    let boot_len = fs::metadata(&staged_boot).map(|m| m.len()).unwrap_or(0);
    println!(
        "OK: arcade staged wasm={} B, boot.js={} B in {}",
        wasm_len,
        boot_len,
        out_dir.display()
    );
    Ok(())
}

fn cmd_check(repo_root: &Path, out_dir: PathBuf) -> Result<(), String> {
    let engine_sloc = count_dir_sloc(&repo_root.join("crates/srx-arcade/src"))?;
    let sys_sloc = count_dir_sloc(&repo_root.join("crates/srx-arcade-sys/src"))?;
    let total_sloc = engine_sloc + sys_sloc;

    if sys_sloc > ARCADE_SYS_MAX_SLOC {
        return Err(format!(
            "srx-arcade-sys non-test SLOC {sys_sloc} exceeds cap {ARCADE_SYS_MAX_SLOC}."
        ));
    }
    if total_sloc > ARCADE_MAX_SLOC {
        return Err(format!(
            "Combined arcade non-test SLOC {total_sloc} exceeds cap {ARCADE_MAX_SLOC}."
        ));
    }

    let staged_wasm = out_dir.join("srx_arcade.wasm");
    let staged_boot = out_dir.join("boot.js");
    let wasm_bytes = read_regular_bytes_capped(&staged_wasm, MAX_ARCADE_WASM_BYTES)
        .map_err(|e| format!("Invalid staged arcade WASM artifact: {e}"))?;
    if !wasm_bytes.starts_with(b"\0asm") {
        return Err(format!(
            "Staged WASM artifact {} is missing valid WebAssembly magic header.",
            staged_wasm.display()
        ));
    }
    let boot_bytes = read_regular_bytes_capped(&staged_boot, MAX_ARCADE_SOURCE_BYTES)
        .map_err(|e| format!("Invalid staged arcade boot.js artifact: {e}"))?;
    if boot_bytes.is_empty() {
        return Err(format!(
            "Staged boot.js artifact {} is empty.",
            staged_boot.display()
        ));
    }

    let shaders_path = repo_root.join("crates/srx-arcade/src/shaders.rs");
    let glsl_bytes = match fs::symlink_metadata(&shaders_path) {
        Ok(_) => {
            let src = read_regular_utf8_capped(&shaders_path, MAX_ARCADE_SOURCE_BYTES)?;
            estimate_glsl_bytes(&src)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(format!("Failed to stat {}: {e}", shaders_path.display())),
    };
    if glsl_bytes > ARCADE_GLSL_MAX_BYTES {
        return Err(format!(
            "GLSL ES 3.00 source size {glsl_bytes} B exceeds cap {ARCADE_GLSL_MAX_BYTES} B."
        ));
    }

    let wasm_raw = wasm_bytes.len();
    let boot_raw = boot_bytes.len();
    println!(
        "OK: arcade sloc={total_sloc}/{ARCADE_MAX_SLOC} (engine={engine_sloc}, sys={sys_sloc}/{ARCADE_SYS_MAX_SLOC}) glsl={glsl_bytes}/{ARCADE_GLSL_MAX_BYTES} B raw_wasm={wasm_raw} B raw_boot={boot_raw} B"
    );
    Ok(())
}

fn count_dir_sloc(dir: &Path) -> Result<usize, String> {
    count_dir_sloc_depth(dir, 0)
}

fn count_dir_sloc_depth(dir: &Path, depth: usize) -> Result<usize, String> {
    if depth > MAX_ARCADE_WALK_DEPTH {
        return Err(format!(
            "Directory nesting exceeded {MAX_ARCADE_WALK_DEPTH} under {}",
            dir.display()
        ));
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => return Ok(0),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("Cannot stat {}: {e}", dir.display())),
    }
    let mut total = 0usize;
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("Cannot read {}: {e}", dir.display()))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            total += count_dir_sloc_depth(&path, depth + 1)?;
        } else if file_type.is_file() && path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let text = read_regular_utf8_capped(&path, MAX_ARCADE_SOURCE_BYTES)?;
            total += count_rust_non_test_sloc(&text);
        }
    }
    Ok(total)
}

fn scan_line_code_braces(line: &str, block_comment_depth: &mut usize) -> (bool, usize, usize) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut has_code = false;
    let mut opens = 0usize;
    let mut closes = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        if *block_comment_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                *block_comment_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *block_comment_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *block_comment_depth += 1;
            i += 2;
            continue;
        }
        let b = bytes[i];
        if !b.is_ascii_whitespace() {
            has_code = true;
        }
        if b == b'"' {
            in_string = true;
        } else if b == b'\'' {
            if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                i += 4;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
        } else if b == b'{' {
            opens += 1;
        } else if b == b'}' {
            closes += 1;
        }
        i += 1;
    }
    (has_code, opens, closes)
}

fn count_rust_non_test_sloc(src: &str) -> usize {
    let mut count = 0usize;
    let mut block_comment_depth = 0usize;
    let mut in_test_mod = false;
    let mut pending_cfg_test = false;
    let mut brace_depth = 0usize;
    let mut test_start_depth = 0usize;

    for raw in src.lines() {
        let trimmed = raw.trim();
        let (has_code, opens, closes) = scan_line_code_braces(raw, &mut block_comment_depth);
        if !has_code {
            continue;
        }
        if !in_test_mod && trimmed.starts_with("#[cfg(test)]") {
            pending_cfg_test = true;
            continue;
        }
        if pending_cfg_test && opens > 0 {
            in_test_mod = true;
            pending_cfg_test = false;
            test_start_depth = brace_depth;
            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
            if brace_depth <= test_start_depth {
                in_test_mod = false;
            }
            continue;
        }
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
        if in_test_mod {
            if brace_depth <= test_start_depth {
                in_test_mod = false;
            }
            continue;
        }
        count += 1;
    }
    count
}

fn estimate_glsl_bytes(src: &str) -> usize {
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

#[cfg(test)]
mod tests {
    use super::{
        copy_regular_atomic_nofollow, count_dir_sloc, read_regular_utf8_capped,
        run_command_status_bounded,
    };
    use std::fs;
    use std::process::Command;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-arcade-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn count_dir_sloc_skips_symlinks_and_enforces_cap() {
        let dir = unique_test_dir("sloc");
        let rs = dir.join("lib.rs");
        let _ = fs::write(&rs, "pub fn ok() -> bool {\n    true\n}\n");
        #[cfg(unix)]
        {
            let cycle = dir.join("self_loop");
            let _ = std::os::unix::fs::symlink(&dir, &cycle);
        }
        let sloc = count_dir_sloc(&dir).unwrap_or_else(|e| panic!("sloc failed: {e}"));
        assert_eq!(sloc, 3);
        assert!(read_regular_utf8_capped(&rs, 4).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn copy_regular_atomic_nofollow_copies_and_rejects_symlink_dst() {
        let dir = unique_test_dir("copy");
        let src = dir.join("src.wasm");
        let dst = dir.join("dst.wasm");
        let _ = fs::write(&src, b"\0asm\x01\0\0\0");
        assert!(copy_regular_atomic_nofollow(&src, &dst, 64).is_ok());
        assert_eq!(fs::read(&dst).ok(), Some(b"\0asm\x01\0\0\0".to_vec()));
        assert!(copy_regular_atomic_nofollow(&src, &dst, 4).is_err());

        #[cfg(unix)]
        {
            let target = dir.join("target.txt");
            let link = dir.join("link.wasm");
            let _ = fs::write(&target, b"untouched");
            let _ = std::os::unix::fs::symlink(&target, &link);
            assert!(copy_regular_atomic_nofollow(&src, &link, 64).is_err());
            assert_eq!(fs::read(&target).ok(), Some(b"untouched".to_vec()));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_command_reaps_timed_out_child() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("5");
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping", "-n", "6", "127.0.0.1", ">NUL"]);
            c
        };
        let err = run_command_status_bounded(&mut cmd, Duration::from_millis(50), "sleep test");
        assert!(err.is_err());
    }

    #[test]
    fn sloc_counter_ignores_braces_in_test_strings_and_nested_comments() {
        let src = r#"
#[cfg(test)]
mod tests {
    #[test]
    fn brace_in_str() {
        let _s = "{{{"; // {{{
    }
}
/* outer /* inner */ still comment */
pub fn prod_after_test() -> u32 {
    42
}
"#;
        assert_eq!(super::count_rust_non_test_sloc(src), 3);
    }

    #[test]
    fn parse_out_dir_rejects_empty_and_bidi_values() {
        let root = std::path::Path::new("/tmp/repo");
        assert!(super::parse_out_dir(root, &["--out-dir".to_owned(), "  ".to_owned()]).is_err());
        assert!(
            super::parse_out_dir(root, &["--out-dir".to_owned(), "out\u{202E}dir".to_owned()])
                .is_err()
        );
    }
}
