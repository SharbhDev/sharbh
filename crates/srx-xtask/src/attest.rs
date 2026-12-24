use crate::{dispatch, package};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PROBE_CMD_TIMEOUT: Duration = Duration::from_secs(5);
const METADATA_CMD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_METADATA_STDOUT_BYTES: usize = 32 * 1024 * 1024;
const MAX_CMD_STDERR_BYTES: usize = 256 * 1024;
const MAX_ABOUT_TOML_BYTES: u64 = 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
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
const UNIX_O_NOFOLLOW: i32 = 0;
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

fn ensure_regular_non_symlink(path: &Path, label: &str) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Missing {label}: {} ({e})", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular {label}: {}",
            path.display()
        ));
    }
    Ok(())
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular file {}",
            path.display()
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
        .map_err(|e| format!("Cannot read {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Cannot stat {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened path {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Path {} changed between stat and open",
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
            "File {} exceeds {max_bytes} byte cap",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("File {} is not valid UTF-8: {e}", path.display()))
}

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("{e}"))?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("stdout pipe missing".to_owned());
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("stderr pipe missing".to_owned());
    };

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_reader(stdout_pipe, max_stdout_bytes));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err("command timed out".to_owned());
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("{e}"));
            }
        }
    };

    let stdout_res = stdout_handle
        .join()
        .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader panicked")));
    let stderr = stderr_handle
        .join()
        .ok()
        .and_then(Result::ok)
        .unwrap_or_default();
    let stdout = stdout_res.map_err(|e| format!("{e}"))?;
    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
    })
}

const ALLOWED_ABOUT_LICENSES: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Apache-2.0 WITH LLVM-exception",
];

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if q == b'"' && b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validates `about.toml` accepted licenses strictly against Sharbh's SPDX allowlist.
pub fn audit_about_toml(repo_root: &Path) -> Result<Vec<String>, String> {
    let about_path = repo_root.join("about.toml");
    let text = read_regular_utf8_capped(&about_path, MAX_ABOUT_TOML_BYTES)?;
    let mut in_accepted = false;
    let mut closed = false;
    let mut found_accepted = Vec::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !in_accepted && line.starts_with('[') && line.ends_with(']') {
            break;
        }
        if !in_accepted && line.starts_with("accepted") && line.contains('=') && line.contains('[')
        {
            in_accepted = true;
            let after_bracket = line.split_once('[').map_or("", |(_, r)| r);
            extract_quoted_items(after_bracket, &mut found_accepted);
            if after_bracket.contains(']') {
                closed = true;
                break;
            }
            continue;
        }
        if in_accepted {
            extract_quoted_items(line, &mut found_accepted);
            if line.contains(']') {
                closed = true;
                break;
            }
        }
    }

    if in_accepted && !closed {
        return Err("about.toml has an unclosed top-level `accepted = [...]` array.".to_owned());
    }
    if found_accepted.is_empty() {
        return Err("about.toml missing non-empty top-level `accepted = [...]` list.".to_owned());
    }
    for spdx in &found_accepted {
        if !ALLOWED_ABOUT_LICENSES.contains(&spdx.as_str()) {
            return Err(format!(
                "about.toml accepted license '{spdx}' violates Sharbh SPDX allowlist."
            ));
        }
    }
    Ok(found_accepted)
}

fn extract_quoted_items(slice: &str, out: &mut Vec<String>) {
    let bytes = slice.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b']' {
            break;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            let mut item = String::new();
            while i < bytes.len() {
                let c = bytes[i];
                if quote == b'"' && c == b'\\' && i + 1 < bytes.len() {
                    if let Some(ch) = slice[i + 1..].chars().next() {
                        item.push(ch);
                        i += 1 + ch.len_utf8();
                        continue;
                    }
                    break;
                }
                if c == quote {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_owned());
                    }
                    i += 1;
                    break;
                }
                if let Some(ch) = slice[i..].chars().next() {
                    item.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            continue;
        }
        i += 1;
    }
}

fn command_on_path(bin: &str) -> bool {
    let mut cmd = Command::new(bin);
    cmd.arg("--version");
    run_command_bounded(&mut cmd, PROBE_CMD_TIMEOUT, 4_096, 4_096).is_ok()
}

/// Runs `cargo xtask release attest` (`t-v10-sbom-release-attest`).
pub fn run_attest(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = dispatch::read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut verify_only = false;
    let mut use_sigstore = false;
    let mut dry_run = false;
    let mut ephemeral_test_key = false;
    let mut signing_key_env: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --out.".to_owned())?;
                out_dir = package::resolve_abs_path(Path::new(raw))?;
            }
            "--verify-only" => verify_only = true,
            "--sigstore" => use_sigstore = true,
            "--dry-run" => dry_run = true,
            "--ephemeral-test-key" => ephemeral_test_key = true,
            "--signing-key-hex-env" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "Missing value for --signing-key-hex-env.".to_owned())?;
                if !is_valid_env_var_name(raw) {
                    return Err(format!(
                        "Invalid --signing-key-hex-env variable name '{raw}'."
                    ));
                }
                signing_key_env = Some(raw.clone());
            }
            other => return Err(format!("Unknown release attest argument '{other}'.")),
        }
        i += 1;
    }

    let accepted = audit_about_toml(repo_root)?;
    if dry_run {
        println!(
            "DRY RUN: release attest v{version} (about.toml accepted={} out={}{})",
            accepted.len(),
            out_dir.display(),
            if use_sigstore { " +sigstore" } else { "" }
        );
        return Ok(());
    }

    if verify_only {
        verify_release_attestation_in_dir(repo_root, &out_dir, &version)?;
        println!(
            "OK: verified CycloneDX 1.6 SBOM and DSSE attestation in {}",
            out_dir.display()
        );
        return Ok(());
    }

    if command_on_path("cargo-about") {
        let mut about_cmd = Command::new("cargo");
        about_cmd.current_dir(repo_root).args(["about", "check"]);
        let status = about_cmd
            .status()
            .map_err(|e| format!("Failed to invoke cargo about check: {e}"))?;
        if !status.success() {
            return Err("cargo about check failed.".to_owned());
        }
    }

    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let sbom_path = out_dir.join(format!("sharbh-v{version}.cdx.json"));
    let bundle_path = out_dir.join(format!("sharbh-v{version}.attestation.dsse.json"));
    let sums_path = out_dir.join("SHA256SUMS");
    if !sums_path.is_file() {
        return Err(format!(
            "Missing {}. Run `cargo xtask release assemble` first.",
            sums_path.display()
        ));
    }

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let meta_tmp: PathBuf =
        std::env::temp_dir().join(format!("srx-metadata-{}-{nanos}.json", std::process::id()));
    let mut meta_cmd = Command::new("cargo");
    meta_cmd
        .current_dir(repo_root)
        .args(["metadata", "--format-version", "1", "--locked"]);
    let meta_out = run_command_bounded(
        &mut meta_cmd,
        METADATA_CMD_TIMEOUT,
        MAX_METADATA_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed to run cargo metadata: {e}"))?;
    if !meta_out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&meta_out.stderr)
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp_file = opts
        .open(&meta_tmp)
        .map_err(|e| format!("Cannot create temp metadata {}: {e}", meta_tmp.display()))?;
    let _tmp_guard = TempFileGuard {
        path: meta_tmp.clone(),
    };
    tmp_file
        .write_all(&meta_out.stdout)
        .map_err(|e| format!("Cannot write temp metadata: {e}"))?;
    drop(tmp_file);

    let sbom_status = Command::new("cargo")
        .current_dir(repo_root)
        .args(["run", "-p", "srx-verify", "--", "sbom", "--metadata"])
        .arg(&meta_tmp)
        .args(["--version", &version, "--out"])
        .arg(&sbom_path)
        .status()
        .map_err(|e| format!("Failed to run srx-verify sbom: {e}"))?;
    drop(_tmp_guard);
    if !sbom_status.success() {
        return Err("srx-verify sbom failed.".to_owned());
    }

    let mut sigstore_bundle_path: Option<PathBuf> = None;
    if use_sigstore {
        if !command_on_path("cosign") {
            return Err("Opt-in --sigstore requested but `cosign` is not on PATH.".to_owned());
        }
        let bundle_out = out_dir.join(format!("sharbh-v{version}.sigstore.json"));
        let status = Command::new("cosign")
            .args(["sign-blob", "--yes", "--bundle"])
            .arg(&bundle_out)
            .arg(&sbom_path)
            .status()
            .map_err(|e| format!("Failed to invoke cosign sign-blob: {e}"))?;
        if !status.success() {
            return Err("cosign sign-blob failed.".to_owned());
        }
        sigstore_bundle_path = Some(bundle_out);
    }

    let mut attest_cmd = Command::new("cargo");
    attest_cmd
        .current_dir(repo_root)
        .args([
            "run",
            "-p",
            "srx-verify",
            "--",
            "attest",
            "--emit-release",
            "--version",
            &version,
            "--sbom",
        ])
        .arg(&sbom_path)
        .arg("--sha256sums")
        .arg(&sums_path)
        .arg("--out")
        .arg(&bundle_path);
    if let Some(var_name) = signing_key_env {
        attest_cmd.args(["--signing-key-hex-env", &var_name]);
    } else if ephemeral_test_key {
        attest_cmd.arg("--ephemeral-test-key");
    } else {
        return Err(
            "Pass --signing-key-hex-env <VAR> or --ephemeral-test-key to emit DSSE attestation."
                .to_owned(),
        );
    }
    if let Some(ref p) = sigstore_bundle_path {
        attest_cmd.arg("--sigstore-bundle").arg(p);
    }
    let attest_status = attest_cmd
        .status()
        .map_err(|e| format!("Failed to invoke srx-verify attest: {e}"))?;
    if !attest_status.success() {
        return Err("srx-verify attest --emit-release failed.".to_owned());
    }

    println!(
        "OK: emitted SBOM {} and DSSE attestation {}",
        sbom_path.display(),
        bundle_path.display()
    );
    Ok(())
}

/// Verifies `sharbh-v<version>.cdx.json` and `sharbh-v<version>.attestation.dsse.json` in `out_dir`.
pub fn verify_release_attestation_in_dir(
    repo_root: &Path,
    out_dir: &Path,
    version: &str,
) -> Result<(), String> {
    let sbom_path = out_dir.join(format!("sharbh-v{version}.cdx.json"));
    let bundle_path = out_dir.join(format!("sharbh-v{version}.attestation.dsse.json"));
    let sums_path = out_dir.join("SHA256SUMS");
    ensure_regular_non_symlink(&sbom_path, "release SBOM")?;
    ensure_regular_non_symlink(&bundle_path, "release DSSE attestation")?;
    ensure_regular_non_symlink(&sums_path, "release SHA256SUMS")?;
    let status = Command::new("cargo")
        .current_dir(repo_root)
        .args([
            "run",
            "-p",
            "srx-verify",
            "--",
            "attest",
            "--verify-release",
        ])
        .arg(&bundle_path)
        .arg("--sbom")
        .arg(&sbom_path)
        .arg("--sha256sums")
        .arg(&sums_path)
        .status()
        .map_err(|e| format!("Failed to run srx-verify attest --verify-release: {e}"))?;
    if !status.success() {
        return Err(format!(
            "Release DSSE attestation verification failed in {}.",
            out_dir.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_file_guard_removes_file_on_drop() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "srx-xtask-attest-guard-{}-{nanos}.tmp",
            std::process::id()
        ));
        fs::write(&path, b"probe").unwrap_or_else(|e| panic!("write temp file: {e}"));
        assert!(path.is_file());
        {
            let _guard = TempFileGuard { path: path.clone() };
        }
        assert!(!path.exists(), "TempFileGuard must drop temp file");
    }

    #[test]
    fn run_command_bounded_enforces_timeout_and_reaps_child() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let res = run_command_bounded(&mut cmd, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(res.is_err(), "hanging command must time out");
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn audit_about_toml_accepts_regular_and_rejects_symlink() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let name = format!("srx-xtask-attest-about-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        let about = dir.join("about.toml");
        let _ = fs::write(&about, "accepted = [\"MIT\", \"Apache-2.0\"]\n");

        let ok = audit_about_toml(&dir);
        assert!(ok.is_ok(), "expected regular about.toml ok: {ok:?}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let real = dir.join("real.toml");
            let _ = fs::rename(&about, &real);
            let _ = symlink(&real, &about);
            let sym = audit_about_toml(&dir);
            assert!(sym.is_err(), "expected symlinked about.toml to be rejected");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
