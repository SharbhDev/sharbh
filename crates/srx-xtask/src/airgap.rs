//! Pure-Rust verification gate for `ADR-0017` (air-gap) and `ADR-0018` (proximity mesh).
//!
//! Enforces required ADR/design artifacts, `deny.toml` BLE crate bans, frozen
//! `srx-audit.db` / `SRX_MOBILE_ABI_VERSION` markers, and zero forbidden BLE/PQC
//! dependencies across default package trees.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const CARGO_TREE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CARGO_TREE_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_CARGO_TREE_STDERR_BYTES: usize = 256 * 1024;
const MAX_AIRGAP_FILE_BYTES: u64 = 4 * 1024 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);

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

fn read_regular_utf8_nofollow_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let pre = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "refusing to read symlink or non-regular file '{}'",
            path.display()
        ));
    }
    if pre.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} B) exceeds {max_bytes} B cap",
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
    let file = opts.open(path).map_err(|e| e.to_string())?;
    let post = file.metadata().map_err(|e| e.to_string())?;
    if !post.file_type().is_file() {
        return Err(format!("opened '{}' is not a regular file", path.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (pre.dev(), pre.ino()) != (post.dev(), post.ino()) {
            return Err(format!(
                "file '{}' changed between stat and open",
                path.display()
            ));
        }
    }
    if post.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} B) exceeds {max_bytes} B cap",
            path.display(),
            post.len()
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file '{}' exceeded {max_bytes} B cap during read",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8: {e}"))
}

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
}

fn drain_bounded_stream<R: Read>(reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let cap = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buf = Vec::new();
    let _ = reader.take(cap).read_to_end(&mut buf);
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        (buf, true)
    } else {
        (buf, false)
    }
}

fn run_cargo_tree_bounded(cmd: &mut Command) -> Result<BoundedCommandOutput, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle =
        std::thread::spawn(move || drain_bounded_stream(stdout_pipe, MAX_CARGO_TREE_STDOUT_BYTES));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_stream(stderr_pipe, MAX_CARGO_TREE_STDERR_BYTES));

    let deadline = Instant::now() + CARGO_TREE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!(
                        "cargo tree timed out after {}s",
                        CARGO_TREE_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("wait failed: {e}"));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(BoundedCommandOutput {
        status,
        stdout,
        stderr,
        stdout_truncated,
    })
}

const REQUIRED_FILES: [&str; 5] = [
    "adr/0017-airgap.md",
    "adr/0018-proximity.md",
    "design/airgap.md",
    "design/proximity.md",
    "deny.toml",
];

const DENY_BANNED_CRATES: [&str; 3] = ["btleplug", "bluer", "libdbus-sys"];

const FORBIDDEN_DEFAULT_CRATES: [&str; 6] = [
    "btleplug",
    "bluer",
    "zbus",
    "libdbus-sys",
    "bao-tree",
    "srx-pqc-sys",
];

const ISOLATED_PACKAGES: [&str; 7] = [
    "srxd",
    "srx-ui",
    "srx-tui",
    "srx-kit",
    "srx-web",
    "srx-mobile",
    "srx-collab",
];

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let code = c as u32;
                out.push_str(&format!("\\u{code:04x}"));
            }
            c => out.push(c),
        }
    }
    out
}

/// Checks that `deny.toml` declares explicit bans for disallowed BLE crates.
pub fn check_deny_toml_bans(deny_toml: &str) -> Result<(), Vec<String>> {
    let mut missing = Vec::new();
    for krate in DENY_BANNED_CRATES {
        let needle_double = format!("\"{krate}\"");
        let needle_single = format!("'{krate}'");
        if !deny_toml.contains(&needle_double) && !deny_toml.contains(&needle_single) {
            missing.push(format!("deny.toml missing ban for `{krate}`"));
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}

/// Checks that `cargo tree` output contains none of the forbidden BLE/PQC crates.
pub fn check_tree_output_clean(pkg: &str, stdout: &str) -> Result<(), Vec<String>> {
    let mut hits = Vec::new();
    for line in stdout.lines() {
        let trimmed =
            line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-');
        let Some(name) = trimmed.split_whitespace().next() else {
            continue;
        };
        let rest = trimmed[name.len()..].trim_start();
        if !rest.starts_with('v') {
            continue;
        }
        if FORBIDDEN_DEFAULT_CRATES.contains(&name) {
            let msg = format!("package `{pkg}` pulls forbidden default crate `{name}`");
            if !hits.contains(&msg) {
                hits.push(msg);
            }
        }
    }
    if hits.is_empty() { Ok(()) } else { Err(hits) }
}

/// Checks frozen `srx-audit.db` (`user_version = 1`) and `SRX_MOBILE_ABI_VERSION = 1` markers.
pub fn check_frozen_markers(audit_db_rs: &str, mobile_types_rs: &str) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if !audit_db_rs.contains("PRAGMA user_version = 1;") {
        errors.push("crates/srx-store/src/audit_db.rs missing `PRAGMA user_version = 1;`".into());
    }
    if !audit_db_rs.contains("AUDIT_EXPORT_SCHEMA_VERSION: u32 = 1;") {
        errors.push(
            "crates/srx-store/src/audit_db.rs missing `AUDIT_EXPORT_SCHEMA_VERSION: u32 = 1;`"
                .into(),
        );
    }
    if !mobile_types_rs.contains("pub const SRX_MOBILE_ABI_VERSION: u32 = 1;") {
        errors.push(
            "crates/srx-mobile/src/types.rs missing `pub const SRX_MOBILE_ABI_VERSION: u32 = 1;`"
                .into(),
        );
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Checks that root `Cargo.toml` keeps `crates/srx-pqc-sys` excluded from `[workspace] members`.
pub fn check_root_workspace_excludes_pqc(root_cargo_toml: &str) -> Result<(), Vec<String>> {
    let mut in_workspace = false;
    let mut in_members = false;
    for raw_line in root_cargo_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_workspace = line == "[workspace]";
            in_members = false;
            continue;
        }
        if !in_workspace {
            continue;
        }
        if !in_members && line.starts_with("members") {
            let Some((_, rhs)) = line.split_once('=') else {
                continue;
            };
            let rhs = rhs.trim();
            if rhs.contains("crates/srx-pqc-sys") {
                return Err(vec![
                    "root Cargo.toml [workspace] members must exclude `crates/srx-pqc-sys`"
                        .to_owned(),
                ]);
            }
            if rhs.starts_with('[') && !rhs.contains(']') {
                in_members = true;
            }
            continue;
        }
        if in_members {
            if line.contains("crates/srx-pqc-sys") {
                return Err(vec![
                    "root Cargo.toml [workspace] members must exclude `crates/srx-pqc-sys`"
                        .to_owned(),
                ]);
            }
            if line.contains(']') {
                in_members = false;
            }
        }
    }
    Ok(())
}

/// Checks that a Trinity submodule manifest declares zero BLE crate dependencies.
pub fn check_manifest_no_ble_crates(
    path_label: &str,
    manifest_toml: &str,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    let mut in_deps = false;
    for raw_line in manifest_toml.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_deps = line.contains("dependencies");
            continue;
        }
        if !in_deps {
            continue;
        }
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let dep_name = key.trim().trim_matches('"').trim_matches('\'');
        if matches!(dep_name, "btleplug" | "bluer" | "zbus" | "libdbus-sys") {
            let msg = format!("{path_label} declares forbidden BLE dependency `{dep_name}`");
            if !errors.contains(&msg) {
                errors.push(msg);
            }
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn check_submodule_manifests(repo_root: &Path, submod: &str, errors: &mut Vec<String>) {
    let sub_root = repo_root.join(submod);
    match fs::symlink_metadata(&sub_root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            errors.push(format!("symlinked submodule directory `{submod}`"));
            return;
        }
        Ok(meta) if meta.file_type().is_dir() => {}
        _ => return,
    }
    let root_manifest = sub_root.join("Cargo.toml");
    match fs::symlink_metadata(&root_manifest) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            errors.push(format!(
                "symlinked or non-regular submodule manifest `{submod}/Cargo.toml`"
            ));
            return;
        }
        Ok(_) => match read_regular_utf8_nofollow_capped(&root_manifest, MAX_AIRGAP_FILE_BYTES) {
            Ok(content) => {
                if let Err(mut errs) =
                    check_manifest_no_ble_crates(&format!("{submod}/Cargo.toml"), &content)
                {
                    errors.append(&mut errs);
                }
            }
            Err(e) => errors.push(format!("read {submod}/Cargo.toml: {e}")),
        },
        Err(_) => return,
    }
    let crates_dir = sub_root.join("crates");
    match fs::symlink_metadata(&crates_dir) {
        Ok(meta) if meta.file_type().is_symlink() => {
            errors.push(format!(
                "symlinked submodule crates directory `{submod}/crates`"
            ));
            return;
        }
        Ok(meta) if meta.file_type().is_dir() => {}
        _ => return,
    }
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        match fs::symlink_metadata(&entry_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(format!(
                    "symlinked submodule crate entry `{submod}/crates/{name}`"
                ));
                continue;
            }
            Ok(meta) if meta.file_type().is_dir() => {}
            _ => continue,
        }
        let path = entry_path.join("Cargo.toml");
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                errors.push(format!(
                    "symlinked or non-regular manifest `{submod}/crates/{name}/Cargo.toml`"
                ));
                continue;
            }
            Ok(_) => {}
            Err(_) => continue,
        }
        match read_regular_utf8_nofollow_capped(&path, MAX_AIRGAP_FILE_BYTES) {
            Ok(content) => {
                if let Err(mut errs) = check_manifest_no_ble_crates(
                    &format!("{submod}/crates/{name}/Cargo.toml"),
                    &content,
                ) {
                    errors.append(&mut errs);
                }
            }
            Err(e) => errors.push(format!("read {submod}/crates/{name}/Cargo.toml: {e}")),
        }
    }
}

fn print_usage() {
    println!("Usage: cargo xtask airgap <check> [--json]");
    println!(
        "Verifies ADR-0017/0018 docs, deny.toml BLE bans, frozen schemas, and default dependency walls."
    );
}

/// Entrypoint for `cargo xtask airgap ...`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing airgap subcommand.".to_owned());
    };
    if matches!(sub, "help" | "-h" | "--help") {
        print_usage();
        return Ok(());
    }
    if sub != "check" {
        print_usage();
        return Err(format!("Unknown airgap subcommand '{sub}'."));
    }
    let mut json_out = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "--json" => json_out = true,
            other => return Err(format!("Unknown airgap check flag '{other}'.")),
        }
    }
    run_check(repo_root, json_out)
}

fn run_check(repo_root: &Path, json_out: bool) -> Result<(), String> {
    let mut errors = Vec::new();
    let mut checked_packages = Vec::new();

    // 1. Required ADR, design, and policy files.
    for rel in REQUIRED_FILES {
        let ok = fs::symlink_metadata(repo_root.join(rel))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
        if !ok {
            errors.push(format!("missing required artifact `{rel}`"));
        }
    }

    // 2. deny.toml BLE crate bans.
    let deny_path = repo_root.join("deny.toml");
    match read_regular_utf8_nofollow_capped(&deny_path, MAX_AIRGAP_FILE_BYTES) {
        Ok(content) => {
            if let Err(mut errs) = check_deny_toml_bans(&content) {
                errors.append(&mut errs);
            }
        }
        Err(e) => errors.push(format!("read deny.toml: {e}")),
    }

    // 3. Frozen schema and ABI markers.
    let audit_path = repo_root.join("crates/srx-store/src/audit_db.rs");
    let mobile_path = repo_root.join("crates/srx-mobile/src/types.rs");
    match (
        read_regular_utf8_nofollow_capped(&audit_path, MAX_AIRGAP_FILE_BYTES),
        read_regular_utf8_nofollow_capped(&mobile_path, MAX_AIRGAP_FILE_BYTES),
    ) {
        (Ok(audit_rs), Ok(mobile_rs)) => {
            if let Err(mut errs) = check_frozen_markers(&audit_rs, &mobile_rs) {
                errors.append(&mut errs);
            }
        }
        (Err(e), _) => errors.push(format!("read crates/srx-store/src/audit_db.rs: {e}")),
        (_, Err(e)) => errors.push(format!("read crates/srx-mobile/src/types.rs: {e}")),
    }

    // 3b. Root workspace excludes crates/srx-pqc-sys; submodules declare zero BLE deps.
    let root_manifest_path = repo_root.join("Cargo.toml");
    match read_regular_utf8_nofollow_capped(&root_manifest_path, MAX_AIRGAP_FILE_BYTES) {
        Ok(content) => {
            if let Err(mut errs) = check_root_workspace_excludes_pqc(&content) {
                errors.append(&mut errs);
            }
        }
        Err(e) => errors.push(format!("read Cargo.toml: {e}")),
    }
    for submod in ["shulni", "prangri"] {
        check_submodule_manifests(repo_root, submod, &mut errors);
    }

    // 4. Zero-BLE / zero-PQC default dependency wall via `cargo tree`.
    for pkg in ISOLATED_PACKAGES {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(repo_root)
            .args(["tree", "-p", pkg, "--edges", "normal"]);
        match run_cargo_tree_bounded(&mut cmd) {
            Ok(out) if out.status.success() && !out.stdout_truncated => {
                checked_packages.push(pkg);
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Err(mut errs) = check_tree_output_clean(pkg, &stdout) {
                    errors.append(&mut errs);
                }
            }
            Ok(out) if out.stdout_truncated => {
                errors.push(format!(
                    "cargo tree -p {pkg} output exceeded {MAX_CARGO_TREE_STDOUT_BYTES} bytes"
                ));
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                errors.push(format!(
                    "cargo tree -p {pkg} failed: {}",
                    stderr.trim().lines().next().unwrap_or("non-zero exit")
                ));
            }
            Err(e) => errors.push(format!("run cargo tree -p {pkg}: {e}")),
        }
    }

    let passed = errors.is_empty();
    if json_out {
        let pkgs_json = checked_packages
            .iter()
            .map(|p| format!("\"{}\"", escape_json_str(p)))
            .collect::<Vec<_>>()
            .join(",");
        let errs_json = errors
            .iter()
            .map(|e| format!("\"{}\"", escape_json_str(e)))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{{\"ok\":{passed},\"required_files\":{},\"checked_packages\":[{pkgs_json}],\"errors\":[{errs_json}]}}",
            REQUIRED_FILES.len()
        );
    } else if passed {
        println!(
            "OK: airgap check passed ({} artifacts, {} deny bans, frozen audit/mobile markers, {} isolated packages)",
            REQUIRED_FILES.len(),
            DENY_BANNED_CRATES.len(),
            checked_packages.len()
        );
    } else {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
    }

    if passed {
        Ok(())
    } else {
        Err(format!(
            "airgap check failed with {} error(s).",
            errors.len()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_toml_bans_detect_present_and_missing_crates() {
        let ok = "deny = [{ name = \"btleplug\" }, { name = 'bluer' }, { name = \"libdbus-sys\" }]";
        assert_eq!(check_deny_toml_bans(ok), Ok(()));

        let missing = "deny = [{ name = \"btleplug\" }]";
        let errs = check_deny_toml_bans(missing).err().unwrap_or_default();
        assert_eq!(errs.len(), 2);
    }

    #[test]
    fn tree_output_check_accepts_clean_and_rejects_forbidden_crates() {
        let clean = "srx-ui v0.1.0-alpha.1\n├── srx-proto v0.1.0-alpha.1\n└── serde v1.0.228\n";
        assert_eq!(check_tree_output_clean("srx-ui", clean), Ok(()));

        let dirty = "srx-collab v0.1.0-alpha.1\n├── zbus v5.19.0\n└── btleplug v0.11.0\n";
        let errs = check_tree_output_clean("srx-collab", dirty)
            .err()
            .unwrap_or_default();
        assert_eq!(errs.len(), 2);
    }

    #[test]
    fn frozen_markers_validate_audit_db_and_mobile_abi() {
        let audit_ok =
            "PRAGMA user_version = 1;\npub const AUDIT_EXPORT_SCHEMA_VERSION: u32 = 1;\n";
        let mobile_ok = "pub const SRX_MOBILE_ABI_VERSION: u32 = 1;\n";
        assert_eq!(check_frozen_markers(audit_ok, mobile_ok), Ok(()));

        let errs = check_frozen_markers(
            "PRAGMA user_version = 2;",
            "pub const SRX_MOBILE_ABI_VERSION: u32 = 2;",
        )
        .err()
        .unwrap_or_default();
        assert_eq!(errs.len(), 3);
    }

    #[test]
    fn root_workspace_excludes_pqc_detects_leak() {
        let clean = "[workspace]\nmembers = [\n  \"crates/srx\",\n  \"crates/srx-collab\",\n]\n";
        assert_eq!(check_root_workspace_excludes_pqc(clean), Ok(()));

        let leaked = "[workspace]\nmembers = [\n  \"crates/srx\",\n  \"crates/srx-pqc-sys\",\n]\n";
        assert!(check_root_workspace_excludes_pqc(leaked).is_err());

        let excluded_comment = "[workspace]\nmembers = [\"crates/srx\"]\n# crates/srx-pqc-sys\nexclude = [\"crates/srx-pqc-sys\"]\n";
        assert_eq!(check_root_workspace_excludes_pqc(excluded_comment), Ok(()));
    }

    #[test]
    fn submodule_manifest_check_rejects_ble_dependencies() {
        let clean = "[dependencies]\nsn-base = { path = \"../sn-base\" }\n";
        assert_eq!(
            check_manifest_no_ble_crates("shulni/crates/sn-sys/Cargo.toml", clean),
            Ok(())
        );

        let dirty = "[dependencies]\nbtleplug = \"0.11\"\nzbus = \"5\"\n";
        let errs = check_manifest_no_ble_crates("prangri/crates/pn-shell/Cargo.toml", dirty)
            .err()
            .unwrap_or_default();
        assert_eq!(errs.len(), 2);
    }

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"tree"), 4);
        assert_eq!(exact, b"tree");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"tree-overflow"), 4);
        assert_eq!(capped, b"tree");
        assert!(trunc_over);
    }

    #[cfg(unix)]
    #[test]
    fn check_submodule_manifests_fails_closed_on_symlinks() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("srx-airgap-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub_crates = base.join("shulni/crates");
        let outside = base.join("outside");
        fs::create_dir_all(&sub_crates).unwrap_or_else(|e| panic!("mkdir crates: {e}"));
        fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        fs::write(base.join("shulni/Cargo.toml"), "[workspace]\n")
            .unwrap_or_else(|e| panic!("write root: {e}"));
        fs::write(outside.join("Cargo.toml"), "[package]\nname = \"x\"\n")
            .unwrap_or_else(|e| panic!("write outside: {e}"));
        symlink(&outside, sub_crates.join("evil")).unwrap_or_else(|e| panic!("symlink dir: {e}"));

        let mut errs = Vec::new();
        check_submodule_manifests(&base, "shulni", &mut errs);
        assert!(
            errs.iter()
                .any(|e| e.contains("symlinked submodule crate entry")),
            "expected fail-closed symlink error: {errs:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
