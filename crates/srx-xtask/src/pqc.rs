//! Track A `cargo xtask pqc` runner (`adr/0010-pqc.md` §§2–3, `G17.3`).
//!
//! `srx-pqc-sys` stays outside root `Cargo.toml` members, `dispatch::TOOL_CRATES`, and Track B `sn`.

use crate::package::run_cmd_bounded;
use crate::sha256::sha256_file;
#[cfg(unix)]
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
#[cfg(any(unix, test))]
use std::io::BufRead;
#[cfg(test)]
use std::io::Cursor;
#[cfg(unix)]
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::process::{ChildStdout, ExitStatus, Stdio};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

const PQC_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const PQC_CARGO_PROBE_TIMEOUT: Duration = Duration::from_secs(600);
const PQC_SMALL_OUTPUT_BYTES: usize = 64 * 1024;
const PQC_KV_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const PQC_SYMBOLS_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const PQC_MAX_STDERR_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const PQC_HARNESS_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(unix)]
const PQC_DISASM_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(unix)]
const PQC_STREAM_POLL_INTERVAL: Duration = Duration::from_millis(25);
#[cfg(unix)]
const PQC_DISASM_MAX_STREAM_BYTES: usize = 256 * 1024 * 1024;
#[cfg(unix)]
const PQC_FILTERED_DISASM_MAX_BYTES: usize = 2 * 1024 * 1024;
#[cfg(unix)]
const PQC_SECTION_DUMP_MAX_STREAM_BYTES: usize = 128 * 1024 * 1024;
#[cfg(unix)]
const PQC_TEXT_SECTION_MAX_BYTES: usize = 32 * 1024 * 1024;
#[cfg(any(unix, test))]
const PQC_DISASM_TARGET_FUNCTIONS: [&str; 2] = ["main", "srx_pqc_zeroize"];

const PQC_MANIFEST: &str = "crates/srx-pqc-sys/Cargo.toml";
const SHULNI_WORKSPACE_MANIFEST: &str = "shulni/Cargo.toml";
const SHULNI_PROBE_REL: &str = "shulni/crates/sn-sys/examples/pqc_wire_probe.rs";
const SHULNI_CT_TEST_REL: &str = "shulni/crates/sn-sys/tests/ct_g17_2.rs";
const CROSS_TRACK_PARITY_KEYS: [&str; 15] = [
    "mlkem768_ek_sha3",
    "mlkem768_dk_sha3",
    "mlkem768_ct_sha3",
    "mlkem768_ss",
    "mlkem768_implicit_reject_ss",
    "mldsa65_vk_sha3",
    "mldsa65_sk_sha3",
    "mldsa65_sig_det_sha3",
    "mldsa65_sig_hedged_sha3",
    "xwing_ss",
    "compsig_vk_sha3",
    "compsig_sk_sha3",
    "compsig_sig_sha3",
    "slhdsa_192s_verify_ok",
    "slhdsa_192s_tamper_reject",
];
const REQUIRED_SYMBOLS: [&str; 27] = [
    "srx_pqc_abi_version",
    "srx_pqc_zeroize",
    "srx_pqc_ct_eq",
    "srx_pqc_suite_metadata",
    "srx_pqc_mlkem768_keypair",
    "srx_pqc_mlkem768_encapsulate",
    "srx_pqc_mlkem768_decapsulate",
    "srx_pqc_mldsa65_keypair",
    "srx_pqc_mldsa65_sign",
    "srx_pqc_mldsa65_verify",
    "srx_pqc_xwing_combine",
    "srx_pqc_slab_create",
    "srx_pqc_slab_alloc",
    "srx_pqc_slab_ct_eq",
    "srx_pqc_slab_revoke_and_zeroize",
    "srx_pqc_slab_reap_task",
    "srx_pqc_slab_destroy",
    "srx_pqc_compsig_keypair",
    "srx_pqc_compsig_sign",
    "srx_pqc_compsig_verify",
    "srx_pqc_mcu_vault_init",
    "srx_pqc_mcu_vault_alloc",
    "srx_pqc_mcu_vault_ct_eq",
    "srx_pqc_mcu_vault_revoke_and_zeroize",
    "srx_pqc_mcu_vault_reap_task",
    "srx_pqc_mcu_vault_zeroize_all",
    "srx_pqc_slhdsa_shake_192s_verify",
];

fn print_usage() {
    println!(
        "Usage: cargo xtask pqc <check|test|kat|ct|deny|verify-archive|linked-e2e|cross-track|all>"
    );
    println!("  check           Run cargo check on excluded crates/srx-pqc-sys");
    println!("  test            Run cargo test on excluded crates/srx-pqc-sys");
    println!(
        "  kat             Run release G17.1 NIST ACVP KAT vectors and 10,000-round PQC stress suite"
    );
    println!(
        "  ct              Run release G17.2 constant-time Welch's t-test suite [--track-a|--track-b|--all]"
    );
    println!("  deny            Run cargo deny --config deny.toml on crates/srx-pqc-sys");
    println!(
        "  verify-archive  Build non-LTO staticlib (.a/.lib) and verify G17.3/G17.4 symbols, disassembly, and stripped text byte-identity"
    );
    println!(
        "  linked-e2e      Link non-LTO srx-pqc-sys archive via SRX_PQC_SYS_LIB_DIR and run live G17.5/X-Wing E2E suites"
    );
    println!(
        "  cross-track     Verify bit-for-bit ADR-0010 wire parity between Track A srx-pqc-sys and Track B shulni/crates/sn-sys"
    );
    println!(
        "  all             Run full Track A PQC gate (check, test, verify-archive, linked-e2e, kat, ct --track-a) [--skip-ct]"
    );
}

fn run_check(repo_root: &Path) -> Result<(), String> {
    run_cargo(repo_root, &["check", "--manifest-path", PQC_MANIFEST], None)?;
    run_cargo(
        repo_root,
        &[
            "check",
            "--manifest-path",
            PQC_MANIFEST,
            "--features",
            "rustls-provider",
        ],
        None,
    )
}

fn run_test(repo_root: &Path) -> Result<(), String> {
    run_cargo(repo_root, &["test", "--manifest-path", PQC_MANIFEST], None)?;
    run_cargo(
        repo_root,
        &[
            "test",
            "--manifest-path",
            PQC_MANIFEST,
            "--features",
            "rustls-provider",
        ],
        None,
    )
}

fn run_kat(repo_root: &Path) -> Result<(), String> {
    run_cargo(
        repo_root,
        &[
            "test",
            "--release",
            "--manifest-path",
            PQC_MANIFEST,
            "--test",
            "kat_g17_1",
            "--",
            "--include-ignored",
        ],
        None,
    )
}

fn parse_all_flags(args: &[String]) -> Result<bool, String> {
    match args {
        [] => Ok(false),
        [flag] if flag == "--skip-ct" => Ok(true),
        [other] => Err(format!(
            "Unknown pqc all flag '{other}'. Valid options: [--skip-ct]."
        )),
        _ => Err("Too many arguments for `pqc all`. Valid options: [--skip-ct].".to_owned()),
    }
}

fn run_all(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let skip_ct = parse_all_flags(args)?;
    run_check(repo_root)?;
    run_test(repo_root)?;
    verify_archive(repo_root)?;
    run_linked_e2e(repo_root)?;
    run_kat(repo_root)?;
    if skip_ct {
        println!(
            "OK: Track A PQC gate passed (check, test, verify-archive, linked-e2e, kat; ct skipped)."
        );
    } else {
        run_ct(repo_root, &["--track-a".to_owned()])?;
        println!(
            "OK: Track A PQC gate passed (check, test, verify-archive, linked-e2e, kat, ct --track-a)."
        );
    }
    Ok(())
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing pqc subcommand.".to_owned());
    };
    match sub {
        "check" => run_check(repo_root),
        "test" => run_test(repo_root),
        "kat" => run_kat(repo_root),
        "ct" => run_ct(repo_root, &args[1..]),
        "deny" => run_deny(repo_root),
        "verify-archive" => verify_archive(repo_root),
        "linked-e2e" => run_linked_e2e(repo_root),
        "cross-track" => run_cross_track(repo_root),
        "all" => run_all(repo_root, &args[1..]),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("Unknown pqc subcommand '{other}'."))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CtScope {
    Auto,
    TrackA,
    TrackB,
    All,
}

fn parse_ct_scope(args: &[String]) -> Result<CtScope, String> {
    match args {
        [] => Ok(CtScope::Auto),
        [flag] => match flag.as_str() {
            "--track-a" => Ok(CtScope::TrackA),
            "--track-b" => Ok(CtScope::TrackB),
            "--all" => Ok(CtScope::All),
            other => Err(format!(
                "Unknown pqc ct flag '{other}'. Valid options: [--track-a|--track-b|--all]."
            )),
        },
        _ => Err(
            "Too many arguments for `pqc ct`. Valid options: [--track-a|--track-b|--all]."
                .to_owned(),
        ),
    }
}

fn run_ct(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let scope = parse_ct_scope(args)?;
    let run_a = matches!(scope, CtScope::Auto | CtScope::TrackA | CtScope::All);
    let has_track_b = repo_root.join(SHULNI_CT_TEST_REL).is_file();
    let run_b = match scope {
        CtScope::TrackA => false,
        CtScope::Auto => has_track_b,
        CtScope::TrackB | CtScope::All => {
            if !has_track_b {
                return Err(format!(
                    "Missing Track B constant-time test '{SHULNI_CT_TEST_REL}'. Run `git submodule update --init shulni` and update shulni."
                ));
            }
            true
        }
    };

    if run_a {
        run_cargo(
            repo_root,
            &[
                "test",
                "--release",
                "--manifest-path",
                PQC_MANIFEST,
                "--features",
                "rustls-provider",
                "--test",
                "ct_g17_2",
                "--",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ],
            None,
        )?;
    }
    if run_b {
        run_cargo(
            repo_root,
            &[
                "test",
                "--release",
                "--manifest-path",
                SHULNI_WORKSPACE_MANIFEST,
                "-p",
                "sn-sys",
                "--test",
                "ct_g17_2",
                "--",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ],
            None,
        )?;
    }
    Ok(())
}

fn run_cargo(repo_root: &Path, args: &[&str], rustflags: Option<&str>) -> Result<(), String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root).args(args);
    if let Some(flags) = rustflags {
        cmd.env("RUSTFLAGS", flags);
    }
    let status = cmd
        .status()
        .map_err(|e| format!("Failed invoking cargo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("cargo {:?} exited with {status}.", args))
    }
}

fn run_deny(repo_root: &Path) -> Result<(), String> {
    let mut probe_cmd = Command::new("cargo");
    probe_cmd.args(["deny", "--version"]);
    let probe = run_cmd_bounded(
        &mut probe_cmd,
        PQC_PROBE_TIMEOUT,
        PQC_SMALL_OUTPUT_BYTES,
        PQC_SMALL_OUTPUT_BYTES,
    )
    .map_err(|e| format!("Failed probing cargo-deny: {e}"))?;
    if !probe.status.success() {
        return Err(
            "cargo-deny is not installed. Install it (`cargo install cargo-deny --locked`) and re-run `cargo xtask pqc deny`."
                .to_owned(),
        );
    }
    run_cargo(
        repo_root,
        &[
            "deny",
            "--config",
            "deny.toml",
            "--manifest-path",
            PQC_MANIFEST,
            "check",
            "licenses",
            "bans",
            "sources",
        ],
        None,
    )
}

fn run_probe_kv(repo_root: &Path, args: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root).args(args);
    let output = run_cmd_bounded(
        &mut cmd,
        PQC_CARGO_PROBE_TIMEOUT,
        PQC_KV_MAX_STDOUT_BYTES,
        PQC_MAX_STDERR_BYTES,
    )
    .map_err(|e| format!("Failed invoking cargo {args:?}: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "cargo {args:?} exited with {}.\n{stderr}",
            output.status
        ));
    }
    if output.stdout_truncated {
        return Err(format!(
            "cargo {args:?} probe stdout exceeded {PQC_KV_MAX_STDOUT_BYTES} bytes."
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| format!("Probe stdout was not valid UTF-8: {e}"))?;
    parse_probe_kv(&stdout)
}

fn parse_probe_kv(stdout: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((key, value)) = trimmed.split_once('=') else {
            return Err(format!("Malformed probe output line: '{trimmed}'."));
        };
        if key.is_empty() || value.is_empty() {
            return Err(format!("Empty key or value in probe line: '{trimmed}'."));
        }
        map.insert(key.to_owned(), value.to_owned());
    }
    Ok(map)
}

fn verify_cross_track_parity(
    track_a: &BTreeMap<String, String>,
    track_b: &BTreeMap<String, String>,
) -> Result<(), String> {
    for key in CROSS_TRACK_PARITY_KEYS {
        let val_a = track_a
            .get(key)
            .ok_or_else(|| format!("Track A probe output missing key '{key}'."))?;
        let val_b = track_b
            .get(key)
            .ok_or_else(|| format!("Track B probe output missing key '{key}'."))?;
        if val_a != val_b {
            return Err(format!(
                "Cross-track PQC parity mismatch for '{key}': track_a={val_a}, track_b={val_b}."
            ));
        }
    }
    if track_a.get("slhdsa_192s_verify_ok").map(String::as_str) != Some("1") {
        return Err("SLH-DSA-SHAKE-192s oracle verification did not succeed.".to_owned());
    }
    if track_a.get("slhdsa_192s_tamper_reject").map(String::as_str) != Some("1") {
        return Err("SLH-DSA-SHAKE-192s tampered signature was not rejected.".to_owned());
    }
    Ok(())
}

fn require_kv<'a>(
    map: &'a BTreeMap<String, String>,
    key: &str,
    label: &str,
) -> Result<&'a str, String> {
    map.get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("{label} probe output missing key '{key}'."))
}

fn run_cross_track(repo_root: &Path) -> Result<(), String> {
    if !repo_root.join(SHULNI_PROBE_REL).is_file() {
        return Err(format!(
            "Missing Track B probe '{SHULNI_PROBE_REL}'. Run `git submodule update --init shulni` and update shulni."
        ));
    }

    let track_a = run_probe_kv(
        repo_root,
        &[
            "run",
            "--quiet",
            "--release",
            "--manifest-path",
            PQC_MANIFEST,
            "--features",
            "rustls-provider",
            "--example",
            "pqc_wire_probe",
            "--",
            "vectors",
        ],
    )?;
    let track_b = run_probe_kv(
        repo_root,
        &[
            "run",
            "--quiet",
            "--release",
            "--manifest-path",
            SHULNI_WORKSPACE_MANIFEST,
            "-p",
            "sn-sys",
            "--example",
            "pqc_wire_probe",
            "--",
            "vectors",
        ],
    )?;
    verify_cross_track_parity(&track_a, &track_b)?;

    // Live cross-track RFC 10024 X25519MLKEM768 handshake: Track B client -> Track A server -> Track B decap.
    let client_share = require_kv(&track_b, "x25519_mlkem768_client_share", "Track B")?;
    let encap_out = run_probe_kv(
        repo_root,
        &[
            "run",
            "--quiet",
            "--release",
            "--manifest-path",
            PQC_MANIFEST,
            "--features",
            "rustls-provider",
            "--example",
            "pqc_wire_probe",
            "--",
            "encap-x25519mlkem768",
            client_share,
        ],
    )?;
    let server_share = require_kv(&encap_out, "x25519_mlkem768_server_share", "Track A encap")?;
    let server_ss = require_kv(&encap_out, "x25519_mlkem768_server_ss", "Track A encap")?;
    let decap_out = run_probe_kv(
        repo_root,
        &[
            "run",
            "--quiet",
            "--release",
            "--manifest-path",
            SHULNI_WORKSPACE_MANIFEST,
            "-p",
            "sn-sys",
            "--example",
            "pqc_wire_probe",
            "--",
            "decap-x25519mlkem768",
            server_share,
        ],
    )?;
    let client_ss = require_kv(&decap_out, "x25519_mlkem768_client_ss", "Track B decap")?;
    if server_ss.len() != 128 || server_ss.bytes().all(|b| b == b'0') || server_ss != client_ss {
        return Err(format!(
            "Live cross-track X25519MLKEM768 shared secret mismatch (len={}, server_ss={server_ss}, client_ss={client_ss}).",
            server_ss.len()
        ));
    }

    // Live bidirectional COMPSIG verification (Track A -> Track B and Track B -> Track A).
    let a_vk = require_kv(&track_a, "compsig_vk_hex", "Track A")?;
    let a_sig = require_kv(&track_a, "compsig_sig_hex", "Track A")?;
    let b_verify_a = run_probe_kv(
        repo_root,
        &[
            "run",
            "--quiet",
            "--release",
            "--manifest-path",
            SHULNI_WORKSPACE_MANIFEST,
            "-p",
            "sn-sys",
            "--example",
            "pqc_wire_probe",
            "--",
            "verify-compsig",
            a_vk,
            a_sig,
        ],
    )?;
    if b_verify_a.get("compsig_cross_verify").map(String::as_str) != Some("1") {
        return Err("Track B failed verifying Track A COMPSIG signature.".to_owned());
    }

    let b_vk = require_kv(&track_b, "compsig_vk_hex", "Track B")?;
    let b_sig = require_kv(&track_b, "compsig_sig_hex", "Track B")?;
    let a_verify_b = run_probe_kv(
        repo_root,
        &[
            "run",
            "--quiet",
            "--release",
            "--manifest-path",
            PQC_MANIFEST,
            "--features",
            "rustls-provider",
            "--example",
            "pqc_wire_probe",
            "--",
            "verify-compsig",
            b_vk,
            b_sig,
        ],
    )?;
    if a_verify_b.get("compsig_cross_verify").map(String::as_str) != Some("1") {
        return Err("Track A failed verifying Track B COMPSIG signature.".to_owned());
    }

    println!(
        "OK: ADR-0010 cross-track PQC wire parity verified across 6 suites (ML-KEM-768, ML-DSA-65, X-Wing, COMPSIG, live X25519MLKEM768 handshake, SLH-DSA-SHAKE-192s)."
    );
    Ok(())
}

fn run_linked_cargo_test(
    repo_root: &Path,
    lib_dir: &Path,
    target_dir: &Path,
    label: &str,
    args: &[&str],
) -> Result<(String, String), String> {
    run_linked_cargo_test_with_env(repo_root, lib_dir, target_dir, label, args, &[])
}

fn run_linked_cargo_test_with_env(
    repo_root: &Path,
    lib_dir: &Path,
    target_dir: &Path,
    label: &str,
    args: &[&str],
    extra_env: &[(&str, &std::ffi::OsStr)],
) -> Result<(String, String), String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root)
        .env("SRX_PQC_SYS_LIB_DIR", lib_dir)
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env("CARGO_INCREMENTAL", "0");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.arg("test")
        .arg("--target-dir")
        .arg(target_dir)
        .args(args);
    let output = run_cmd_bounded(
        &mut cmd,
        PQC_CARGO_PROBE_TIMEOUT,
        PQC_KV_MAX_STDOUT_BYTES,
        PQC_KV_MAX_STDOUT_BYTES,
    )
    .map_err(|e| format!("Failed invoking linked test suite '{label}': {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(format!(
            "Linked test suite '{label}' exited with {}.\nstdout:\n{}\nstderr:\n{}",
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok((stdout, stderr))
}

#[cfg(unix)]
fn ensure_srxd_for_linked_e2e(repo_root: &Path, target_dir: &Path) -> Result<PathBuf, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root)
        .env("CARGO_PROFILE_DEV_DEBUG", "0")
        .env("CARGO_INCREMENTAL", "0")
        .arg("build")
        .arg("--target-dir")
        .arg(target_dir)
        .args(["-p", "srxd", "--no-default-features", "--bin", "srxd"]);
    let output = run_cmd_bounded(
        &mut cmd,
        PQC_CARGO_PROBE_TIMEOUT,
        PQC_KV_MAX_STDOUT_BYTES,
        PQC_KV_MAX_STDOUT_BYTES,
    )
    .map_err(|e| format!("Failed building srxd for linked E2E: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Failed building srxd for linked E2E ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    let srxd_bin = target_dir.join("debug/srxd");
    if !srxd_bin.is_file() {
        return Err(format!(
            "Expected built srxd binary at '{}'.",
            srxd_bin.display()
        ));
    }
    Ok(srxd_bin)
}

fn verify_linked_e2e_output(
    label: &str,
    stdout: &str,
    stderr: &str,
    required_markers: &[&str],
    forbidden_markers: &[&str],
) -> Result<(), String> {
    for marker in required_markers {
        if !stdout.contains(marker) {
            return Err(format!(
                "Linked test suite '{label}' missing required marker '{marker}'."
            ));
        }
    }
    for marker in forbidden_markers {
        if stdout.contains(marker) || stderr.contains(marker) {
            return Err(format!(
                "Linked test suite '{label}' emitted forbidden skip/fallback marker '{marker}'."
            ));
        }
    }
    Ok(())
}

/// Builds the excluded non-LTO `srx-pqc-sys` static archive and returns `(lib_dir, archive_path)`.
pub(crate) fn ensure_non_lto_archive(repo_root: &Path) -> Result<(PathBuf, PathBuf), String> {
    run_cargo(
        repo_root,
        &["build", "--release", "--manifest-path", PQC_MANIFEST],
        Some("-C lto=no -C embed-bitcode=no"),
    )?;
    let archive_name = if cfg!(windows) {
        "srx_pqc_sys.lib"
    } else {
        "libsrx_pqc_sys.a"
    };
    let lib_dir = repo_root.join("crates/srx-pqc-sys/target/release");
    let archive_path = lib_dir.join(archive_name);
    if !archive_path.is_file() {
        return Err(format!(
            "Expected non-LTO static archive at '{}'.",
            archive_path.display()
        ));
    }
    Ok((lib_dir, archive_path))
}

fn run_linked_e2e(repo_root: &Path) -> Result<(), String> {
    let (lib_dir, _archive_path) = ensure_non_lto_archive(repo_root)?;
    let target_dir = repo_root.join("target/pqc-linked");

    let (sandbox_out, sandbox_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx-sandbox-sys live FFI seam",
        &[
            "-p",
            "srx-sandbox-sys",
            "--features",
            "pqc-compsig",
            "--lib",
            "pqc::tests",
            "--",
            "--nocapture",
        ],
    )?;
    verify_linked_e2e_output(
        "srx-sandbox-sys live FFI seam",
        &sandbox_out,
        &sandbox_err,
        &[
            "live_archive_compsig_roundtrip_and_tamper_rejection ... ok",
            "live_archive_mlkem768_and_xwing_combine_roundtrip ... ok",
            "live_archive_mldsa65_and_slhdsa_verify_roundtrip ... ok",
        ],
        &[],
    )?;

    let (collab_out, collab_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx-collab hybrid X-Wing DTN mailbox",
        &[
            "-p",
            "srx-collab",
            "--features",
            "proximity-ble",
            "--test",
            "proximity_dtn",
            "xwing_hybrid_proximity_mailbox_roundtrip_or_fail_closed",
            "--",
            "--exact",
            "--nocapture",
        ],
    )?;
    verify_linked_e2e_output(
        "srx-collab hybrid X-Wing DTN mailbox",
        &collab_out,
        &collab_err,
        &["xwing_hybrid_proximity_mailbox_roundtrip_or_fail_closed ... ok"],
        &["expected fail-closed srx-pqc-sys error"],
    )?;

    let (cli_out, cli_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx airgap_cli live G17.5 suite",
        &["-p", "srx", "--test", "airgap_cli", "--", "--nocapture"],
    )?;
    verify_linked_e2e_output(
        "srx airgap_cli live G17.5 suite",
        &cli_out,
        &cli_err,
        &[
            "bundle_live_g17_5_export_inspect_import_promote_and_tamper_rejection ... ok",
            "bundle_export_live_g17_5_tainted_single_use_receipt_and_replay_rejection ... ok",
        ],
        &["skipping live G17.5"],
    )?;

    let (verify_out, verify_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx-verify hybrid release manifest live PQC suite",
        &[
            "-p",
            "srx-verify",
            "--features",
            "pqc-archive",
            "--test",
            "pqc",
            "live_archive_hybrid_release_manifest_end_to_end",
            "--",
            "--exact",
            "--nocapture",
        ],
    )?;
    verify_linked_e2e_output(
        "srx-verify hybrid release manifest live PQC suite",
        &verify_out,
        &verify_err,
        &["live_archive_hybrid_release_manifest_end_to_end ... ok"],
        &["skipping live"],
    )?;

    let (tls_out, tls_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx-sandbox live X25519MLKEM768 TLS 1.3 suite",
        &[
            "-p",
            "srx-sandbox",
            "--features",
            "pqc-tls,oci-fetch",
            "--test",
            "pqc_tls",
            "--",
            "--nocapture",
        ],
    )?;
    verify_linked_e2e_output(
        "srx-sandbox live X25519MLKEM768 TLS 1.3 suite",
        &tls_out,
        &tls_err,
        &[
            "live_archive_x25519mlkem768_tls13_handshake_and_downgrade_rejection ... ok",
            "live_scoped_reverse_proxy_negotiates_x25519mlkem768_and_rejects_tls12_upstream ... ok",
            "live_hub_download_negotiates_x25519mlkem768_and_fails_closed_when_unlinked ... ok",
            "live_oci_pull_negotiates_x25519mlkem768_and_fails_closed_when_unlinked ... ok",
        ],
        &["skipping live"],
    )?;

    run_pqc_release_attest_smoke(repo_root)?;

    let (id_collab_out, id_collab_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx-collab live X-Wing v2 identity envelope suite",
        &[
            "-p",
            "srx-collab",
            "--features",
            "identity-pqc",
            "--test",
            "identity_v040_federation",
            "xwing_v2_envelope_roundtrip_or_fail_closed_without_archive",
            "--",
            "--exact",
            "--nocapture",
        ],
    )?;
    verify_linked_e2e_output(
        "srx-collab live X-Wing v2 identity envelope suite",
        &id_collab_out,
        &id_collab_err,
        &["xwing_v2_envelope_roundtrip_or_fail_closed_without_archive ... ok"],
        &["skipping live"],
    )?;

    let (id_cli_out, id_cli_err) = run_linked_cargo_test(
        repo_root,
        &lib_dir,
        &target_dir,
        "srx live X-Wing v2 identity CLI suite",
        &[
            "-p",
            "srx",
            "--features",
            "identity-pqc",
            "--test",
            "identity_cli",
            "identity_cli_v040_pqc_rotate_and_sync_fail_closed_or_roundtrip",
            "--",
            "--exact",
            "--nocapture",
        ],
    )?;
    verify_linked_e2e_output(
        "srx live X-Wing v2 identity CLI suite",
        &id_cli_out,
        &id_cli_err,
        &["identity_cli_v040_pqc_rotate_and_sync_fail_closed_or_roundtrip ... ok"],
        &["skipping live"],
    )?;

    #[cfg(unix)]
    {
        let srxd_bin = ensure_srxd_for_linked_e2e(repo_root, &target_dir)?;
        let (relay_out, relay_err) = run_linked_cargo_test_with_env(
            repo_root,
            &lib_dir,
            &target_dir,
            "srx-collab two-host srxd X-Wing v2 live relay suite",
            &[
                "-p",
                "srx-collab",
                "--features",
                "identity-pqc",
                "--test",
                "identity_live_relay_e2e",
                "unix_live_relay_sync_tests::live_two_host_xwing_v2_blind_mailbox_sync_and_downgrade_rejection",
                "--",
                "--exact",
                "--nocapture",
            ],
            &[("SRX_TEST_SRXD_BIN", srxd_bin.as_os_str())],
        )?;
        verify_linked_e2e_output(
            "srx-collab two-host srxd X-Wing v2 live relay suite",
            &relay_out,
            &relay_err,
            &[
                "unix_live_relay_sync_tests::live_two_host_xwing_v2_blind_mailbox_sync_and_downgrade_rejection ... ok",
            ],
            &["skipping live"],
        )?;
    }

    println!(
        "OK: ADR-0010/ADR-0017 live-linked srx-pqc-sys E2E verified (srx-sandbox-sys FFI seam, srx-collab X-Wing DTN mailbox, srx airgap_cli G17.5 suite, srx-verify hybrid release manifest, srx-sandbox X25519MLKEM768 TLS 1.3, xtask release attest --pqc smoke, srx-collab X-Wing v2 identity, srx identity_cli --pqc, two-host srxd X-Wing v2 relay)."
    );
    Ok(())
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tamper_mldsa65_sig_b64(manifest_json: &str) -> Result<String, String> {
    let key = "\"mldsa65_sig_b64\":";
    let Some(key_idx) = manifest_json.find(key) else {
        return Err("manifest missing mldsa65_sig_b64 field".to_owned());
    };
    let after_key = key_idx + key.len();
    let rest = &manifest_json[after_key..];
    let ws_len = rest.len() - rest.trim_start().len();
    let quote_idx = after_key + ws_len;
    if !manifest_json[quote_idx..].starts_with('"') {
        return Err("mldsa65_sig_b64 value must start with quote".to_owned());
    }
    let val_start = quote_idx + 1;
    let Some(first_ch) = manifest_json[val_start..].chars().next() else {
        return Err("mldsa65_sig_b64 value is truncated".to_owned());
    };
    if first_ch == '"' {
        return Err("mldsa65_sig_b64 value is empty".to_owned());
    }
    let replacement = if first_ch == 'A' { 'B' } else { 'A' };
    let mut out = String::with_capacity(manifest_json.len());
    out.push_str(&manifest_json[..val_start]);
    out.push(replacement);
    out.push_str(&manifest_json[val_start + first_ch.len_utf8()..]);
    Ok(out)
}

fn run_pqc_release_attest_smoke(repo_root: &Path) -> Result<(), String> {
    let version = "0.0.1";
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System clock error during PQC attest smoke: {e}"))?
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!(
        "srx-pqc-attest-smoke-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating {}: {e}", tmp_dir.display()))?;
    let _guard = TempDirGuard(tmp_dir.clone());

    let artifact_name = "sharbh-v0.0.1-smoke.bin";
    let artifact_path = tmp_dir.join(artifact_name);
    std::fs::write(&artifact_path, b"sharbh-pqc-release-smoke-v1")
        .map_err(|e| format!("Failed writing smoke artifact: {e}"))?;
    let artifact_sha =
        sha256_file(&artifact_path).map_err(|e| format!("Failed hashing smoke artifact: {e}"))?;
    std::fs::write(
        tmp_dir.join("SHA256SUMS"),
        format!("{artifact_sha}  {artifact_name}\n"),
    )
    .map_err(|e| format!("Failed writing smoke SHA256SUMS: {e}"))?;

    let manifest_path = crate::attest::emit_pqc_release_manifest_in_dir(
        repo_root, &tmp_dir, version, None, None, true,
    )?;
    let signer_path = tmp_dir.join(format!("sharbh-v{version}.pqc.signer-key.json"));
    let trust_path = tmp_dir.join(format!("sharbh-v{version}.pqc.trust-root.json"));
    for (label, path) in [
        ("manifest", &manifest_path),
        ("signer key", &signer_path),
        ("trust root", &trust_path),
    ] {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("Missing emitted smoke {label} {}: {e}", path.display()))?;
        if meta.len() == 0 {
            return Err(format!(
                "Emitted smoke {label} is empty: {}",
                path.display()
            ));
        }
    }

    let replay_db = tmp_dir.join("replay.db");
    crate::attest::verify_pqc_release_manifest_in_dir(
        repo_root,
        &tmp_dir,
        version,
        Some(&replay_db),
    )?;

    match crate::attest::verify_pqc_release_manifest_in_dir(
        repo_root,
        &tmp_dir,
        version,
        Some(&replay_db),
    ) {
        Ok(()) => {
            return Err(
                "PQC release attest smoke expected replay rejection on second verify.".to_owned(),
            );
        }
        Err(msg) if msg.to_ascii_lowercase().contains("replay") => {}
        Err(msg) => {
            return Err(format!(
                "PQC release attest smoke expected replay error on second verify, got: {msg}"
            ));
        }
    }

    let raw_manifest = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed reading emitted smoke manifest: {e}"))?;
    let tampered = tamper_mldsa65_sig_b64(&raw_manifest)?;
    std::fs::write(&manifest_path, tampered)
        .map_err(|e| format!("Failed writing tampered smoke manifest: {e}"))?;
    let replay_db_tamper = tmp_dir.join("replay-tamper.db");
    if crate::attest::verify_pqc_release_manifest_in_dir(
        repo_root,
        &tmp_dir,
        version,
        Some(&replay_db_tamper),
    )
    .is_ok()
    {
        return Err(
            "PQC release attest smoke expected tampered ML-DSA-65 manifest rejection.".to_owned(),
        );
    }

    Ok(())
}

fn verify_archive(repo_root: &Path) -> Result<(), String> {
    let (_lib_dir, archive_path) = ensure_non_lto_archive(repo_root)?;

    let sym_output = dump_archive_symbols(&archive_path)?;
    verify_required_symbols(&sym_output)?;
    verify_forbidden_symbols(&sym_output)?;
    let digest = sha256_file(&archive_path)
        .map_err(|e| format!("Failed hashing '{}': {e}", archive_path.display()))?;
    println!(
        "OK: G17.3 verified non-LTO archive {} (symbols={} sha256={digest}).",
        archive_path.display(),
        REQUIRED_SYMBOLS.len()
    );
    #[cfg(unix)]
    verify_linked_c_harness(repo_root, &archive_path)?;
    Ok(())
}

#[cfg(unix)]
fn verify_linked_c_harness(repo_root: &Path, archive_path: &Path) -> Result<(), String> {
    use std::fs;
    let cc = ["clang", "cc"]
        .into_iter()
        .find(|bin| {
            let mut cmd = Command::new(bin);
            cmd.arg("--version");
            run_cmd_bounded(
                &mut cmd,
                PQC_PROBE_TIMEOUT,
                PQC_SMALL_OUTPUT_BYTES,
                PQC_SMALL_OUTPUT_BYTES,
            )
            .is_ok_and(|o| o.status.success())
        })
        .ok_or_else(|| "No host ISO C11 compiler (clang or cc) found on PATH.".to_owned())?;

    let tmp_dir = repo_root.join("target/pqc-harness-tmp");
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir)
        .map_err(|e| format!("Failed creating '{}': {e}", tmp_dir.display()))?;

    let result = (|| -> Result<(), String> {
        let bin_path = tmp_dir.join("c_abi_harness");
        let abi_dir = repo_root.join("crates/srx-pqc-sys/abi");
        let harness_c = repo_root.join("crates/srx-pqc-sys/tests/c_abi_harness.c");
        let mut link_cmd = Command::new(cc);
        link_cmd
            .args([
                "-O2",
                "-std=c11",
                "-pedantic-errors",
                "-Werror",
                "-ffp-contract=off",
                "-I",
            ])
            .arg(&abi_dir)
            .arg(&harness_c)
            .arg(archive_path)
            .args(["-lpthread", "-lm", "-o"])
            .arg(&bin_path);
        let link_out = run_cmd_bounded(
            &mut link_cmd,
            PQC_HARNESS_TIMEOUT,
            PQC_MAX_STDERR_BYTES,
            PQC_MAX_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed spawning {cc}: {e}"))?;
        if !link_out.status.success() {
            return Err(format!(
                "{cc} failed linking c_abi_harness ({}): {}",
                link_out.status,
                String::from_utf8_lossy(&link_out.stderr).trim()
            ));
        }

        let mut run_cmd = Command::new(&bin_path);
        let run_out = run_cmd_bounded(
            &mut run_cmd,
            PQC_HARNESS_TIMEOUT,
            PQC_MAX_STDERR_BYTES,
            PQC_MAX_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed running c_abi_harness: {e}"))?;
        if !run_out.status.success() {
            return Err(format!(
                "c_abi_harness exited with {}: {}",
                run_out.status,
                String::from_utf8_lossy(&run_out.stderr).trim()
            ));
        }

        let exe_syms = dump_archive_symbols(&bin_path)?;
        verify_required_symbols(&exe_syms)?;

        let disasm = dump_disassembly(&bin_path)?;
        verify_prestrip_disassembly(&disasm)?;

        let stripped_path = tmp_dir.join("c_abi_harness.stripped");
        fs::copy(&bin_path, &stripped_path)
            .map_err(|e| format!("Failed copying c_abi_harness for strip: {e}"))?;
        strip_binary(&stripped_path)?;

        let mut stripped_cmd = Command::new(&stripped_path);
        let stripped_out = run_cmd_bounded(
            &mut stripped_cmd,
            PQC_HARNESS_TIMEOUT,
            PQC_MAX_STDERR_BYTES,
            PQC_MAX_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed running stripped c_abi_harness: {e}"))?;
        if !stripped_out.status.success() {
            return Err(format!(
                "stripped c_abi_harness exited with {}: {}",
                stripped_out.status,
                String::from_utf8_lossy(&stripped_out.stderr).trim()
            ));
        }

        let pre_text = extract_text_section_bytes(&bin_path)?;
        let post_text = extract_text_section_bytes(&stripped_path)?;
        if pre_text.is_empty() {
            return Err("G17.3 pre-strip executable text section is empty.".to_owned());
        }
        let pre_hash = sha256_hex(&pre_text);
        let post_hash = sha256_hex(&post_text);
        if pre_text != post_text {
            return Err(format!(
                "G17.3 executable text section mismatch after strip: pre={} B ({pre_hash}), stripped={} B ({post_hash}).",
                pre_text.len(),
                post_text.len()
            ));
        }
        println!(
            "OK: G17.3 linked C11 harness verified (pre-strip disassembly, non-inlined PQC calls, volatile zeroize, stripped text byte-identity: bytes={}, sha256={pre_hash}).",
            pre_text.len()
        );
        Ok(())
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    result
}

#[cfg(unix)]
struct StreamingCmdOutput<T> {
    status: ExitStatus,
    parsed: Result<T, String>,
}

#[cfg(unix)]
fn run_cmd_streaming_stdout<T, F>(
    cmd: &mut Command,
    timeout: Duration,
    max_stderr: usize,
    parse_stdout: F,
) -> Result<StreamingCmdOutput<T>, String>
where
    T: Send + 'static,
    F: FnOnce(BufReader<ChildStdout>) -> Result<T, String> + Send + 'static,
{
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

    let stdout_handle = std::thread::spawn(move || parse_stdout(BufReader::new(stdout_pipe)));
    let stderr_handle = std::thread::spawn(move || {
        let mut reader = stderr_pipe;
        let cap = u64::try_from(max_stderr)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut buf = Vec::new();
        let _ = reader.by_ref().take(cap).read_to_end(&mut buf);
        if buf.len() > max_stderr {
            buf.truncate(max_stderr);
            let _ = std::io::copy(&mut reader, &mut std::io::sink());
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(PQC_STREAM_POLL_INTERVAL);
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

    let parsed = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let _stderr = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    Ok(StreamingCmdOutput { status, parsed })
}

#[cfg(any(unix, test))]
fn push_kept_line(kept: &mut String, line: &str, max_kept_bytes: usize) -> Result<(), String> {
    let needed = kept.len().saturating_add(line.len()).saturating_add(1);
    if needed > max_kept_bytes {
        return Err(format!(
            "filtered disassembly exceeded {max_kept_bytes} bytes."
        ));
    }
    kept.push_str(line);
    kept.push('\n');
    Ok(())
}

#[cfg(any(unix, test))]
fn header_matches_target(trimmed: &str, targets: &[&str]) -> bool {
    targets.iter().any(|name| {
        trimmed.ends_with(&format!("<{name}>:")) || trimmed.ends_with(&format!("<_{name}>:"))
    })
}

#[cfg(any(unix, test))]
fn filter_target_disasm_reader<R: BufRead>(
    reader: R,
    targets: &[&str],
    max_stream_bytes: usize,
    max_kept_bytes: usize,
) -> Result<String, String> {
    let limit = u64::try_from(max_stream_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = reader.take(limit);
    let mut buf = Vec::new();
    let mut total_bytes = 0usize;
    let mut collecting = false;
    let mut kept = String::new();

    loop {
        buf.clear();
        let n = limited
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("disassembly stream read failed: {e}"))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > max_stream_bytes {
            return Err(format!(
                "disassembly output exceeded {max_stream_bytes} bytes."
            ));
        }
        let line_cow = String::from_utf8_lossy(&buf);
        let line = line_cow.trim_end_matches(['\r', '\n']);
        let trimmed = line.trim();
        if is_symbol_header(trimmed)
            || trimmed.starts_with("Disassembly of section")
            || trimmed.starts_with("(__")
        {
            if header_matches_target(trimmed, targets) {
                collecting = true;
                push_kept_line(&mut kept, line, max_kept_bytes)?;
            } else if collecting {
                push_kept_line(
                    &mut kept,
                    "0000000000000000 <_srx_pqc_end>:",
                    max_kept_bytes,
                )?;
                collecting = false;
            }
        } else if collecting && !trimmed.is_empty() {
            push_kept_line(&mut kept, line, max_kept_bytes)?;
        }
    }
    Ok(kept)
}

#[cfg(unix)]
fn dump_disassembly(bin_path: &Path) -> Result<String, String> {
    for tool in ["llvm-objdump", "objdump"] {
        let mut cmd = Command::new(tool);
        cmd.args(["-d"]).arg(bin_path);
        let Ok(out) =
            run_cmd_streaming_stdout(&mut cmd, PQC_DISASM_TIMEOUT, PQC_MAX_STDERR_BYTES, |r| {
                filter_target_disasm_reader(
                    r,
                    &PQC_DISASM_TARGET_FUNCTIONS,
                    PQC_DISASM_MAX_STREAM_BYTES,
                    PQC_FILTERED_DISASM_MAX_BYTES,
                )
            })
        else {
            continue;
        };
        if out.status.success() {
            return out.parsed.map_err(|e| format!("{tool} {e}"));
        }
    }
    Err("No disassembly tool (llvm-objdump, objdump) succeeded on harness binary.".to_owned())
}

#[cfg(unix)]
fn strip_binary(bin_path: &Path) -> Result<(), String> {
    for tool in ["strip", "llvm-strip"] {
        let mut cmd = Command::new(tool);
        cmd.arg(bin_path);
        let Ok(out) = run_cmd_bounded(
            &mut cmd,
            PQC_PROBE_TIMEOUT,
            PQC_SMALL_OUTPUT_BYTES,
            PQC_SMALL_OUTPUT_BYTES,
        ) else {
            continue;
        };
        if out.status.success() {
            return Ok(());
        }
    }
    Err("No strip tool (strip, llvm-strip) succeeded on harness binary.".to_owned())
}

#[cfg(unix)]
fn extract_text_section_bytes(bin_path: &Path) -> Result<Vec<u8>, String> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("otool");
        cmd.args(["-s", "__TEXT", "__text"]).arg(bin_path);
        let out =
            run_cmd_streaming_stdout(&mut cmd, PQC_DISASM_TIMEOUT, PQC_MAX_STDERR_BYTES, |r| {
                parse_otool_section_hex_reader(
                    r,
                    PQC_SECTION_DUMP_MAX_STREAM_BYTES,
                    PQC_TEXT_SECTION_MAX_BYTES,
                )
            })
            .map_err(|e| format!("Failed invoking otool: {e}"))?;
        if !out.status.success() {
            return Err(format!("otool exited with {}.", out.status));
        }
        out.parsed.map_err(|e| format!("otool {e}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        for tool in ["objdump", "llvm-objdump"] {
            let mut cmd = Command::new(tool);
            cmd.args(["-s", "-j", ".text"]).arg(bin_path);
            let Ok(out) =
                run_cmd_streaming_stdout(&mut cmd, PQC_DISASM_TIMEOUT, PQC_MAX_STDERR_BYTES, |r| {
                    parse_objdump_section_hex_reader(
                        r,
                        PQC_SECTION_DUMP_MAX_STREAM_BYTES,
                        PQC_TEXT_SECTION_MAX_BYTES,
                    )
                })
            else {
                continue;
            };
            if out.status.success() {
                return out.parsed.map_err(|e| format!("{tool} {e}"));
            }
        }
        Err("No section dump tool (objdump, llvm-objdump) succeeded on harness binary.".to_owned())
    }
}

#[cfg(any(unix, test))]
fn is_symbol_header(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.ends_with(">:") && trimmed.contains('<')
}

#[cfg(any(unix, test))]
fn extract_function_disasm<'a>(disasm: &'a str, name: &str) -> Result<Vec<&'a str>, String> {
    let target = format!("<{name}>:");
    let target_prefixed = format!("<_{name}>:");
    let mut collecting = false;
    let mut lines = Vec::new();
    for line in disasm.lines() {
        let trimmed = line.trim();
        if !collecting {
            if trimmed.ends_with(&target) || trimmed.ends_with(&target_prefixed) {
                collecting = true;
            }
            continue;
        }
        if is_symbol_header(trimmed)
            || trimmed.starts_with("Disassembly of section")
            || trimmed.starts_with("(__")
        {
            break;
        }
        if !trimmed.is_empty() {
            lines.push(line);
        }
    }
    if lines.is_empty() {
        return Err(format!(
            "G17.3 pre-strip disassembly missing function '{name}'."
        ));
    }
    Ok(lines)
}

#[cfg(any(unix, test))]
fn extract_insn_mnemonic(line: &str) -> Option<&str> {
    let after_colon = line.split_once(':')?.1;
    let mut tab_parts = after_colon
        .split('\t')
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let first = tab_parts.next()?;
    let candidate = if first
        .split_whitespace()
        .all(|tok| !tok.is_empty() && tok.chars().all(|c| c.is_ascii_hexdigit()))
    {
        tab_parts.next()?
    } else {
        first
    };
    candidate.split_whitespace().next()
}

#[cfg(any(unix, test))]
fn line_calls_symbol(line: &str, sym: &str) -> bool {
    let Some(mnemonic) = extract_insn_mnemonic(line) else {
        return false;
    };
    let is_call = matches!(mnemonic, "bl" | "b" | "call" | "callq" | "jmp" | "jmpq");
    if !is_call {
        return false;
    }
    let prefixed = format!("_{sym}");
    line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == sym || tok == prefixed)
}

#[cfg(any(unix, test))]
fn is_store_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "strb"
            | "str"
            | "stp"
            | "stur"
            | "movb"
            | "mov"
            | "movl"
            | "movq"
            | "stosb"
            | "stos"
            | "sb"
            | "sw"
            | "sd"
    )
}

#[cfg(any(unix, test))]
fn verify_prestrip_disassembly(disasm: &str) -> Result<(), String> {
    let main_lines = extract_function_disasm(disasm, "main")?;
    for sym in REQUIRED_SYMBOLS {
        if !main_lines.iter().any(|line| line_calls_symbol(line, sym)) {
            return Err(format!(
                "G17.3 pre-strip disassembly of 'main' missing call/branch to '{sym}'."
            ));
        }
    }

    let zeroize_lines = extract_function_disasm(disasm, "srx_pqc_zeroize")?;
    let insn_mnemonics: Vec<&str> = zeroize_lines
        .iter()
        .filter_map(|line| extract_insn_mnemonic(line))
        .collect();
    if insn_mnemonics.len() < 2 {
        return Err(format!(
            "G17.3 'srx_pqc_zeroize' contains only {} instruction(s); expected a store loop.",
            insn_mnemonics.len()
        ));
    }
    if !insn_mnemonics.iter().any(|m| is_store_mnemonic(m)) {
        return Err(
            "G17.3 'srx_pqc_zeroize' disassembly missing memory-store instruction.".to_owned(),
        );
    }
    Ok(())
}

#[cfg(any(unix, test))]
fn decode_hex_token(tok: &str, out: &mut Vec<u8>) -> Result<(), String> {
    if tok.is_empty() || !tok.len().is_multiple_of(2) || !tok.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!("Invalid hex token '{tok}' in section dump."));
    }
    let bytes = tok.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2])
            .map_err(|e| format!("Invalid UTF-8 in hex token: {e}"))?;
        let val = u8::from_str_radix(pair, 16)
            .map_err(|e| format!("Failed parsing hex byte '{pair}': {e}"))?;
        out.push(val);
        i += 2;
    }
    Ok(())
}

#[cfg(any(unix, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum SectionParseState {
    BeforeSection,
    InSection,
    Done,
}

#[cfg(any(target_os = "macos", test))]
fn parse_otool_section_hex_reader<R: BufRead>(
    reader: R,
    max_stream_bytes: usize,
    max_section_bytes: usize,
) -> Result<Vec<u8>, String> {
    let limit = u64::try_from(max_stream_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = reader.take(limit);
    let mut buf = Vec::new();
    let mut total_bytes = 0usize;
    let mut state = SectionParseState::BeforeSection;
    let mut bytes = Vec::new();

    loop {
        buf.clear();
        let n = limited
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("section dump stream read failed: {e}"))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > max_stream_bytes {
            return Err(format!("section dump exceeded {max_stream_bytes} bytes."));
        }
        if state == SectionParseState::Done {
            continue;
        }
        let line_cow = String::from_utf8_lossy(&buf);
        let trimmed = line_cow.trim();
        if state == SectionParseState::BeforeSection {
            if trimmed.contains("(__TEXT,__text) section") {
                state = SectionParseState::InSection;
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Contents of") || trimmed.ends_with("section") {
            state = SectionParseState::Done;
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let _addr = parts.next();
        for tok in parts {
            decode_hex_token(tok, &mut bytes)?;
            if bytes.len() > max_section_bytes {
                return Err(format!(
                    "(__TEXT,__text) section exceeded {max_section_bytes} bytes."
                ));
            }
        }
    }
    if bytes.is_empty() {
        return Err("Failed extracting (__TEXT,__text) bytes from otool output.".to_owned());
    }
    Ok(bytes)
}

#[cfg(test)]
fn parse_otool_section_hex(output: &str) -> Result<Vec<u8>, String> {
    parse_otool_section_hex_reader(Cursor::new(output.as_bytes()), usize::MAX - 1, usize::MAX)
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn parse_objdump_section_hex_reader<R: BufRead>(
    reader: R,
    max_stream_bytes: usize,
    max_section_bytes: usize,
) -> Result<Vec<u8>, String> {
    let limit = u64::try_from(max_stream_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut limited = reader.take(limit);
    let mut buf = Vec::new();
    let mut total_bytes = 0usize;
    let mut state = SectionParseState::BeforeSection;
    let mut bytes = Vec::new();

    loop {
        buf.clear();
        let n = limited
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("section dump stream read failed: {e}"))?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > max_stream_bytes {
            return Err(format!("section dump exceeded {max_stream_bytes} bytes."));
        }
        if state == SectionParseState::Done {
            continue;
        }
        let line_cow = String::from_utf8_lossy(&buf);
        let line = line_cow.trim_end_matches(['\r', '\n']);
        if state == SectionParseState::BeforeSection {
            if line.trim().contains("Contents of section .text:") {
                state = SectionParseState::InSection;
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            state = SectionParseState::Done;
            continue;
        }
        let trimmed = line.trim_start();
        let Some((_addr, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let after_addr = rest.strip_prefix(' ').unwrap_or(rest.trim_start());
        let hex_part = after_addr
            .split_once("  ")
            .map_or(after_addr, |(left, _ascii)| left);
        for tok in hex_part.split_whitespace() {
            decode_hex_token(tok, &mut bytes)?;
            if bytes.len() > max_section_bytes {
                return Err(format!(".text section exceeded {max_section_bytes} bytes."));
            }
        }
    }
    if bytes.is_empty() {
        return Err("Failed extracting .text bytes from objdump output.".to_owned());
    }
    Ok(bytes)
}

#[cfg(test)]
fn parse_objdump_section_hex(output: &str) -> Result<Vec<u8>, String> {
    parse_objdump_section_hex_reader(Cursor::new(output.as_bytes()), usize::MAX - 1, usize::MAX)
}

fn dump_archive_symbols(archive_path: &Path) -> Result<String, String> {
    let candidates: [(&str, &[&str]); 3] = [
        ("nm", &["-g"]),
        ("llvm-objdump", &["-t"]),
        ("objdump", &["-t"]),
    ];
    for (tool, flags) in candidates {
        let mut cmd = Command::new(tool);
        cmd.args(flags).arg(archive_path);
        let Ok(out) = run_cmd_bounded(
            &mut cmd,
            PQC_PROBE_TIMEOUT,
            PQC_SYMBOLS_MAX_STDOUT_BYTES,
            PQC_MAX_STDERR_BYTES,
        ) else {
            continue;
        };
        if out.stdout_truncated {
            return Err(format!(
                "{tool} symbol dump exceeded {PQC_SYMBOLS_MAX_STDOUT_BYTES} bytes."
            ));
        }
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
        }
    }
    Err("No symbol inspection tool (nm, llvm-objdump, objdump) succeeded on archive.".to_owned())
}

fn verify_required_symbols(output: &str) -> Result<(), String> {
    let tokens: Vec<&str> = output
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
        .collect();
    for sym in REQUIRED_SYMBOLS {
        let prefixed = format!("_{sym}");
        let found = tokens.iter().any(|tok| *tok == sym || *tok == prefixed);
        if !found {
            return Err(format!(
                "G17.3 archive missing required exported symbol '{sym}'."
            ));
        }
    }
    Ok(())
}

/// Rejects any `SLH-DSA` signing or keygen symbol (`G17.4`, strictly verify-only policy).
fn verify_forbidden_symbols(output: &str) -> Result<(), String> {
    for tok in output
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| !tok.is_empty())
    {
        let lower = tok.to_ascii_lowercase();
        let is_slh_forbidden = lower.contains("slh_sign")
            || lower.contains("slh_keygen")
            || (lower.contains("slhdsa")
                && (lower.contains("sign")
                    || lower.contains("keygen")
                    || lower.contains("keypair")));
        if is_slh_forbidden {
            return Err(format!(
                "G17.4 archive exports forbidden SLH-DSA signing/keygen symbol '{tok}'."
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_required_pqc_symbols_with_or_without_underscore() -> Result<(), String> {
        let elf = "\
0000000000000000 T srx_pqc_abi_version
0000000000000010 T srx_pqc_zeroize
0000000000000020 T srx_pqc_ct_eq
0000000000000030 T srx_pqc_suite_metadata
0000000000000040 T srx_pqc_mlkem768_keypair
0000000000000050 T srx_pqc_mlkem768_encapsulate
0000000000000060 T srx_pqc_mlkem768_decapsulate
0000000000000070 T srx_pqc_mldsa65_keypair
0000000000000080 T srx_pqc_mldsa65_sign
0000000000000090 T srx_pqc_mldsa65_verify
00000000000000a0 T srx_pqc_xwing_combine
00000000000000b0 T srx_pqc_slab_create
00000000000000c0 T srx_pqc_slab_alloc
00000000000000d0 T srx_pqc_slab_ct_eq
00000000000000e0 T srx_pqc_slab_revoke_and_zeroize
00000000000000f0 T srx_pqc_slab_reap_task
0000000000000100 T srx_pqc_slab_destroy
0000000000000110 T srx_pqc_compsig_keypair
0000000000000120 T srx_pqc_compsig_sign
0000000000000130 T srx_pqc_compsig_verify
0000000000000140 T srx_pqc_mcu_vault_init
0000000000000150 T srx_pqc_mcu_vault_alloc
0000000000000160 T srx_pqc_mcu_vault_ct_eq
0000000000000170 T srx_pqc_mcu_vault_revoke_and_zeroize
0000000000000180 T srx_pqc_mcu_vault_reap_task
0000000000000190 T srx_pqc_mcu_vault_zeroize_all
00000000000001a0 T srx_pqc_slhdsa_shake_192s_verify
";
        verify_required_symbols(elf)?;

        let macho = "\
0000000000000000 T _srx_pqc_abi_version
0000000000000010 T _srx_pqc_zeroize
0000000000000020 T _srx_pqc_ct_eq
0000000000000030 T _srx_pqc_suite_metadata
0000000000000040 T _srx_pqc_mlkem768_keypair
0000000000000050 T _srx_pqc_mlkem768_encapsulate
0000000000000060 T _srx_pqc_mlkem768_decapsulate
0000000000000070 T _srx_pqc_mldsa65_keypair
0000000000000080 T _srx_pqc_mldsa65_sign
0000000000000090 T _srx_pqc_mldsa65_verify
00000000000000a0 T _srx_pqc_xwing_combine
00000000000000b0 T _srx_pqc_slab_create
00000000000000c0 T _srx_pqc_slab_alloc
00000000000000d0 T _srx_pqc_slab_ct_eq
00000000000000e0 T _srx_pqc_slab_revoke_and_zeroize
00000000000000f0 T _srx_pqc_slab_reap_task
0000000000000100 T _srx_pqc_slab_destroy
0000000000000110 T _srx_pqc_compsig_keypair
0000000000000120 T _srx_pqc_compsig_sign
0000000000000130 T _srx_pqc_compsig_verify
0000000000000140 T _srx_pqc_mcu_vault_init
0000000000000150 T _srx_pqc_mcu_vault_alloc
0000000000000160 T _srx_pqc_mcu_vault_ct_eq
0000000000000170 T _srx_pqc_mcu_vault_revoke_and_zeroize
0000000000000180 T _srx_pqc_mcu_vault_reap_task
0000000000000190 T _srx_pqc_mcu_vault_zeroize_all
00000000000001a0 T _srx_pqc_slhdsa_shake_192s_verify
";
        verify_required_symbols(macho)?;

        let missing = macho.replace("_srx_pqc_zeroize", "_other_sym");
        assert!(verify_required_symbols(&missing).is_err());
        Ok(())
    }

    #[test]
    fn verifies_prestrip_disassembly_arm64_and_x86_64() -> Result<(), String> {
        let arm64 = "\
/tmp/c_abi_harness:\tfile format mach-o arm64

Disassembly of section __TEXT,__text:

0000000100000400 <_main>:
1000003f8: 940000f8\tbl\t0x1000007e0 <_srx_pqc_abi_version>
1000003fc: 940000fc\tbl\t0x1000007f0 <_srx_pqc_suite_metadata>
100000400: 94000100\tbl\t0x100000800 <_srx_pqc_zeroize>
100000404: 94000110\tbl\t0x100000840 <_srx_pqc_ct_eq>
100000408: 94000120\tbl\t0x100000880 <_srx_pqc_mlkem768_keypair>
10000040c: 94000130\tbl\t0x1000008c0 <_srx_pqc_mlkem768_encapsulate>
100000410: 94000140\tbl\t0x100000900 <_srx_pqc_mlkem768_decapsulate>
100000414: 94000150\tbl\t0x100000940 <_srx_pqc_mldsa65_keypair>
100000418: 94000160\tbl\t0x100000980 <_srx_pqc_mldsa65_sign>
10000041c: 94000170\tbl\t0x1000009c0 <_srx_pqc_mldsa65_verify>
100000420: 94000180\tbl\t0x100000a00 <_srx_pqc_xwing_combine>
100000424: 94000190\tbl\t0x100000a40 <_srx_pqc_slab_create>
100000428: 940001a0\tbl\t0x100000a80 <_srx_pqc_slab_alloc>
10000042c: 940001b0\tbl\t0x100000ac0 <_srx_pqc_slab_ct_eq>
100000430: 940001c0\tbl\t0x100000b00 <_srx_pqc_slab_revoke_and_zeroize>
100000434: 940001d0\tbl\t0x100000b40 <_srx_pqc_slab_reap_task>
100000438: 940001e0\tbl\t0x100000b80 <_srx_pqc_slab_destroy>
10000043c: 940001f0\tbl\t0x100000bc0 <_srx_pqc_compsig_keypair>
100000440: 94000200\tbl\t0x100000c00 <_srx_pqc_compsig_sign>
100000444: 94000210\tbl\t0x100000c40 <_srx_pqc_compsig_verify>
100000448: 94000220\tbl\t0x100000c80 <_srx_pqc_mcu_vault_init>
10000044c: 94000230\tbl\t0x100000cc0 <_srx_pqc_mcu_vault_alloc>
100000450: 94000240\tbl\t0x100000d00 <_srx_pqc_mcu_vault_ct_eq>
100000454: 94000250\tbl\t0x100000d40 <_srx_pqc_mcu_vault_revoke_and_zeroize>
100000458: 94000260\tbl\t0x100000d80 <_srx_pqc_mcu_vault_reap_task>
10000045c: 94000270\tbl\t0x100000dc0 <_srx_pqc_mcu_vault_zeroize_all>
100000460: 94000280\tbl\t0x100000e00 <_srx_pqc_slhdsa_shake_192s_verify>
100000464: d65f03c0\tret

0000000100000800 <_srx_pqc_zeroize>:
100000800: 3800141f\tstrb\twzr, [x0], #1
100000804: f1000421\tsubs\tx1, x1, #1
100000808: 54ffffc1\tb.ne\t0x100000800 <_srx_pqc_zeroize>
10000080c: d65f03c0\tret
";
        verify_prestrip_disassembly(arm64)?;

        let x86_64 = "\
/tmp/c_abi_harness:     file format elf64-x86-64

Disassembly of section .text:

0000000000001000 <main>:
     ff6:\te8 00 00 00 00       \tcallq\t0x10e0 <srx_pqc_abi_version>
     ffb:\te8 00 00 00 00       \tcallq\t0x10f0 <srx_pqc_suite_metadata>
    1000:\te8 00 00 00 00       \tcallq\t0x1100 <srx_pqc_zeroize>
    1005:\te8 00 00 00 00       \tcall\t0x1110 <srx_pqc_ct_eq>
    100a:\te8 00 00 00 00       \tcallq\t0x1120 <srx_pqc_mlkem768_keypair>
    100f:\te8 00 00 00 00       \tcallq\t0x1130 <srx_pqc_mlkem768_encapsulate>
    1014:\te8 00 00 00 00       \tcallq\t0x1140 <srx_pqc_mlkem768_decapsulate>
    1019:\te8 00 00 00 00       \tcallq\t0x1150 <srx_pqc_mldsa65_keypair>
    101e:\te8 00 00 00 00       \tcallq\t0x1160 <srx_pqc_mldsa65_sign>
    1023:\te8 00 00 00 00       \tcallq\t0x1170 <srx_pqc_mldsa65_verify>
    1028:\te8 00 00 00 00       \tcallq\t0x1180 <srx_pqc_xwing_combine>
    102d:\te8 00 00 00 00       \tcallq\t0x1190 <srx_pqc_slab_create>
    1032:\te8 00 00 00 00       \tcallq\t0x11a0 <srx_pqc_slab_alloc>
    1037:\te8 00 00 00 00       \tcallq\t0x11b0 <srx_pqc_slab_ct_eq>
    103c:\te8 00 00 00 00       \tcallq\t0x11c0 <srx_pqc_slab_revoke_and_zeroize>
    1041:\te8 00 00 00 00       \tcallq\t0x11d0 <srx_pqc_slab_reap_task>
    1046:\te8 00 00 00 00       \tcallq\t0x11e0 <srx_pqc_slab_destroy>
    104b:\te8 00 00 00 00       \tcallq\t0x11f0 <srx_pqc_compsig_keypair>
    1050:\te8 00 00 00 00       \tcallq\t0x1200 <srx_pqc_compsig_sign>
    1055:\te8 00 00 00 00       \tcallq\t0x1210 <srx_pqc_compsig_verify>
    105a:\te8 00 00 00 00       \tcallq\t0x1220 <srx_pqc_mcu_vault_init>
    105f:\te8 00 00 00 00       \tcallq\t0x1230 <srx_pqc_mcu_vault_alloc>
    1064:\te8 00 00 00 00       \tcallq\t0x1240 <srx_pqc_mcu_vault_ct_eq>
    1069:\te8 00 00 00 00       \tcallq\t0x1250 <srx_pqc_mcu_vault_revoke_and_zeroize>
    106e:\te8 00 00 00 00       \tcallq\t0x1260 <srx_pqc_mcu_vault_reap_task>
    1073:\te8 00 00 00 00       \tcallq\t0x1270 <srx_pqc_mcu_vault_zeroize_all>
    1078:\te8 00 00 00 00       \tcallq\t0x1280 <srx_pqc_slhdsa_shake_192s_verify>
    107d:\tc3                   \tretq

0000000000001100 <srx_pqc_zeroize>:
    1100:\tc6 00 00             \tmovb\t$0x0,(%rax)
    1103:\tc3                   \tretq
";
        verify_prestrip_disassembly(x86_64)?;

        let no_zeroize_call = arm64.replace(
            "100000400: 94000100\tbl\t0x100000800 <_srx_pqc_zeroize>\n",
            "",
        );
        assert!(verify_prestrip_disassembly(&no_zeroize_call).is_err());

        let no_meta_call = arm64.replace(
            "1000003fc: 940000fc\tbl\t0x1000007f0 <_srx_pqc_suite_metadata>\n",
            "",
        );
        assert!(verify_prestrip_disassembly(&no_meta_call).is_err());

        let no_kem_call = x86_64.replace(
            "    100a:\te8 00 00 00 00       \tcallq\t0x1120 <srx_pqc_mlkem768_keypair>\n",
            "",
        );
        assert!(verify_prestrip_disassembly(&no_kem_call).is_err());

        let stub_zeroize = arm64.replace(
            "100000800: 3800141f\tstrb\twzr, [x0], #1\n100000804: f1000421\tsubs\tx1, x1, #1\n100000808: 54ffffc1\tb.ne\t0x100000800 <_srx_pqc_zeroize>\n",
            "",
        );
        assert!(verify_prestrip_disassembly(&stub_zeroize).is_err());
        Ok(())
    }

    #[test]
    fn parses_otool_and_objdump_text_section_hex() -> Result<(), String> {
        let otool_arm64 = "\
/tmp/c_abi_harness:
(__TEXT,__text) section
00000001000004f0 d503237f d10203ff 
00000001000004f8 a9026ffc 
";
        assert_eq!(
            parse_otool_section_hex(otool_arm64)?,
            vec![
                0xd5, 0x03, 0x23, 0x7f, 0xd1, 0x02, 0x03, 0xff, 0xa9, 0x02, 0x6f, 0xfc
            ]
        );

        let otool_x86 = "\
/tmp/c_abi_harness:
(__TEXT,__text) section
00000001000004c0 55 48 89 e5 c3 
";
        assert_eq!(
            parse_otool_section_hex(otool_x86)?,
            vec![0x55, 0x48, 0x89, 0xe5, 0xc3]
        );

        let objdump_elf = "\
/tmp/c_abi_harness:     file format elf64-x86-64

Contents of section .text:
 1000 554889e5 4883ec10 48897df8 c745fc00  UH..H...H.}..E..
 1010 44454144                             DEAD
Contents of section .rodata:
 2000 deadbeef                             ....
";
        assert_eq!(
            parse_objdump_section_hex(objdump_elf)?,
            vec![
                0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7d, 0xf8, 0xc7, 0x45,
                0xfc, 0x00, 0x44, 0x45, 0x41, 0x44
            ]
        );
        Ok(())
    }

    #[test]
    fn parses_probe_kv_and_checks_cross_track_parity() -> Result<(), String> {
        let mut raw = String::new();
        for key in CROSS_TRACK_PARITY_KEYS {
            if key == "slhdsa_192s_verify_ok" || key == "slhdsa_192s_tamper_reject" {
                raw.push_str(&format!("{key}=1\n"));
            } else {
                raw.push_str(&format!("{key}=deadbeef\n"));
            }
        }
        let parsed = parse_probe_kv(&raw)?;
        verify_cross_track_parity(&parsed, &parsed)?;

        let mut mismatch = parsed.clone();
        mismatch.insert("mlkem768_ss".to_owned(), "cafebabe".to_owned());
        assert!(verify_cross_track_parity(&parsed, &mismatch).is_err());

        let mut missing = parsed.clone();
        missing.remove("xwing_ss");
        assert!(verify_cross_track_parity(&parsed, &missing).is_err());

        let mut failed_slh = parsed.clone();
        failed_slh.insert("slhdsa_192s_verify_ok".to_owned(), "0".to_owned());
        assert!(verify_cross_track_parity(&failed_slh, &failed_slh).is_err());

        assert!(parse_probe_kv("no_equals_here\n").is_err());
        assert!(parse_probe_kv("empty_val=\n").is_err());
        Ok(())
    }

    #[test]
    fn rejects_forbidden_slhdsa_signing_and_keygen_symbols() -> Result<(), String> {
        let clean = "\
0000000000000000 T srx_pqc_slhdsa_shake_192s_verify
0000000000000010 T _srx_pqc_mldsa65_sign
0000000000000020 T _srx_pqc_mldsa65_keypair
";
        verify_forbidden_symbols(clean)?;

        for bad in [
            "0000000000000000 T srx_pqc_slhdsa_shake_192s_sign\n",
            "0000000000000000 T _srx_pqc_slhdsa_shake_192s_keypair\n",
            "0000000000000000 T slh_sign_internal\n",
            "0000000000000000 T slhdsa_keygen\n",
        ] {
            let err = verify_forbidden_symbols(bad)
                .err()
                .ok_or_else(|| format!("expected G17.4 rejection for '{bad}'"))?;
            assert!(
                err.contains("G17.4"),
                "expected G17.4 error label, got '{err}'"
            );
        }
        Ok(())
    }

    #[test]
    fn parses_ct_scope_flags() -> Result<(), String> {
        assert_eq!(parse_ct_scope(&[])?, CtScope::Auto);
        assert_eq!(parse_ct_scope(&["--track-a".to_owned()])?, CtScope::TrackA);
        assert_eq!(parse_ct_scope(&["--track-b".to_owned()])?, CtScope::TrackB);
        assert_eq!(parse_ct_scope(&["--all".to_owned()])?, CtScope::All);
        assert!(parse_ct_scope(&["--bogus".to_owned()]).is_err());
        assert!(parse_ct_scope(&["--track-a".to_owned(), "--track-b".to_owned()]).is_err());
        Ok(())
    }

    #[test]
    fn parses_all_flags() -> Result<(), String> {
        assert!(!parse_all_flags(&[])?);
        assert!(parse_all_flags(&["--skip-ct".to_owned()])?);
        assert!(parse_all_flags(&["--bogus".to_owned()]).is_err());
        assert!(parse_all_flags(&["--skip-ct".to_owned(), "--extra".to_owned()]).is_err());
        Ok(())
    }

    #[test]
    fn verifies_linked_e2e_output_markers_and_rejects_silent_skips() -> Result<(), String> {
        let ok_stdout = "test live_a ... ok\ntest live_b ... ok\n";
        verify_linked_e2e_output(
            "suite",
            ok_stdout,
            "",
            &["live_a ... ok", "live_b ... ok"],
            &["skipping live"],
        )?;
        assert!(
            verify_linked_e2e_output(
                "suite",
                "test live_a ... ok\n",
                "",
                &["live_a ... ok", "live_b ... ok"],
                &["skipping live"],
            )
            .is_err()
        );
        assert!(
            verify_linked_e2e_output(
                "suite",
                "test live_a ... ok\nskipping live test\n",
                "",
                &["live_a ... ok"],
                &["skipping live"],
            )
            .is_err()
        );
        assert!(
            verify_linked_e2e_output(
                "suite",
                "test live_a ... ok\n",
                "skipping live test\n",
                &["live_a ... ok"],
                &["skipping live"],
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn filters_target_disassembly_from_large_stream_and_enforces_caps() -> Result<(), String> {
        let mut elf = String::from(
            "/tmp/c_abi_harness: file format elf64-x86-64\nDisassembly of section .text:\n",
        );
        elf.push_str("0000000000000100 <huge_noise_before>:\n");
        for i in 0..40 {
            elf.push_str(&format!(" {i:04x}:\t90\tnop\n"));
        }
        elf.push_str("0000000000001000 <main>:\n");
        for (i, sym) in REQUIRED_SYMBOLS.iter().enumerate() {
            elf.push_str(&format!(
                " {:04x}:\te8 00 00 00 00\tcallq\t0x2000 <{sym}>\n",
                0x1000 + i * 5
            ));
        }
        elf.push_str(" 1200:\tc3\tretq\n");
        elf.push_str("0000000000001500 <huge_noise_middle>:\n");
        for i in 0..40 {
            elf.push_str(&format!(" {i:04x}:\t90\tnop\n"));
        }
        elf.push_str("0000000000002000 <srx_pqc_zeroize>:\n");
        elf.push_str(" 2000:\tc6 00 00\tmovb\t$0x0,(%rax)\n");
        elf.push_str(" 2003:\tc3\tretq\n");
        elf.push_str("0000000000003000 <huge_noise_after>:\n");
        for i in 0..40 {
            elf.push_str(&format!(" {i:04x}:\t90\tnop\n"));
        }

        let filtered = filter_target_disasm_reader(
            Cursor::new(elf.as_bytes()),
            &PQC_DISASM_TARGET_FUNCTIONS,
            elf.len(),
            16 * 1024,
        )?;
        assert!(!filtered.contains("huge_noise"));
        verify_prestrip_disassembly(&filtered)?;

        let mut macho = String::from("0000000100000100 <_noise>:\n 100: 1f2003d5\tnop\n");
        macho.push_str("0000000100000400 <_main>:\n");
        for (i, sym) in REQUIRED_SYMBOLS.iter().enumerate() {
            macho.push_str(&format!(
                " {:04x}: 94000001\tbl\t0x100000800 <_{sym}>\n",
                0x400 + i * 4
            ));
        }
        macho.push_str(" 0600: d65f03c0\tret\n");
        macho.push_str("0000000100000800 <_srx_pqc_zeroize>:\n");
        macho.push_str(" 0800: 3800141f\tstrb\twzr, [x0], #1\n");
        macho.push_str(" 0804: d65f03c0\tret\n");
        macho.push_str("(__TEXT,__stubs) section\n");
        let macho_filtered = filter_target_disasm_reader(
            Cursor::new(macho.as_bytes()),
            &PQC_DISASM_TARGET_FUNCTIONS,
            macho.len(),
            16 * 1024,
        )?;
        assert!(!macho_filtered.contains("_noise"));
        verify_prestrip_disassembly(&macho_filtered)?;

        assert!(
            filter_target_disasm_reader(
                Cursor::new(elf.as_bytes()),
                &PQC_DISASM_TARGET_FUNCTIONS,
                elf.len() - 1,
                16 * 1024,
            )
            .is_err()
        );
        assert!(
            filter_target_disasm_reader(
                Cursor::new(elf.as_bytes()),
                &PQC_DISASM_TARGET_FUNCTIONS,
                elf.len(),
                64,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn streaming_section_hex_parsers_drain_trailing_and_enforce_caps() -> Result<(), String> {
        let otool_sample = "\
/tmp/c_abi_harness:
(__TEXT,__text) section
00000001000004c0 55 48 89 e5 c3
(__TEXT,__stubs) section
0000000100000500 aa bb cc dd
";
        assert_eq!(
            parse_otool_section_hex_reader(
                Cursor::new(otool_sample.as_bytes()),
                otool_sample.len(),
                5,
            )?,
            vec![0x55, 0x48, 0x89, 0xe5, 0xc3]
        );
        assert!(
            parse_otool_section_hex_reader(
                Cursor::new(otool_sample.as_bytes()),
                otool_sample.len() - 1,
                16,
            )
            .is_err()
        );
        assert!(
            parse_otool_section_hex_reader(
                Cursor::new(otool_sample.as_bytes()),
                otool_sample.len(),
                4,
            )
            .is_err()
        );

        let objdump_sample = "\
/tmp/c_abi_harness: file format elf64-x86-64

Contents of section .text:
 1000 554889e5 c3  UH...
Contents of section .rodata:
 2000 deadbeef     ....
";
        assert_eq!(
            parse_objdump_section_hex_reader(
                Cursor::new(objdump_sample.as_bytes()),
                objdump_sample.len(),
                5,
            )?,
            vec![0x55, 0x48, 0x89, 0xe5, 0xc3]
        );
        assert!(
            parse_objdump_section_hex_reader(
                Cursor::new(objdump_sample.as_bytes()),
                objdump_sample.len() - 1,
                16,
            )
            .is_err()
        );
        assert!(
            parse_objdump_section_hex_reader(
                Cursor::new(objdump_sample.as_bytes()),
                objdump_sample.len(),
                4,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn tamper_mldsa65_sig_b64_flips_first_char_and_rejects_invalid() -> Result<(), String> {
        let sample = r#"{"mldsa65_sig_b64":"AAAA1234","other":true}"#;
        let flipped = tamper_mldsa65_sig_b64(sample)?;
        assert_eq!(flipped, r#"{"mldsa65_sig_b64":"BAAA1234","other":true}"#);

        let spaced = r#"{"mldsa65_sig_b64": "Z999"}"#;
        let flipped_spaced = tamper_mldsa65_sig_b64(spaced)?;
        assert_eq!(flipped_spaced, r#"{"mldsa65_sig_b64": "A999"}"#);

        assert!(tamper_mldsa65_sig_b64(r#"{"other":true}"#).is_err());
        assert!(tamper_mldsa65_sig_b64(r#"{"mldsa65_sig_b64":""}"#).is_err());
        Ok(())
    }
}
