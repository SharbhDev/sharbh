//! Track A `cargo xtask pqc` runner (`adr/0010-pqc.md` §§2–3, `G17.3`).
//!
//! `srx-pqc-sys` stays outside root `Cargo.toml` members, `dispatch::TOOL_CRATES`, and Track B `sn`.

use crate::package::run_cmd_bounded;
use crate::sha256::sha256_file;
#[cfg(unix)]
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const PQC_PROBE_TIMEOUT: Duration = Duration::from_secs(30);
const PQC_CARGO_PROBE_TIMEOUT: Duration = Duration::from_secs(600);
const PQC_SMALL_OUTPUT_BYTES: usize = 64 * 1024;
const PQC_KV_MAX_STDOUT_BYTES: usize = 2 * 1024 * 1024;
const PQC_SYMBOLS_MAX_STDOUT_BYTES: usize = 16 * 1024 * 1024;
const PQC_MAX_STDERR_BYTES: usize = 256 * 1024;
#[cfg(unix)]
const PQC_HARNESS_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(unix)]
const PQC_DISASM_MAX_STDOUT_BYTES: usize = 32 * 1024 * 1024;

const PQC_MANIFEST: &str = "crates/srx-pqc-sys/Cargo.toml";
const SHULNI_WORKSPACE_MANIFEST: &str = "shulni/Cargo.toml";
const SHULNI_PROBE_REL: &str = "shulni/crates/sn-sys/examples/pqc_wire_probe.rs";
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
#[cfg(any(unix, test))]
const REQUIRED_MAIN_CALLS: [&str; 25] = [
    "srx_pqc_zeroize",
    "srx_pqc_ct_eq",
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
    println!("Usage: cargo xtask pqc <check|test|kat|deny|verify-archive|cross-track>");
    println!("  check           Run cargo check on excluded crates/srx-pqc-sys");
    println!("  test            Run cargo test on excluded crates/srx-pqc-sys");
    println!(
        "  kat             Run release G17.1 NIST ACVP KAT vectors and 10,000-round PQC stress suite"
    );
    println!("  deny            Run cargo deny --config deny.toml on crates/srx-pqc-sys");
    println!(
        "  verify-archive  Build non-LTO staticlib (.a/.lib) and verify G17.3 symbols, disassembly, and stripped text byte-identity"
    );
    println!(
        "  cross-track     Verify bit-for-bit ADR-0010 wire parity between Track A srx-pqc-sys and Track B shulni/crates/sn-sys"
    );
}

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing pqc subcommand.".to_owned());
    };
    match sub {
        "check" => {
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
        "test" => {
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
        "kat" => run_cargo(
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
        ),
        "deny" => run_deny(repo_root),
        "verify-archive" => verify_archive(repo_root),
        "cross-track" => run_cross_track(repo_root),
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

fn verify_archive(repo_root: &Path) -> Result<(), String> {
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
    let archive_path = repo_root
        .join("crates/srx-pqc-sys/target/release")
        .join(archive_name);
    if !archive_path.is_file() {
        return Err(format!(
            "Expected non-LTO static archive at '{}'.",
            archive_path.display()
        ));
    }

    let sym_output = dump_archive_symbols(&archive_path)?;
    verify_required_symbols(&sym_output)?;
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
fn dump_disassembly(bin_path: &Path) -> Result<String, String> {
    for tool in ["llvm-objdump", "objdump"] {
        let mut cmd = Command::new(tool);
        cmd.args(["-d"]).arg(bin_path);
        let Ok(out) = run_cmd_bounded(
            &mut cmd,
            PQC_PROBE_TIMEOUT,
            PQC_DISASM_MAX_STDOUT_BYTES,
            PQC_MAX_STDERR_BYTES,
        ) else {
            continue;
        };
        if out.stdout_truncated {
            return Err(format!(
                "{tool} disassembly output exceeded {PQC_DISASM_MAX_STDOUT_BYTES} bytes."
            ));
        }
        if out.status.success() {
            return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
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
        let out = run_cmd_bounded(
            &mut cmd,
            PQC_PROBE_TIMEOUT,
            PQC_DISASM_MAX_STDOUT_BYTES,
            PQC_MAX_STDERR_BYTES,
        )
        .map_err(|e| format!("Failed invoking otool: {e}"))?;
        if !out.status.success() {
            return Err(format!("otool exited with {}.", out.status));
        }
        if out.stdout_truncated {
            return Err(format!(
                "otool section dump exceeded {PQC_DISASM_MAX_STDOUT_BYTES} bytes."
            ));
        }
        parse_otool_section_hex(&String::from_utf8_lossy(&out.stdout))
    }
    #[cfg(not(target_os = "macos"))]
    {
        for tool in ["objdump", "llvm-objdump"] {
            let mut cmd = Command::new(tool);
            cmd.args(["-s", "-j", ".text"]).arg(bin_path);
            let Ok(out) = run_cmd_bounded(
                &mut cmd,
                PQC_PROBE_TIMEOUT,
                PQC_DISASM_MAX_STDOUT_BYTES,
                PQC_MAX_STDERR_BYTES,
            ) else {
                continue;
            };
            if out.stdout_truncated {
                return Err(format!(
                    "{tool} section dump exceeded {PQC_DISASM_MAX_STDOUT_BYTES} bytes."
                ));
            }
            if out.status.success() {
                return parse_objdump_section_hex(&String::from_utf8_lossy(&out.stdout));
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
    for sym in REQUIRED_MAIN_CALLS {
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

#[cfg(any(target_os = "macos", test))]
fn parse_otool_section_hex(output: &str) -> Result<Vec<u8>, String> {
    let mut in_section = false;
    let mut bytes = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if !in_section {
            if trimmed.contains("(__TEXT,__text) section") {
                in_section = true;
            }
            continue;
        }
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Contents of") || trimmed.ends_with("section") {
            break;
        }
        let mut parts = trimmed.split_whitespace();
        let _addr = parts.next();
        for tok in parts {
            decode_hex_token(tok, &mut bytes)?;
        }
    }
    if bytes.is_empty() {
        return Err("Failed extracting (__TEXT,__text) bytes from otool output.".to_owned());
    }
    Ok(bytes)
}

#[cfg(any(all(unix, not(target_os = "macos")), test))]
fn parse_objdump_section_hex(output: &str) -> Result<Vec<u8>, String> {
    let mut in_section = false;
    let mut bytes = Vec::new();
    for line in output.lines() {
        if !in_section {
            if line.trim().contains("Contents of section .text:") {
                in_section = true;
            }
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            break;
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
        }
    }
    if bytes.is_empty() {
        return Err("Failed extracting .text bytes from objdump output.".to_owned());
    }
    Ok(bytes)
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
}
