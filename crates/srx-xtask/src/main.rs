use srx_xtask::{
    airgap, arcade, backlog, bench, dispatch, gui, hook, morph, package, pqc, release, sn, validate,
};
use std::env;
use std::io::Read;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

const CARGO_CAPTURE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CARGO_CAPTURE_STDOUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_CARGO_CAPTURE_STDERR_BYTES: usize = 256 * 1024;
const CARGO_CAPTURE_POLL_INTERVAL: Duration = Duration::from_millis(10);

fn print_usage() {
    println!("Usage: cargo xtask <command> [args...]");
    println!("Commands:");
    println!("  docs <sync|check|stats|deferred-check|install-hooks> [args...]");
    println!("  track <args...>        Delegate to srx-track");
    println!("  flow <args...>         Delegate to srx-flow");
    println!("  research <args...>     Delegate to srx-research");
    println!("  dossiers [cmd] [args..] Delegate to srx-dossier (alias: design)");
    println!("  design [cmd] [args...] Delegate to srx-dossier (sync runs docs + track too)");
    println!("  site <build|check|deploy>  Delegate to srx-site (pure-HTML/CSS static portal)");
    println!(
        "  pitch <build|check|stage-fonts|script-sheet|render-media|package-release|verify-release> [args...]"
    );
    println!(
        "  airgap <check> [--json]  Verify ADR-0017/0018 dependency wall, deny bans, and frozen schemas"
    );
    println!("  arcade <build|check>   Build and budget-check srx-arcade WASM and boot.js");
    println!(
        "  font <cmd> [args...]   Build, check, patch, inspect, or install Sharbh Apache-2.0 Nerd Fonts"
    );
    println!(
        "  icons <check|preview|export> [args...] Validate, preview, or export Sharbh Trinity icons"
    );
    println!("  scout [cmd] [args...]  Discover ADEs and audit build-grade product depth");
    println!(
        "  backlog <cmd> [args..] Manage Git-native plan/ backlog (next, pick, add, sync, check)"
    );
    println!(
        "  version <show|check|sync> Show, verify, or sync VERSION across manifests, lockfiles, and docs"
    );
    println!(
        "  release <cmd> [args..] Run release commands (status, doctor, readiness, prepare, dist, assemble, verify, verify-repro, publish, notes)"
    );
    println!("  package [flags...]     Package targets in pure Rust");
    println!(
        "  gui <wall|check|swatches|workloads|all>  Run K-INV-15 wall, checks, swatches, and W1-W4"
    );
    println!(
        "  morph <check|probe>    Run VER-SURF-72..=VER-SURF-77 adaptive fidelity gates and host probe"
    );
    println!(
        "  pqc <check|test|kat|deny|verify-archive|cross-track>  Run Track A srx-pqc-sys archive checks (ADR-0010)"
    );
    println!(
        "  sn <check|test|deny|probe|bench>  Run Track B srx-sn checks (probe --require-hardware, bench --require-models)"
    );
    println!("  mesh <deny|bench>      Run compute-mesh license, wall, and benchmark gates");
    println!("  bench local-16gb [flags...]  Run local 16 GiB inference soak harness");
    println!(
        "  bench hooks [--json] [--skip-build] [--bin-dir <dir>] [--out <path>]  Run out-of-process benchmark hooks (V-TEST-26)"
    );
    println!(
        "  bench proof [--json] [--skip-build] [--bin-dir <dir>] [--out <path>] [--keep-evidence <dir>]  Run offline srx verify drill"
    );
    println!(
        "  bench soak [--mode smoke|soak-72h] [flags...]  Run multi-surface soak and RSS slope harness"
    );
    println!(
        "  hook <name> [args...]  Run Git hook (pre-commit, commit-msg, pre-push, reference-transaction)"
    );
    println!("  validate               Check pure-Rust layout, TOML, WiX, SVGs, and hooks");
    println!("  install-hooks          Set core.hooksPath=.githooks");
    println!("  install-tools          Build and install srx tool binaries into ~/.local/bin");
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing command.".to_owned());
    };
    if matches!(cmd, "help" | "-h" | "--help") {
        print_usage();
        return Ok(());
    }

    let repo_root = dispatch::find_repo_root()?;
    let rest = &args[1..];
    match cmd {
        "docs" => {
            if rest.first().map(String::as_str) == Some("install-hooks") {
                hook::install_hooks(&repo_root)
            } else {
                dispatch::run_tool(&repo_root, "srx-docgen", "crates/srx-docgen", rest)
            }
        }
        "track" => dispatch::run_tool(&repo_root, "srx-track", "crates/srx-track", rest),
        "flow" => dispatch::run_tool(&repo_root, "srx-flow", "crates/srx-flow", rest),
        "research" => dispatch::run_tool(&repo_root, "srx-research", "crates/srx-research", rest),
        "dossiers" | "design" => run_design(&repo_root, rest),
        "site" => dispatch::run_tool(&repo_root, "srx-site", "crates/srx-site", rest),
        "pitch" => dispatch::run_tool(&repo_root, "srx-pitch", "crates/srx-pitch", rest),
        "airgap" => airgap::run(&repo_root, rest),
        "arcade" => arcade::run(&repo_root, rest),
        "font" => dispatch::run_tool(&repo_root, "srx-font", "crates/srx-font", rest),
        "icons" => {
            let mut pass = vec!["icons".to_owned()];
            pass.extend(rest.iter().cloned());
            dispatch::run_tool(&repo_root, "srx-font", "crates/srx-font", &pass)
        }
        "scout" => run_scout(&repo_root, rest),
        "backlog" => backlog::run(&repo_root, rest),
        "version" => release::run_version(&repo_root, rest),
        "release" => release::run(&repo_root, rest),
        "package" => package::run(&repo_root, rest),
        "gui" => gui::run(&repo_root, rest),
        "morph" => morph::run(&repo_root, rest),
        "pqc" => pqc::run(&repo_root, rest),
        "sn" => sn::run(&repo_root, rest),
        "mesh" => run_mesh(&repo_root, rest),
        "bench" => bench::run(&repo_root, rest),
        "hook" => hook::run(&repo_root, rest),
        "validate" => validate::run(&repo_root),
        "install-hooks" => hook::install_hooks(&repo_root),
        "install-tools" => dispatch::install_tools(&repo_root),
        other => {
            print_usage();
            Err(format!("Unknown command '{other}'."))
        }
    }
}

fn run_design(repo_root: &std::path::Path, args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or("audit");
    let tail = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "sync" => {
            let mut refresh_args = vec!["refresh".to_owned(), "--write".to_owned()];
            refresh_args.extend(tail.iter().cloned());
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &refresh_args,
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "crates/srx-docgen",
                &["sync".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["scan".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["render".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "crates/srx-docgen",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["check".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["audit".to_owned()],
            )?;
            println!("--- Top 10 queued dossiers ---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["queue".to_owned(), "--limit".to_owned(), "10".to_owned()],
            )
        }
        "audit" | "queue" | "refresh" | "discover" | "scaffold" | "check" => {
            let mut pass = vec![cmd.to_owned()];
            pass.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "crates/srx-dossier", &pass)
        }
        "-h" | "--help" | "help" => {
            println!(
                "Usage: cargo xtask design [sync|audit|queue|refresh|discover|scaffold|check] [options]"
            );
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["--help".to_owned()],
            )
        }
        other => Err(format!(
            "Unknown design subcommand '{other}'. Use sync|audit|queue|refresh|discover|scaffold|check."
        )),
    }
}

fn run_scout(repo_root: &std::path::Path, args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or("status");
    let tail = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "status" => {
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["audit".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &[
                    "queue".to_owned(),
                    "--missing-product-depth".to_owned(),
                    "--tier".to_owned(),
                    "tier1".to_owned(),
                    "--limit".to_owned(),
                    "15".to_owned(),
                ],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["stats".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["audit-coverage".to_owned(), "--strict".to_owned()],
            )
        }
        "queue" => {
            let mut pass = vec!["queue".to_owned(), "--missing-product-depth".to_owned()];
            pass.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "crates/srx-dossier", &pass)
        }
        "discover" | "scaffold" => {
            let mut pass = vec![cmd.to_owned()];
            pass.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "crates/srx-dossier", &pass)
        }
        "sync" => {
            let mut refresh_args = vec!["refresh".to_owned(), "--write".to_owned()];
            refresh_args.extend(tail.iter().cloned());
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &refresh_args,
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "crates/srx-docgen",
                &["sync".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["scan".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["render".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["sync".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "crates/srx-docgen",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["audit-citations".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["audit-coverage".to_owned(), "--strict".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["audit".to_owned()],
            )
        }
        "check" => {
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "crates/srx-dossier",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["audit-citations".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "crates/srx-research",
                &["audit-coverage".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "crates/srx-docgen",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "crates/srx-track",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-flow",
                "crates/srx-flow",
                &["agents".to_owned(), "check".to_owned()],
            )
        }
        "-h" | "--help" | "help" => {
            println!(
                "Usage: cargo xtask scout [status|queue|discover|scaffold|sync|check] [options]"
            );
            Ok(())
        }
        other => Err(format!(
            "Unknown scout subcommand '{other}'. Use status|queue|discover|scaffold|sync|check."
        )),
    }
}

fn run_mesh(repo_root: &std::path::Path, args: &[String]) -> Result<(), String> {
    let sub = args.first().map(String::as_str).unwrap_or("help");
    match sub {
        "deny" => {
            run_cargo_step(
                repo_root,
                &[
                    "deny",
                    "--config",
                    "deny.toml",
                    "--manifest-path",
                    "crates/srx-collab/Cargo.toml",
                    "--features",
                    "compute-mesh",
                    "check",
                ],
                "cargo deny srx-collab",
            )?;
            let default_tree = capture_cargo_stdout(
                repo_root,
                &["tree", "--no-default-features", "-p", "srx-collab"],
            )?;
            for banned in [
                "tokio",
                "rustls",
                "native-tls",
                "reqwest",
                "hyper",
                "iroh",
                "openssl-sys",
                "srxd",
            ] {
                if tree_contains_crate(&default_tree, banned) {
                    return Err(format!(
                        "Forbidden crate '{banned}' found in srx-collab --no-default-features."
                    ));
                }
            }
            let mesh_tree = capture_cargo_stdout(
                repo_root,
                &["tree", "--features", "compute-mesh", "-p", "srx-collab"],
            )?;
            for banned in [
                "srxd",
                "candle-core",
                "ort",
                "llguidance",
                "openssl-sys",
                "aws-lc-rs",
                "srx-sn",
                "pn-sbc",
            ] {
                if tree_contains_crate(&mesh_tree, banned) {
                    return Err(format!(
                        "Forbidden crate '{banned}' found in srx-collab --features compute-mesh."
                    ));
                }
            }
            println!("OK: srx-collab compute-mesh license and dependency wall passed.");
            Ok(())
        }
        "bench" => run_cargo_step(
            repo_root,
            &[
                "test",
                "--release",
                "-p",
                "srx-collab",
                "--features",
                "compute-mesh",
                "--test",
                "mesh_bench",
                "--",
                "--ignored",
                "--nocapture",
            ],
            "mesh_bench",
        ),
        "-h" | "--help" | "help" => {
            println!("Usage: cargo xtask mesh <deny|bench>");
            Ok(())
        }
        other => Err(format!(
            "Unknown mesh subcommand '{other}'. Use deny|bench."
        )),
    }
}

fn run_cargo_step(repo_root: &std::path::Path, args: &[&str], label: &str) -> Result<(), String> {
    let status = std::process::Command::new("cargo")
        .current_dir(repo_root)
        .args(args)
        .status()
        .map_err(|e| format!("Failed to run {label}: {e}"))?;
    if !status.success() {
        return Err(format!("{label} exited with status {status}."));
    }
    Ok(())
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

fn capture_cargo_stdout(repo_root: &std::path::Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to run cargo {:?}: {e}", args))?;
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "stdout pipe missing".to_owned())?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "stderr pipe missing".to_owned())?;
    let stdout_handle = std::thread::spawn(move || {
        drain_bounded_stream(stdout_pipe, MAX_CARGO_CAPTURE_STDOUT_BYTES)
    });
    let stderr_handle = std::thread::spawn(move || {
        drain_bounded_stream(stderr_pipe, MAX_CARGO_CAPTURE_STDERR_BYTES)
    });

    let deadline = Instant::now() + CARGO_CAPTURE_TIMEOUT;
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
                        "cargo {:?} timed out after {}s",
                        args,
                        CARGO_CAPTURE_TIMEOUT.as_secs()
                    ));
                }
                std::thread::sleep(CARGO_CAPTURE_POLL_INTERVAL);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(format!("Failed waiting for cargo {:?}: {e}", args));
            }
        }
    };
    let (stdout, stdout_truncated) = stdout_handle
        .join()
        .map_err(|_| "stdout reader thread panicked".to_owned())?;
    let (stderr, _) = stderr_handle
        .join()
        .map_err(|_| "stderr reader thread panicked".to_owned())?;
    if !status.success() {
        return Err(format!(
            "cargo {:?} failed: {}",
            args,
            String::from_utf8_lossy(&stderr)
        ));
    }
    if stdout_truncated {
        return Err(format!(
            "cargo {:?} output exceeded {MAX_CARGO_CAPTURE_STDOUT_BYTES} bytes",
            args
        ));
    }
    Ok(String::from_utf8_lossy(&stdout).into_owned())
}

fn tree_contains_crate(tree: &str, name: &str) -> bool {
    tree.lines().any(|line| {
        let trimmed = line.trim_start_matches(|c: char| !c.is_ascii_alphanumeric());
        let pkg = trimmed.split_whitespace().next().unwrap_or("");
        pkg == name
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::drain_bounded_stream;

    #[test]
    fn drain_bounded_stream_caps_output_and_flags_truncation() {
        let (exact, trunc_exact) = drain_bounded_stream(std::io::Cursor::new(b"tree"), 4);
        assert_eq!(exact, b"tree");
        assert!(!trunc_exact);

        let (capped, trunc_over) = drain_bounded_stream(std::io::Cursor::new(b"tree-overflow"), 4);
        assert_eq!(capped, b"tree");
        assert!(trunc_over);
    }
}
