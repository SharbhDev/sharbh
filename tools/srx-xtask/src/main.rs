use srx_xtask::{
    airgap, arcade, arch, backlog, bench, capture_cargo_stdout, claims, dispatch, enterprise,
    ffi_header, flagship, gui, hook, island, journeys, learn, morph, package, pqc, release, site,
    sn, surface, tdd, tiers, tree_contains_crate, validate, wall,
};
use std::env;
use std::process::ExitCode;

fn print_usage() {
    println!("Usage: cargo xtask <command> [args...]");
    println!("Commands:");
    println!("  docs <sync|check|sbc-check|stats|deferred-check|install-hooks> [args...]");
    println!(
        "  learn <list|next|start|check|reset> [args...]  Run offline onboarding katas in .srx/learn-scratch/ (not an OS sandbox)"
    );
    println!("  track <args...>        Delegate to srx-track");
    println!("  flow <args...>         Delegate to srx-flow");
    println!("  research <args...>     Delegate to srx-research");
    println!("  dossiers [cmd] [args..] Delegate to srx-dossier (alias: design)");
    println!("  design [cmd] [args...] Delegate to srx-dossier (sync runs docs + track too)");
    println!(
        "  site <build|check|deploy|serve|sync>  Delegate to srx-site, serve locally, or sync docs and sites"
    );
    println!(
        "  pitch <build|check|stage-fonts|script-sheet|synth-audio|render-media|package-release|verify-release> [args...]"
    );
    println!(
        "  airgap <check> [--json]  Verify ADR-0017/0018 dependency wall, deny bans, and frozen schemas"
    );
    println!(
        "  arch <check> [--strict] [--json]  Verify five-layer monotonic crate boundaries (ADR-0034)"
    );
    println!("  arcade <build|check>   Build and budget-check srx-arcade WASM and boot.js");
    println!(
        "  flagship <build|check|sync> [--check]  Build, budget-check, and parity-check srx-flagship"
    );
    println!("  island <build|check>   Build and budget-check srx-island WASM and boot.js");
    println!(
        "  font <cmd> [args...]   Build, check, patch, inspect, or install Sharbh Apache-2.0 Nerd Fonts"
    );
    println!(
        "  brand <sync|check> [args...]  Derive and verify brand assets and brand/manifest.yaml"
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
        "  enterprise <pilot|gates|fips-audit|readiness> [--json] [--skip-drill] [--strict]  Audit Pilot #1, M4/G14 gates, and OQ-B2 FIPS surfaces"
    );
    println!(
        "  gui <wall|check|swatches|workloads|all>  Run K-INV-15 wall, checks, swatches, and W1-W4"
    );
    println!(
        "  morph <check|probe>    Run VER-SURF-72..=VER-SURF-77 adaptive fidelity gates and host probe"
    );
    println!(
        "  journeys <sync|check|verify>  Compile, validate, render, and verify 17 journeys and 6-surface wireframes"
    );
    println!(
        "  pqc <check|test|kat|ct|deny|verify-archive|linked-e2e|cross-track|all>  Run Track A srx-pqc-sys archive checks (ADR-0010)"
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
        "  bench cuj1 [--release] [--skip-build] [--bin-dir <dir>] [--with-drill] [--out <path>] [--json]  Run CUJ 1 verified workflow receipt benchmark"
    );
    println!(
        "  bench soak [--mode smoke|soak-72h] [flags...]  Run multi-surface soak and RSS slope harness"
    );
    println!(
        "  bench codemode [--json]  Run offline pure-Rust srx-ptc token and round-trip benchmark gate"
    );
    println!(
        "  bench cagebench [--bin <path>] [--receipt <path>] [--sig <path>] [--allowed-signers <path>] [--identity <id>] [--namespace <ns>] [--require-cagebench] [--json]  Verify unmounted cagebench v0.0.3+ binary or receipt"
    );
    println!(
        "  bench confinement [--release] [--skip-build] [--bin-dir <dir>] [--skip-sandbox-tests] [--out <path>] [--json]  Run clean-HOME srx doctor and sandbox confinement gate"
    );
    println!(
        "  hook <name> [args...]  Run Git hook (pre-commit, commit-msg, pre-push, reference-transaction)"
    );
    println!(
        "  validate [--strict] [--k-inv-15|--all]  Check layout, TOML, WiX, SVGs, hooks, walls, and submodule parity"
    );
    println!(
        "  wall <check>           Run unified Layer0Pure, K-INV-12 parity, and K-INV-15 gui wall checks"
    );
    println!(
        "  ffi-header <list|emit|check> [args...]  Emit or golden-check C11 headers and Swift/C codecs"
    );
    println!(
        "  ratchet <check|report|diff|dynamic> [--base <ref>] [--bootstrap] [--as-of YYYY-MM-DD] [--bin-dir <dir>] [--lane0-receipt <path>] [--compile-secs <n>] [--idle-rss-mib <n>] [--json]  Run Composite Surface Ratchet (.srx/ratchet.toml)"
    );
    println!("  tdd verify-range --base <sha> [--offline]  Run trusted Red-First replay judge");
    println!(
        "  tdd cdp [--offline] [--runs <N>] [--check-env]  Run headless Chromium Web CDP E2E gate"
    );
    println!(
        "  tdd metrics [--window-days <N>] [--since-ref <ref>] [--base <ref>] [--offline] [--json|--markdown]  Report Phase 4 defect metrics"
    );
    println!(
        "  test <smoke|sanity|regression|check|list> [flags]  Run or validate tiered test suites (.srx/test-tiers.yaml)"
    );
    println!("  check [--offline] --base <sha>  Run local lint, tests, and offline TDD replay");
    println!("  install-hooks          Set core.hooksPath=.githooks");
    println!(
        "  build-core [--release] [--dry-run]  Build core L0/L1 runtime and sibling helper binaries"
    );
    println!("  install-tools          Build and install srx tool binaries into ~/.local/bin");
}

const MAX_STDERR_SANITIZE_BYTES: usize = 8 * 1024;

fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_STDERR_SANITIZE_BYTES));
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if ('@'..='~').contains(&next) {
                            break;
                        }
                    }
                }
                Some(']' | 'P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    while let Some(next) = chars.next() {
                        if next == '\x07' || next == '\u{009C}' {
                            break;
                        }
                        if next == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    for next in chars.by_ref() {
                        if !('\x20'..='\x2F').contains(&next) {
                            break;
                        }
                    }
                }
                None => {}
            },
            '\u{009B}' => {
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            '\u{0090}' | '\u{0098}' | '\u{009D}' | '\u{009E}' | '\u{009F}' => {
                while let Some(next) = chars.next() {
                    if next == '\x07' || next == '\u{009C}' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            c if srx_xtask::is_invisible_format(c) => {}
            _ => {
                if c.is_control() && !matches!(c, '\n' | '\t') {
                    continue;
                }
                if out.len().saturating_add(c.len_utf8()) > MAX_STDERR_SANITIZE_BYTES {
                    break;
                }
                out.push(c);
            }
        }
    }
    out
}

fn run() -> Result<ExitCode, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err("CLI arguments must not contain NUL bytes.".to_owned());
    }
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Err("Missing command.".to_owned());
    };
    if matches!(cmd, "help" | "-h" | "--help") {
        print_usage();
        return Ok(ExitCode::SUCCESS);
    }

    let repo_root = dispatch::find_repo_root()?;
    let rest = &args[1..];
    let unit_res = match cmd {
        "tdd" => return tdd::run_cli(&repo_root, rest).map(ExitCode::from),
        "test" => return tiers::run(&repo_root, rest).map(ExitCode::from),
        "learn" => return learn::run_cli(&repo_root, rest).map(ExitCode::from),
        "check" => return tdd::run_check_cli(&repo_root, rest).map(ExitCode::from),
        "docs" => {
            if rest.first().map(String::as_str) == Some("install-hooks") {
                hook::install_hooks(&repo_root)
            } else {
                dispatch::run_tool(&repo_root, "srx-docgen", "tools/srx-docgen", rest).and_then(
                    |()| match rest.first().map(String::as_str) {
                        Some("check") => claims::check(&repo_root),
                        _ => Ok(()),
                    },
                )
            }
        }
        "track" => dispatch::run_tool(&repo_root, "srx-track", "tools/srx-track", rest),
        "flow" => {
            return dispatch::run_tool_exit_code(&repo_root, "srx-flow", "tools/srx-flow", rest)
                .map(ExitCode::from);
        }
        "research" => dispatch::run_tool(&repo_root, "srx-research", "tools/srx-research", rest),
        "dossiers" | "design" => run_design(&repo_root, rest),
        "site" => match rest.first().map(String::as_str) {
            Some("serve") => site::run_serve(&repo_root, &rest[1..]),
            Some("sync") => site::run_sync(&repo_root, &rest[1..]),
            _ => dispatch::run_tool(&repo_root, "srx-site", "tools/srx-site", rest),
        },
        "pitch" => dispatch::run_tool(&repo_root, "srx-pitch", "tools/srx-pitch", rest),
        "airgap" => airgap::run(&repo_root, rest),
        "arch" => arch::run(&repo_root, rest),
        "arcade" => arcade::run(&repo_root, rest),
        "flagship" => flagship::run(&repo_root, rest),
        "island" => island::run(&repo_root, rest),
        "brand" => dispatch::run_tool(&repo_root, "srx-brand", "tools/srx-brand", rest),
        "font" => dispatch::run_tool(&repo_root, "srx-font", "tools/srx-font", rest),
        "icons" => {
            let mut pass = vec!["icons".to_owned()];
            pass.extend(rest.iter().cloned());
            dispatch::run_tool(&repo_root, "srx-font", "tools/srx-font", &pass)
        }
        "scout" => run_scout(&repo_root, rest),
        "backlog" => backlog::run(&repo_root, rest),
        "version" => release::run_version(&repo_root, rest),
        "release" => release::run(&repo_root, rest),
        "package" => package::run(&repo_root, rest),
        "enterprise" => enterprise::run(&repo_root, rest),
        "gui" => gui::run(&repo_root, rest),
        "morph" => morph::run(&repo_root, rest),
        "journeys" => journeys::run(&repo_root, rest),
        "pqc" => pqc::run(&repo_root, rest),
        "sn" => sn::run(&repo_root, rest),
        "mesh" => run_mesh(&repo_root, rest),
        "bench" => bench::run(&repo_root, rest),
        "hook" => hook::run(&repo_root, rest),
        "validate" => validate::run_cli(&repo_root, rest),
        "wall" => wall::run(&repo_root, rest),
        "ffi-header" => ffi_header::run(&repo_root, rest),
        "ratchet" => surface::run(&repo_root, rest),
        "install-hooks" => hook::install_hooks(&repo_root),
        "build-core" => dispatch::run_build_core(&repo_root, rest),
        "install-tools" => dispatch::install_tools(&repo_root),
        other => {
            print_usage();
            Err(format!("Unknown command '{other}'."))
        }
    };
    unit_res.map(|()| ExitCode::SUCCESS)
}

fn run_design(repo_root: &std::path::Path, args: &[String]) -> Result<(), String> {
    let cmd = args.first().map(String::as_str).unwrap_or("audit");
    let tail = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "sync" => {
            let mut refresh_args = vec!["refresh".to_owned(), "--write".to_owned()];
            refresh_args.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "tools/srx-dossier", &refresh_args)?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "tools/srx-docgen",
                &["sync".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["scan".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["render".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "tools/srx-docgen",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
                &["check".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
                &["audit".to_owned()],
            )?;
            println!("--- Top 10 queued dossiers ---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
                &["queue".to_owned(), "--limit".to_owned(), "10".to_owned()],
            )
        }
        "audit" | "queue" | "refresh" | "discover" | "scaffold" | "check" => {
            let mut pass = vec![cmd.to_owned()];
            pass.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "tools/srx-dossier", &pass)
        }
        "-h" | "--help" | "help" => {
            println!(
                "Usage: cargo xtask design [sync|audit|queue|refresh|discover|scaffold|check] [options]"
            );
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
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
                "tools/srx-dossier",
                &["audit".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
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
                "tools/srx-research",
                &["stats".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["audit-coverage".to_owned(), "--strict".to_owned()],
            )
        }
        "queue" => {
            let mut pass = vec!["queue".to_owned(), "--missing-product-depth".to_owned()];
            pass.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "tools/srx-dossier", &pass)
        }
        "discover" | "scaffold" => {
            let mut pass = vec![cmd.to_owned()];
            pass.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "tools/srx-dossier", &pass)
        }
        "sync" => {
            let mut refresh_args = vec!["refresh".to_owned(), "--write".to_owned()];
            refresh_args.extend(tail.iter().cloned());
            dispatch::run_tool(repo_root, "srx-dossier", "tools/srx-dossier", &refresh_args)?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "tools/srx-docgen",
                &["sync".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["scan".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["render".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["sync".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "tools/srx-docgen",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["audit-citations".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["audit-coverage".to_owned(), "--strict".to_owned()],
            )?;
            println!("---");
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
                &["audit".to_owned()],
            )
        }
        "check" => {
            dispatch::run_tool(
                repo_root,
                "srx-dossier",
                "tools/srx-dossier",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["check".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["audit-citations".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-research",
                "tools/srx-research",
                &["audit-coverage".to_owned(), "--strict".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-docgen",
                "tools/srx-docgen",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-track",
                "tools/srx-track",
                &["check".to_owned()],
            )?;
            dispatch::run_tool(
                repo_root,
                "srx-flow",
                "tools/srx-flow",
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
                &[
                    "tree",
                    "--edges",
                    "normal",
                    "--no-default-features",
                    "-p",
                    "srx-collab",
                ],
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
                &[
                    "tree",
                    "--edges",
                    "normal",
                    "--features",
                    "compute-mesh",
                    "-p",
                    "srx-collab",
                ],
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
        "soak" => {
            run_cargo_step(
                repo_root,
                &[
                    "build",
                    "-p",
                    "srx-collab",
                    "--features",
                    "compute-mesh",
                    "--bin",
                    "srx-mesh",
                ],
                "build srx-mesh",
            )?;
            run_cargo_step(
                repo_root,
                &[
                    "build",
                    "-p",
                    "srx-llm",
                    "--features",
                    "local-infer",
                    "--bin",
                    "srx-llm",
                ],
                "build srx-llm",
            )?;
            let shared_mesh = dispatch::shared_tools_target_dir("sharbh")
                .join("debug")
                .join(format!("srx-mesh{}", env::consts::EXE_SUFFIX));
            let mesh_bin = if shared_mesh.is_file() {
                shared_mesh
            } else {
                repo_root
                    .join("target")
                    .join("debug")
                    .join(format!("srx-mesh{}", env::consts::EXE_SUFFIX))
            };
            let status = std::process::Command::new("cargo")
                .current_dir(repo_root)
                .env("SRX_MESH_BIN", mesh_bin)
                .args([
                    "test",
                    "-p",
                    "srx-llm",
                    "--features",
                    "local-infer",
                    "--test",
                    "mesh_pipeline",
                    "mesh_quic_pipeline_soak",
                    "--",
                    "--ignored",
                    "--nocapture",
                ])
                .status()
                .map_err(|e| format!("Failed to run mesh_quic_pipeline_soak: {e}"))?;
            if !status.success() {
                return Err(format!(
                    "mesh_quic_pipeline_soak exited with status {status}."
                ));
            }
            Ok(())
        }
        "gate" => {
            run_mesh(repo_root, &["deny".to_owned()])?;
            check_crate_tree_walls(
                repo_root,
                &["tree", "--edges", "normal", "-p", "srxd"],
                &["iroh", "rustls", "candle-core"],
                "srxd",
            )?;
            check_crate_tree_walls(
                repo_root,
                &["tree", "--edges", "normal", "-p", "srx"],
                &["iroh", "rustls", "candle-core"],
                "srx",
            )?;
            check_crate_tree_walls(
                repo_root,
                &[
                    "tree",
                    "--edges",
                    "normal",
                    "--no-default-features",
                    "-p",
                    "srx-llm",
                ],
                &["iroh", "rustls"],
                "srx-llm --no-default-features",
            )?;
            check_crate_tree_walls(
                repo_root,
                &[
                    "tree",
                    "--edges",
                    "normal",
                    "--features",
                    "local-infer",
                    "-p",
                    "srx-llm",
                ],
                &["iroh", "rustls"],
                "srx-llm --features local-infer",
            )?;
            for (label, args) in [
                (
                    "srx-policy mesh_cedar",
                    &["test", "-p", "srx-policy", "--test", "mesh_cedar"][..],
                ),
                (
                    "srx-store mesh_broker_v7",
                    &["test", "-p", "srx-store", "--test", "mesh_broker_v7"][..],
                ),
                (
                    "srx-remote mesh_dispatch",
                    &["test", "-p", "srx-remote", "--test", "mesh_dispatch"][..],
                ),
                (
                    "srx-llm default mesh tests",
                    &[
                        "test",
                        "-p",
                        "srx-llm",
                        "--test",
                        "mesh_infer",
                        "--test",
                        "mesh_speculative",
                        "--test",
                        "mesh_pipeline",
                    ][..],
                ),
                (
                    "srx-collab mesh_iroh_mux",
                    &[
                        "test",
                        "-p",
                        "srx-collab",
                        "--features",
                        "compute-mesh",
                        "--test",
                        "mesh_iroh_mux",
                    ][..],
                ),
                (
                    "srxd handshake_caps",
                    &["test", "-p", "srxd", "--test", "handshake_caps"][..],
                ),
                (
                    "srx mesh_cli",
                    &["test", "-p", "srx", "--test", "mesh_cli"][..],
                ),
            ] {
                run_cargo_step(repo_root, args, label)?;
            }
            println!("OK: Sharbh compute-mesh gate passed.");
            Ok(())
        }
        "-h" | "--help" | "help" => {
            println!("Usage: cargo xtask mesh <deny|bench|soak|gate>");
            Ok(())
        }
        other => Err(format!(
            "Unknown mesh subcommand '{other}'. Use deny|bench|soak|gate."
        )),
    }
}

fn check_crate_tree_walls(
    repo_root: &std::path::Path,
    tree_args: &[&str],
    banned: &[&str],
    label: &str,
) -> Result<(), String> {
    let tree = capture_cargo_stdout(repo_root, tree_args)?;
    for name in banned {
        if tree_contains_crate(&tree, name) {
            return Err(format!("Forbidden crate '{name}' found in {label}."));
        }
    }
    Ok(())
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

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("ERROR: {}", sanitize_terminal_text(&msg));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{sanitize_terminal_text, tree_contains_crate};

    #[test]
    fn tree_contains_crate_normalizes_separators_and_sanitizer_strips_ansi_and_invisibles() {
        let sample = "├── openssl_sys v0.9.104\n└── native-tls v0.2.12\n";
        assert!(tree_contains_crate(sample, "openssl-sys"));
        assert!(tree_contains_crate(sample, "native_tls"));
        assert!(!tree_contains_crate(sample, "tokio"));

        let dirty = "fail\x1b[31m\x1b]0;title\x07\u{202E}\u{2028}\u{E0001}ok";
        assert_eq!(sanitize_terminal_text(dirty), "failok");
    }

    #[test]
    fn adr0034_main_sanitizer_strips_interlinear_and_invisible_scalars() {
        let dirty = "a\u{FFF9}b\u{FFFB}c\u{3164}\n\tok";
        assert_eq!(sanitize_terminal_text(dirty), "abc\n\tok");
    }
}
