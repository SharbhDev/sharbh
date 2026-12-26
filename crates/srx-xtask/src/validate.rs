use std::fs;
use std::path::Path;

pub fn run(repo_root: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    check_no_shell_scripts(repo_root, &mut errors);
    check_github_script_policy(repo_root, &mut errors);
    check_toml_files(repo_root, &mut errors);
    check_workspace_hygiene(repo_root, &mut errors);
    check_cleanroom_assets(repo_root, &mut errors);
    check_wxs_manifest(repo_root, &mut errors);
    check_brand_svgs(repo_root, &mut errors);
    check_journey_svgs(repo_root, &mut errors);
    check_shop_catalog(repo_root, &mut errors);
    check_git_hooks(repo_root, &mut errors);
    check_allowed_signers(repo_root, &mut errors);
    check_codeowners(repo_root, &mut errors);
    check_gitmodules_allowlist(repo_root, &mut errors);
    check_zero_entitlement_boundary(repo_root, &mut errors);
    check_trinity_nx_parity(repo_root, &mut errors);
    check_trinity_icon_ir_parity(repo_root, &mut errors);
    check_trinity_og_card_parity(repo_root, &mut errors);
    check_website_propagation_triggers(repo_root, &mut errors);
    check_clippy_profiles(repo_root, &mut errors);
    check_k_inv_15_source_walls(repo_root, &mut errors);
    match crate::release::check_version_consistency(repo_root) {
        Ok(ver_errors) => errors.extend(ver_errors),
        Err(e) => errors.push(e),
    }

    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return Err(format!("Validation failed with {} error(s).", errors.len()));
    }
    println!(
        "OK: pure-Rust layout, TOML configs, workspace hygiene, clean-room assets, WiX manifest, brand SVGs, shop catalog, hooks, and zero-entitlement boundary validated."
    );
    Ok(())
}

pub fn run_k_inv_15(repo_root: &Path) -> Result<(), String> {
    let mut errors = Vec::new();
    check_k_inv_15_workspace_walls(repo_root, &mut errors);
    if !errors.is_empty() {
        for err in &errors {
            eprintln!("ERROR: {err}");
        }
        return Err(format!(
            "K-INV-15 validation failed with {} error(s).",
            errors.len()
        ));
    }
    println!("OK: K-INV-15 44-crate dependency, feature, and environment walls passed.");
    Ok(())
}

pub fn run_cli(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args {
        [] => run(repo_root),
        [flag] if flag == "--k-inv-15" || flag == "k-inv-15" => run_k_inv_15(repo_root),
        [flag] if flag == "--all" => {
            run(repo_root)?;
            run_k_inv_15(repo_root)
        }
        [flag] if flag == "-h" || flag == "--help" || flag == "help" => {
            println!("Usage: cargo xtask validate [--k-inv-15|--all]");
            Ok(())
        }
        [other, ..] => Err(format!(
            "Unknown validate argument '{other}'. Use --k-inv-15 or --all."
        )),
    }
}

const MAX_SOURCE_SCAN_BYTES: u64 = 4 * 1024 * 1024;

const K_INV_15_PACKAGES: &[&str] = &[
    "srx-proto-sys",
    "srx-proto",
    "srx-policy",
    "srx-sys",
    "srx-kernel",
    "srx-store",
    "srx-sandbox-sys",
    "srx-sandbox",
    "srx-pty-sys",
    "srx-pty",
    "srxd",
    "srx",
    "srx-icons",
    "srx-editor",
    "srx-lint",
    "srx-vcs",
    "srx-mcp",
    "srx-llm",
    "srx-agent",
    "srx-tui",
    "srx-relay",
    "srx-mobile",
    "srx-kit",
    "srx-ui",
    "srx-drive",
    "srx-web",
    "srx-verify",
    "srx-oracle",
    "srx-dream",
    "srx-voice",
    "srx-computer",
    "srx-bots",
    "srx-webview",
    "srx-collab",
    "srx-design",
    "srx-remote",
    "srx-cluster",
    "srx-telemetry",
    "srx-wasm",
    "srx-wit",
    "srx-debug",
    "srx-index-sys",
    "srx-onnx",
    "srx-index",
];

const K_INV_15_GLOBAL_BANNED: &[&str] = &[
    "kube",
    "k8s-openapi",
    "async-nats",
    "spiffe",
    "tower-http",
    "tonic",
    "opencode-ai",
    "mistral.rs",
    "mistralrs",
    "candle-core",
    "ort",
    "llguidance",
    "reqwest",
    "gpui",
    "iced",
    "floem",
    "rune",
    "accesskit",
    "wgpu",
    "openssl-sys",
    "aws-lc-rs",
    "librqbit",
    "tantivy",
    "duckdb",
    "wasmtime",
    "argon2",
    "onig",
    "onig_sys",
    "srx-sn",
    "sn-base",
    "sn-sys",
    "pn-sbc",
    "srx-pqc-sys",
];

const K_INV_15_AMBIENT_KEYS: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "OPENROUTER_API_KEY",
];

fn k_inv_15_package_banned(pkg: &str) -> &'static [&'static str] {
    match pkg {
        "srxd" | "srx-sandbox" | "srx-ui" => &[
            "rustls",
            "iroh",
            "ring",
            "webpki-roots",
            "landlock",
            "seccompiler",
        ],
        "srx-proto" | "srx-kernel" | "srx-icons" | "srx-editor" => &["rusqlite", "tokio"],
        "srx-vcs" => &["curl", "rustls", "native-tls"],
        "srx-llm" => &[
            "native-tls",
            "rustls",
            "libduckdb-sys",
            "srx-store",
            "rusqlite",
            "cedar-policy",
        ],
        "srx-mcp" => &["native-tls", "rustls", "libduckdb-sys"],
        "srx-agent" => &["srx-onnx"],
        "srx-tui" => &["srxd", "rusqlite", "rustls"],
        "srx-relay" => &["native-tls", "uniffi", "cbindgen", "rusqlite"],
        "srx-mobile" => &["native-tls", "uniffi", "cbindgen", "rusqlite", "srxd"],
        "srx-verify" => &["tokio", "rustls", "srxd", "srx-oracle", "srx-dream"],
        "srx-oracle" => &[
            "tokio",
            "rustls",
            "srxd",
            "srx-agent",
            "srx-verify",
            "srx-dream",
        ],
        "srx-dream" => &[
            "tokio",
            "rustls",
            "native-tls",
            "reqwest",
            "hyper",
            "iroh",
            "openssl-sys",
            "srxd",
        ],
        "srx-voice" => &[
            "tokio",
            "rustls",
            "native-tls",
            "reqwest",
            "hyper",
            "iroh",
            "openssl-sys",
            "srxd",
            "espeak",
            "hf-hub",
            "mistralrs",
        ],
        "srx-computer" => &[
            "tokio",
            "rustls",
            "native-tls",
            "reqwest",
            "hyper",
            "iroh",
            "openssl-sys",
            "srxd",
            "rusqlite",
            "accesskit",
            "gpui",
            "wgpu",
        ],
        "srx-collab" => &[
            "tokio",
            "rustls",
            "native-tls",
            "reqwest",
            "hyper",
            "iroh",
            "openssl-sys",
            "srxd",
        ],
        "srx-remote" | "srx-cluster" | "srx-telemetry" | "srx-wasm" | "srx-wit" => &[
            "tokio",
            "rustls",
            "native-tls",
            "reqwest",
            "hyper",
            "iroh",
            "openssl-sys",
            "srxd",
            "kube",
            "k8s-openapi",
            "async-nats",
            "spiffe",
        ],
        "srx-proto-sys" | "srx-policy" | "srx-sys" | "srx-sandbox-sys" | "srx-pty-sys"
        | "srx-lint" => &["rusqlite", "tokio", "rustls", "native-tls"],
        "srx-pty" => &["rusqlite", "tokio", "rustls", "native-tls", "srxd"],
        "srx" => &["rustls", "native-tls", "iroh", "ring", "srxd"],
        "srx-kit" | "srx-drive" | "srx-web" => &[
            "rusqlite",
            "tokio",
            "rustls",
            "native-tls",
            "uniffi",
            "cbindgen",
            "libduckdb-sys",
            "gtk4-sys",
            "webkit2gtk-sys",
            "fltk-sys",
            "mupdf",
            "wry",
            "tao",
            "srxd",
        ],
        "srx-index-sys" => &[
            "rusqlite",
            "tokio",
            "rustls",
            "native-tls",
            "srxd",
            "srx-agent",
            "srx-oracle",
        ],
        "srx-onnx" => &[
            "rusqlite",
            "tokio",
            "rustls",
            "native-tls",
            "srxd",
            "srx-agent",
            "srx-oracle",
            "fastembed",
            "parakeet",
        ],
        "srx-index" => &[
            "srxd",
            "srx-agent",
            "srx-oracle",
            "rustls",
            "native-tls",
            "fastembed",
            "parakeet",
        ],
        _ => &[],
    }
}

fn check_k_inv_15_tree_bans(pkg: &str, mode: &str, tree: &str, errors: &mut Vec<String>) {
    for banned in K_INV_15_GLOBAL_BANNED {
        if crate::tree_contains_crate(tree, banned) {
            errors.push(format!(
                "K-INV-15: forbidden crate '{banned}' detected in {pkg} ({mode})."
            ));
        }
    }
    if pkg != "srx-llm" && pkg != "srx-agent" && crate::tree_contains_crate(tree, "hyper") {
        errors.push(format!(
            "K-INV-15: forbidden crate 'hyper' detected in {pkg} ({mode})."
        ));
    }
    if pkg != "srx" && pkg != "srx-tui" && crate::tree_contains_crate(tree, "ratatui") {
        errors.push(format!(
            "K-INV-15: forbidden crate 'ratatui' detected in {pkg} ({mode})."
        ));
    }
    if pkg == "srx-ui" {
        for banned in [
            "rusqlite",
            "tokio",
            "rustls",
            "native-tls",
            "uniffi",
            "cbindgen",
            "libduckdb-sys",
            "gtk4-sys",
            "webkit2gtk-sys",
            "fltk-sys",
            "mupdf",
            "wry",
            "tao",
            "srxd",
        ] {
            if crate::tree_contains_crate(tree, banned) {
                errors.push(format!(
                    "K-INV-15: forbidden surface/UI crate '{banned}' detected in {pkg} ({mode})."
                ));
            }
        }
    }
    for banned in k_inv_15_package_banned(pkg) {
        if crate::tree_contains_crate(tree, banned) {
            errors.push(format!(
                "K-INV-15: forbidden crate '{banned}' detected in {pkg} ({mode})."
            ));
        }
    }
}

fn check_k_inv_15_workspace_walls(repo_root: &Path, errors: &mut Vec<String>) {
    check_k_inv_15_source_walls(repo_root, errors);
    if !repo_root.join("Cargo.toml").is_file() || !repo_root.join("crates").is_dir() {
        return;
    }

    for &pkg in K_INV_15_PACKAGES {
        let modes: &[&str] = match pkg {
            "srxd" | "srx-sandbox" | "srx-ui" | "srx-llm" | "srx-collab" | "srx-wasm" | "srx" => {
                &["--no-default-features"]
            }
            _ => &["--no-default-features", "--all-features"],
        };
        for &mode in modes {
            match crate::capture_cargo_stdout(
                repo_root,
                &["tree", "--edges", "no-dev", mode, "-p", pkg],
            ) {
                Ok(tree) => check_k_inv_15_tree_bans(pkg, mode, &tree, errors),
                Err(e) => errors.push(format!(
                    "K-INV-15: cargo tree failed for {pkg} ({mode}): {e}"
                )),
            }
        }
    }

    let feature_walls: &[(&[&str], &str, &[&str])] = &[
        (
            &[
                "tree",
                "--edges",
                "normal",
                "--features",
                "compute-mesh",
                "-p",
                "srx-collab",
            ],
            "srx-collab (--features compute-mesh)",
            &[
                "srxd",
                "candle-core",
                "ort",
                "llguidance",
                "openssl-sys",
                "aws-lc-rs",
                "srx-sn",
                "pn-sbc",
            ],
        ),
        (
            &[
                "tree",
                "-p",
                "srx-collab",
                "--features",
                "blob-iroh,blob-bt",
            ],
            "srx-collab (--features blob-iroh,blob-bt)",
            &[
                "librqbit",
                "aws-lc-rs",
                "aws-lc-sys",
                "openssl-sys",
                "native-tls",
                "axum",
                "option-ext",
            ],
        ),
        (
            &["tree", "-p", "srx-ui", "--features", "gpui-native"],
            "srx-ui (--features gpui-native)",
            &[
                "cbindgen",
                "option-ext",
                "uniffi",
                "openssl-sys",
                "native-tls",
                "aws-lc-rs",
                "onig",
                "onig_sys",
                "gtk4-sys",
                "webkit2gtk-sys",
                "fltk-sys",
                "mupdf",
                "wry",
                "tao",
                "rusqlite",
                "srxd",
                "tokio",
                "reqwest",
                "hyper",
                "iced",
                "floem",
                "rune",
                "libduckdb-sys",
                "wasmtime",
            ],
        ),
        (
            &["tree", "-p", "srx-llm", "--features", "local-infer"],
            "srx-llm (--features local-infer)",
            &[
                "iroh",
                "kube",
                "k8s-openapi",
                "async-nats",
                "spiffe",
                "tower-http",
                "tonic",
                "opencode-ai",
                "ort",
                "reqwest",
                "hf-hub",
                "mistral.rs",
                "mistralrs",
                "mistralrs-core",
                "gpui",
                "iced",
                "floem",
                "rune",
                "accesskit",
                "wgpu",
                "openssl-sys",
                "native-tls",
                "rustls",
                "aws-lc-rs",
                "tantivy",
                "duckdb",
                "libduckdb-sys",
                "wasmtime",
                "argon2",
                "onig",
                "onig_sys",
                "srx-store",
                "rusqlite",
                "srxd",
            ],
        ),
    ];
    for (args, label, banned_list) in feature_walls {
        match crate::capture_cargo_stdout(repo_root, args) {
            Ok(tree) => {
                for banned in *banned_list {
                    if crate::tree_contains_crate(&tree, banned) {
                        errors.push(format!(
                            "K-INV-15: forbidden crate '{banned}' detected in {label}."
                        ));
                    }
                }
            }
            Err(e) => errors.push(format!("K-INV-15: cargo tree failed for {label}: {e}")),
        }
    }
}

fn check_k_inv_15_source_walls(repo_root: &Path, errors: &mut Vec<String>) {
    let llm_src = repo_root.join("crates/srx-llm/src");
    if llm_src.is_dir() {
        walk_k_inv_15_sources(repo_root, &llm_src, 0, true, errors);
    }
    for rel_dir in [
        "crates/srx-llm/src",
        "crates/srx-agent/src",
        "crates/srx-mcp/src",
        "crates/srxd/src",
        "crates/srx-sandbox/src",
    ] {
        let dir = repo_root.join(rel_dir);
        if dir.is_dir() {
            walk_k_inv_15_sources(repo_root, &dir, 0, false, errors);
        }
    }
}

fn walk_k_inv_15_sources(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    check_from_env: bool,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "K-INV-15: directory nesting exceeded {MAX_WALK_DEPTH} under {}.",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("K-INV-15: cannot read {}.", dir.display()));
        return;
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            errors.push(format!(
                "K-INV-15: symlinked source path '{rel}' is forbidden."
            ));
            continue;
        }
        if meta.is_dir() {
            walk_k_inv_15_sources(repo_root, &path, depth + 1, check_from_env, errors);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = match crate::dispatch::read_regular_utf8_capped(&path, MAX_SOURCE_SCAN_BYTES) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("K-INV-15: cannot read '{rel}': {e}"));
                continue;
            }
        };
        if check_from_env {
            let stripped = strip_rust_comments_and_strings(&text);
            for (idx, line) in stripped.lines().enumerate() {
                if line.contains(".from_env(") {
                    errors.push(format!(
                        "K-INV-15: forbidden `.from_env(` call detected in '{rel}:{}'",
                        idx + 1
                    ));
                }
            }
        } else {
            for (idx, line) in text.lines().enumerate() {
                for key in K_INV_15_AMBIENT_KEYS {
                    if line.contains(key) {
                        errors.push(format!(
                            "K-INV-15: forbidden ambient LLM API key '{key}' detected in '{rel}:{}'",
                            idx + 1
                        ));
                    }
                }
            }
        }
    }
}

fn check_clippy_profiles(repo_root: &Path, errors: &mut Vec<String>) {
    let root_clippy = repo_root.join("clippy.toml");
    match fs::symlink_metadata(&root_clippy) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            errors.push("clippy.toml must be a regular non-symlink file.".to_owned());
        }
        Ok(_) => {
            match crate::dispatch::read_regular_utf8_capped(&root_clippy, MAX_MANIFEST_BYTES) {
                Ok(text) => {
                    if !text.contains("disallowed-methods") {
                        errors.push("clippy.toml must declare `disallowed-methods`.".to_owned());
                    }
                }
                Err(e) => errors.push(format!("Cannot read clippy.toml: {e}")),
            }
        }
        Err(_) => errors.push("Missing required root clippy.toml (ADR-0028).".to_owned()),
    }

    let std_clippy = repo_root.join(".srx/clippy-std/clippy.toml");
    match fs::symlink_metadata(&std_clippy) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            errors
                .push(".srx/clippy-std/clippy.toml must be a regular non-symlink file.".to_owned());
        }
        Ok(_) => match crate::dispatch::read_regular_utf8_capped(&std_clippy, MAX_MANIFEST_BYTES) {
            Ok(text) => {
                for required in [
                    "std::os::unix::fs::PermissionsExt::from_mode",
                    "std::os::unix::fs::symlink",
                ] {
                    if !text.contains(required) {
                        errors.push(format!(
                            ".srx/clippy-std/clippy.toml must ban `{required}` (ADR-0028)."
                        ));
                    }
                }
            }
            Err(e) => errors.push(format!("Cannot read .srx/clippy-std/clippy.toml: {e}")),
        },
        Err(_) => {
            errors.push("Missing required .srx/clippy-std/clippy.toml (ADR-0028).".to_owned())
        }
    }

    let baseline = repo_root.join(".srx/lint-baseline.yaml");
    match fs::symlink_metadata(&baseline) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => {
            errors.push(".srx/lint-baseline.yaml must be a regular non-symlink file.".to_owned());
        }
        Ok(_) => match crate::dispatch::read_regular_utf8_capped(&baseline, MAX_MANIFEST_BYTES) {
            Ok(text) => {
                if !text.contains("schema_version: 1") {
                    errors.push(
                        ".srx/lint-baseline.yaml must declare `schema_version: 1`.".to_owned(),
                    );
                }
            }
            Err(e) => errors.push(format!("Cannot read .srx/lint-baseline.yaml: {e}")),
        },
        Err(_) => errors.push("Missing required .srx/lint-baseline.yaml (ADR-0028).".to_owned()),
    }

    for sub in ["prangri", "shulni"] {
        let manifest = repo_root.join(sub).join("Cargo.toml");
        if !manifest.is_file() {
            println!(
                "NOTE: AvailabilityHold: submodule '{sub}' is not checked out; skipping banned-API profile check."
            );
        }
    }
}

fn check_website_propagation_triggers(repo_root: &Path, errors: &mut Vec<String>) {
    const REQUIRED_PATHS: &[&str] = &[
        "\"Cargo.toml\"",
        "\"AGENTS.md\"",
        "\"README.md\"",
        "\"VERSION\"",
        "\"CHANGELOG.md\"",
        "\"design/**\"",
        "\"dossiers/**\"",
        "\"specs/**\"",
        "\"adr/**\"",
        "\"principles/**\"",
        "\"features/**\"",
        "\"research/**\"",
        "\"brand/**\"",
        "\"journeys/**\"",
        "\"catalog/**\"",
        "\"learn/**\"",
        "\"scenarios/**\"",
        "\"crates/srx-docgen/**\"",
        "\"crates/srx-research/**\"",
        "\"crates/srx-track/**\"",
        "\"crates/srx-policy/policies/**\"",
        "\"crates/srx-font/**\"",
        "\"crates/srx-icons/**\"",
        "\"crates/srx-site/**\"",
        "\"crates/srx-xtask/**\"",
    ];
    for rel in [
        ".github/workflows/website.yml",
        ".github/workflows/pages.yml",
    ] {
        let path = repo_root.join(rel);
        if !path.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            errors.push(format!("Cannot read workflow '{rel}'."));
            continue;
        };
        for required in REQUIRED_PATHS {
            if !text.contains(required) {
                errors.push(format!(
                    "Workflow '{rel}' is missing site-propagation path trigger {required}."
                ));
            }
        }
    }
}

const MAX_WALK_DEPTH: usize = 64;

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

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

const MAX_SVG_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_GITMODULES_BYTES: u64 = 256 * 1024;

fn check_no_shell_scripts(repo_root: &Path, errors: &mut Vec<String>) {
    let mut forbidden = Vec::new();
    for dir_name in ["scripts", "benches"] {
        let dir = repo_root.join(dir_name);
        if !dir.is_dir() {
            continue;
        }
        walk_forbidden_scripts(repo_root, &dir, 0, &mut forbidden, errors);
    }
    forbidden.sort();
    for rel in forbidden {
        errors.push(format!(
            "Forbidden shell or PowerShell script '{rel}'. Use pure Rust in crates/srx-xtask."
        ));
    }
}

fn walk_forbidden_scripts(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    forbidden: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory nesting exceeded {MAX_WALK_DEPTH} under {}",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("Cannot read {}", dir.display()));
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            walk_forbidden_scripts(repo_root, &path, depth + 1, forbidden, errors);
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if name.ends_with(".sh") || name.ends_with(".bash") || name.ends_with(".ps1") {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            forbidden.push(rel);
        }
    }
}

fn check_workspace_hygiene(repo_root: &Path, errors: &mut Vec<String>) {
    let root_manifest = repo_root.join("Cargo.toml");
    match fs::symlink_metadata(&root_manifest) {
        Ok(m) if m.file_type().is_symlink() => {
            errors.push("Root Cargo.toml cannot be a symlink.".to_owned());
        }
        Ok(m) if !m.file_type().is_file() => {
            errors.push("Root Cargo.toml must be a regular file.".to_owned());
        }
        Ok(_) => {
            match crate::dispatch::read_regular_utf8_capped(&root_manifest, MAX_MANIFEST_BYTES) {
                Ok(content) => {
                    let stripped: String = content
                        .lines()
                        .map(strip_toml_comment)
                        .collect::<Vec<_>>()
                        .join("\n");
                    if stripped.contains("[workspace]") {
                        for required in [
                            "edition = \"2024\"",
                            "rust-version = \"1.92.0\"",
                            "license = \"Apache-2.0\"",
                            "unsafe_code = \"forbid\"",
                        ] {
                            if !stripped.contains(required) {
                                errors.push(format!(
                                    "Root Cargo.toml must declare `{required}` (P-01/P-11)."
                                ));
                            }
                        }
                    }
                }
                Err(e) => {
                    errors.push(format!("Cannot read root Cargo.toml: {e}"));
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            errors.push(format!("Cannot inspect root Cargo.toml: {e}."));
        }
    }

    let crates_dir = repo_root.join("crates");
    match fs::symlink_metadata(&crates_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            errors.push("Symlinked crates/ directory is forbidden.".to_owned());
            return;
        }
        Ok(m) if !m.file_type().is_dir() => return,
        Err(_) => return,
        Ok(_) => {}
    }
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        errors.push(format!("Cannot read {}", crates_dir.display()));
        return;
    };
    const UNSAFE_DENY_ALLOWLIST: &[&str] = &[
        "srx-proto-sys",
        "srx-pty-sys",
        "srx-sandbox-sys",
        "srx-pqc-sys",
        "srx-arcade-sys",
        "srx-flagship-sys",
        "srx-island-sys",
        "srx-mobile",
        "srx-web",
    ];
    let mut crate_dirs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(repo_root).unwrap_or(&path).display();
        let Ok(ft) = entry.file_type() else {
            errors.push(format!("Cannot inspect file type for {rel}."));
            continue;
        };
        if ft.is_symlink() {
            errors.push(format!("Symlinked crate entry '{rel}' is forbidden."));
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        let manifest = path.join("Cargo.toml");
        let manifest_rel = manifest
            .strip_prefix(repo_root)
            .unwrap_or(&manifest)
            .display();
        match fs::symlink_metadata(&manifest) {
            Ok(m) if m.file_type().is_symlink() => {
                errors.push(format!("Symlinked manifest '{manifest_rel}' is forbidden."));
            }
            Ok(m) if m.file_type().is_file() => {
                crate_dirs.push(path);
            }
            Ok(_) => {
                errors.push(format!(
                    "Non-regular manifest '{manifest_rel}' is forbidden."
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                errors.push(format!("Cannot inspect manifest '{manifest_rel}': {e}."));
            }
        }
    }
    crate_dirs.sort();
    for dir in crate_dirs {
        let crate_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        let manifest_path = dir.join("Cargo.toml");
        let Ok(content) = fs::read_to_string(&manifest_path) else {
            errors.push(format!("Cannot read crates/{crate_name}/Cargo.toml."));
            continue;
        };
        let normalized: String = content
            .lines()
            .map(strip_toml_comment)
            .collect::<Vec<_>>()
            .join("\n")
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let has_unsafe_allow = normalized.contains("unsafe_code=\"allow\"")
            || normalized.contains("unsafe_code='allow'")
            || normalized.contains("unsafe_code={level=\"allow\"")
            || normalized.contains("unsafe_code={level='allow'");
        let has_unsafe_warn = normalized.contains("unsafe_code=\"warn\"")
            || normalized.contains("unsafe_code='warn'")
            || normalized.contains("unsafe_code={level=\"warn\"")
            || normalized.contains("unsafe_code={level='warn'");
        let has_unsafe_deny = normalized.contains("unsafe_code=\"deny\"")
            || normalized.contains("unsafe_code='deny'")
            || normalized.contains("unsafe_code={level=\"deny\"")
            || normalized.contains("unsafe_code={level='deny'");
        let has_unsafe_forbid = normalized.contains("unsafe_code=\"forbid\"")
            || normalized.contains("unsafe_code='forbid'")
            || normalized.contains("unsafe_code={level=\"forbid\"")
            || normalized.contains("unsafe_code={level='forbid'");
        let has_workspace_lints = has_workspace_lints_table(&content);

        if UNSAFE_DENY_ALLOWLIST.contains(&crate_name.as_str()) {
            if has_unsafe_allow
                || has_unsafe_warn
                || (!has_workspace_lints && !has_unsafe_deny && !has_unsafe_forbid)
            {
                errors.push(format!(
                    "FFI crate 'crates/{crate_name}/Cargo.toml' must inherit `[lints] workspace = true` or set `unsafe_code = \"deny\"` or `\"forbid\"`."
                ));
            }
            if crate_name == "srx-web" && dir.join("src").is_dir() {
                check_srx_web_unsafe_boundary(&dir, errors);
            }
        } else {
            if has_unsafe_allow || has_unsafe_warn || has_unsafe_deny {
                errors.push(format!(
                    "Crate 'crates/{crate_name}/Cargo.toml' must not weaken `unsafe_code` (expected workspace forbid)."
                ));
            }
            if !has_workspace_lints && !has_unsafe_forbid {
                errors.push(format!(
                    "Crate 'crates/{crate_name}/Cargo.toml' must inherit `[lints] workspace = true` or declare `unsafe_code = \"forbid\"`."
                ));
            }
        }
        if !has_apache2_license(&normalized) {
            errors.push(format!(
                "Crate 'crates/{crate_name}/Cargo.toml' must declare `license.workspace = true` or `license = \"Apache-2.0\"`."
            ));
        }
    }

    check_fuzz_manifest_license(repo_root, errors);
}

fn has_apache2_license(normalized: &str) -> bool {
    normalized.contains("license.workspace=true")
        || normalized.contains("license=\"Apache-2.0\"")
        || normalized.contains("license='Apache-2.0'")
}

fn check_fuzz_manifest_license(repo_root: &Path, errors: &mut Vec<String>) {
    let fuzz_manifest = repo_root.join("fuzz/Cargo.toml");
    let meta = match fs::symlink_metadata(&fuzz_manifest) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("Cannot inspect fuzz/Cargo.toml: {e}."));
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        errors.push("fuzz/Cargo.toml must be a regular non-symlink file.".to_owned());
        return;
    }
    let Ok(content) = crate::dispatch::read_regular_utf8_capped(&fuzz_manifest, MAX_MANIFEST_BYTES)
    else {
        errors.push("Cannot read fuzz/Cargo.toml.".to_owned());
        return;
    };
    let normalized: String = content
        .lines()
        .map(strip_toml_comment)
        .collect::<Vec<_>>()
        .join("\n")
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !has_apache2_license(&normalized) {
        errors.push(
            "fuzz/Cargo.toml must declare `license = \"Apache-2.0\"` or `license.workspace = true`."
                .to_owned(),
        );
    }
}

fn has_workspace_lints_table(toml: &str) -> bool {
    let mut in_lints = false;
    for raw in toml.lines() {
        let line = strip_toml_comment(raw).trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_lints = line == "[lints]";
            continue;
        }
        let compact: String = line.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if in_lints && compact == "workspace=true" {
            return true;
        }
    }
    false
}

fn check_srx_web_unsafe_boundary(crate_dir: &Path, errors: &mut Vec<String>) {
    let lib_rs = crate_dir.join("src/lib.rs");
    match fs::symlink_metadata(&lib_rs) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            errors.push("crates/srx-web/src/lib.rs must be a regular non-symlink file.".to_owned());
            return;
        }
        Ok(_) => {
            let Ok(text) = fs::read_to_string(&lib_rs) else {
                errors.push("Cannot read crates/srx-web/src/lib.rs.".to_owned());
                return;
            };
            const REQUIRED_NATIVE_FORBID: &str =
                "#![cfg_attr(not(target_arch = \"wasm32\"), forbid(unsafe_code))]";
            if !text.contains(REQUIRED_NATIVE_FORBID) {
                errors.push(format!(
                    "crates/srx-web/src/lib.rs must declare `{REQUIRED_NATIVE_FORBID}`."
                ));
            }
        }
        Err(_) => {
            errors.push("Missing crates/srx-web/src/lib.rs.".to_owned());
            return;
        }
    }
    let src_dir = crate_dir.join("src");
    walk_srx_web_rs(&src_dir, &src_dir, 0, errors);
}

fn walk_srx_web_rs(src_root: &Path, dir: &Path, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory recursion limit exceeded under crates/srx-web/src at {}.",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("Cannot read {}.", dir.display()));
        return;
    };
    let mut paths = Vec::new();
    for entry in entries.flatten() {
        paths.push(entry.path());
    }
    paths.sort();
    for path in paths {
        let rel = path
            .strip_prefix(src_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(meta) = fs::symlink_metadata(&path) else {
            errors.push(format!("Cannot inspect crates/srx-web/src/{rel}."));
            continue;
        };
        if meta.file_type().is_symlink() {
            errors.push(format!(
                "Symlinked entry 'crates/srx-web/src/{rel}' is forbidden."
            ));
            continue;
        }
        if meta.is_dir() {
            walk_srx_web_rs(src_root, &path, depth + 1, errors);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            errors.push(format!("Cannot read crates/srx-web/src/{rel}."));
            continue;
        };
        let is_wasm_abi = rel == "wasm_abi.rs";
        let stripped = strip_rust_comments_and_strings(&text);
        for (idx, (code_line, raw_line)) in stripped.lines().zip(text.lines()).enumerate() {
            let line_no = idx + 1;
            check_srx_web_line(&rel, line_no, is_wasm_abi, code_line, raw_line, errors);
        }
    }
}

fn check_srx_web_line(
    rel: &str,
    line_no: usize,
    is_wasm_abi: bool,
    code_line: &str,
    raw_line: &str,
    errors: &mut Vec<String>,
) {
    let bytes = code_line.as_bytes();
    let mut i = 0usize;
    while let Some(offset) = code_line[i..].find("unsafe") {
        let start = i + offset;
        let end = start + "unsafe".len();
        let prev_ident = start > 0 && is_rust_ident_byte(bytes[start - 1]);
        let next_ident = end < bytes.len() && is_rust_ident_byte(bytes[end]);
        i = end;
        if prev_ident || next_ident {
            continue;
        }
        if end < bytes.len() && code_line[end..].starts_with("_code") {
            continue;
        }
        let rest_compact: String = code_line[end..]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if is_wasm_abi && rest_compact.starts_with("(no_mangle)") {
            continue;
        }
        errors.push(format!(
            "Forbidden `unsafe` token in crates/srx-web/src/{rel}:{line_no} (only `unsafe(no_mangle)` in wasm_abi.rs is allowed)."
        ));
    }

    let code_compact: String = code_line
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if code_compact.contains("allow(unsafe_code)") {
        let raw_compact: String = raw_line
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let allowed_wasm_attr = is_wasm_abi
            && raw_compact.contains("cfg_attr(target_arch=\"wasm32\",allow(unsafe_code))");
        if !allowed_wasm_attr {
            errors.push(format!(
                "Forbidden `allow(unsafe_code)` in crates/srx-web/src/{rel}:{line_no} (only `cfg_attr(target_arch = \"wasm32\", allow(unsafe_code))` in wasm_abi.rs is allowed)."
            ));
        }
    }
}

fn is_rust_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn strip_rust_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                block_depth += 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                block_depth -= 1;
                out.push_str("  ");
                i += 2;
            } else if b == b'\n' {
                out.push('\n');
                i += 1;
            } else {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Line comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(' ');
                i += 1;
            }
            continue;
        }
        // Block comment
        if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
            block_depth = 1;
            out.push_str("  ");
            i += 2;
            continue;
        }
        // Raw string: r"...", r#"..."#, br#"..."#
        let raw_start = if b == b'r' {
            Some(i + 1)
        } else if b == b'b' && bytes.get(i + 1) == Some(&b'r') {
            Some(i + 2)
        } else {
            None
        };
        if let Some(mut j) = raw_start
            && (i == 0 || !is_rust_ident_byte(bytes[i - 1]))
        {
            let mut hashes = 0usize;
            while bytes.get(j) == Some(&b'#') {
                hashes += 1;
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                let start_i = i;
                i = j + 1;
                for _ in start_i..i {
                    out.push(' ');
                }
                while i < bytes.len() {
                    if bytes[i] == b'"'
                        && i + hashes < bytes.len()
                        && bytes[i + 1..=i + hashes].iter().all(|&h| h == b'#')
                    {
                        for _ in 0..=hashes {
                            out.push(' ');
                        }
                        i += 1 + hashes;
                        break;
                    }
                    if bytes[i] == b'\n' {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                    i += 1;
                }
                continue;
            }
        }
        // Regular string literal (or b"...")
        if b == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                let sb = bytes[i];
                if sb == b'\\' {
                    out.push(' ');
                    if let Some(&next) = bytes.get(i + 1) {
                        out.push(if next == b'\n' { '\n' } else { ' ' });
                        i += 2;
                    } else {
                        i += 1;
                    }
                } else if sb == b'"' {
                    out.push(' ');
                    i += 1;
                    break;
                } else {
                    out.push(if sb == b'\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
            continue;
        }
        // Char literal (avoid confusing lifetimes like 'a)
        if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < bytes.len() && bytes[j] != b'\'' && bytes[j] != b'\n' && j - i <= 12 {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'\'') {
                    for _ in i..=j {
                        out.push(' ');
                    }
                    i = j + 1;
                    continue;
                }
            } else if bytes.get(i + 2) == Some(&b'\'') {
                out.push_str("   ");
                i += 3;
                continue;
            }
        }
        let Some(ch) = src[i..].chars().next() else {
            break;
        };
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn check_cleanroom_assets(repo_root: &Path, errors: &mut Vec<String>) {
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "target",
        "dist",
        ".srx",
        "shulni",
        "prangri",
        "gateway",
        "hub",
        "catalog",
        "node_modules",
    ];
    const BANNED_EXTS: &[&str] = &[
        "pdf", "ttf", "otf", "woff", "woff2", "pptx", "mp4", "webm", "opus", "mp3", "wav",
    ];
    let mut banned_files = Vec::new();
    walk_cleanroom_files(
        repo_root,
        repo_root,
        0,
        SKIP_DIRS,
        BANNED_EXTS,
        &mut banned_files,
    );
    banned_files.sort();
    for rel in banned_files {
        errors.push(format!(
            "Forbidden binary asset '{rel}' (PDF, font, deck, audio, and video binaries are excluded from Git under P-01/P-06)."
        ));
    }

    let deny_path = repo_root.join("deny.toml");
    if deny_path.is_file()
        && let Ok(content) = fs::read_to_string(&deny_path)
    {
        let active: String = content
            .lines()
            .map(strip_toml_comment)
            .collect::<Vec<_>>()
            .join("\n");
        if active.contains("[bans]") {
            if !active.contains("unknown-git = \"deny\"") {
                errors.push("deny.toml must enforce `unknown-git = \"deny\"` (P-01).".to_owned());
            }
            for crate_name in [
                "openssl-sys",
                "native-tls",
                "onig",
                "uniffi",
                "cbindgen",
                "mupdf",
                "espeak-rs",
                "gtk4-sys",
                "webkit2gtk-sys",
                "fltk-sys",
            ] {
                let needle = format!("crate = \"{crate_name}\"");
                if !active.contains(&needle) {
                    errors.push(format!("deny.toml [bans] must deny `{crate_name}` (P-01)."));
                }
            }
            if !active.contains("crate = \"zlib-rs\", allow = [\"Zlib\"]") {
                errors.push(
                    "deny.toml must scope `zlib-rs` strictly to `allow = [\"Zlib\"]` (P-01)."
                        .to_owned(),
                );
            }
        }
    }
}

fn walk_cleanroom_files(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    skip_dirs: &[&str],
    banned_exts: &[&str],
    out: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if skip_dirs.contains(&name) || path.join(".git").exists() {
                continue;
            }
            walk_cleanroom_files(repo_root, &path, depth + 1, skip_dirs, banned_exts, out);
        } else if file_type.is_file()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && banned_exts.contains(&ext.to_ascii_lowercase().as_str())
        {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

fn check_toml_files(repo_root: &Path, errors: &mut Vec<String>) {
    for rel in [
        "VERSION",
        "deny.toml",
        ".srx/ste-glossary.toml",
        "rust-toolchain.toml",
    ] {
        let path = repo_root.join(rel);
        let Ok(content) = fs::read_to_string(&path) else {
            errors.push(format!("Missing or unreadable file '{rel}'."));
            continue;
        };
        if content.trim().is_empty() {
            errors.push(format!("File '{rel}' is empty."));
            continue;
        }
        if rel.ends_with(".toml")
            && let Err(msg) = check_toml_balance(&content)
        {
            errors.push(format!("Invalid TOML structure in '{rel}': {msg}"));
        }
    }
}

fn check_toml_balance(text: &str) -> Result<(), String> {
    let mut bracket_depth: i32 = 0;
    let mut brace_depth: i32 = 0;
    let mut in_ml_basic = false;
    let mut in_ml_literal = false;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let bytes = raw_line.as_bytes();
        let mut i = 0;
        let mut in_basic = false;
        let mut in_literal = false;
        while i < bytes.len() {
            let b = bytes[i];
            if in_ml_basic {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if i + 2 < bytes.len() && b == b'"' && bytes[i + 1] == b'"' && bytes[i + 2] == b'"'
                {
                    in_ml_basic = false;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_ml_literal {
                if i + 2 < bytes.len()
                    && b == b'\''
                    && bytes[i + 1] == b'\''
                    && bytes[i + 2] == b'\''
                {
                    in_ml_literal = false;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if in_basic {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    in_basic = false;
                }
                i += 1;
                continue;
            }
            if in_literal {
                if b == b'\'' {
                    in_literal = false;
                }
                i += 1;
                continue;
            }
            if b == b'#' {
                break;
            }
            if b == b'"' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'"' && bytes[i + 2] == b'"' {
                    in_ml_basic = true;
                    i += 3;
                    continue;
                }
                in_basic = true;
            } else if b == b'\'' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'\'' && bytes[i + 2] == b'\'' {
                    in_ml_literal = true;
                    i += 3;
                    continue;
                }
                in_literal = true;
            } else if b == b'[' {
                bracket_depth += 1;
            } else if b == b']' {
                bracket_depth -= 1;
                if bracket_depth < 0 {
                    return Err(format!("unmatched ']' at line {line_no}"));
                }
            } else if b == b'{' {
                brace_depth += 1;
            } else if b == b'}' {
                brace_depth -= 1;
                if brace_depth < 0 {
                    return Err(format!("unmatched '}}' at line {line_no}"));
                }
            }
            i += 1;
        }
        if in_basic || in_literal {
            return Err(format!("unclosed quote at line {line_no}"));
        }
    }
    if in_ml_basic || in_ml_literal {
        return Err("unclosed multiline string".to_owned());
    }
    if bracket_depth != 0 {
        return Err("unclosed '['".to_owned());
    }
    if brace_depth != 0 {
        return Err("unclosed '{'".to_owned());
    }
    Ok(())
}

fn check_wxs_manifest(repo_root: &Path, errors: &mut Vec<String>) {
    let rel = "scripts/sharbh.wxs";
    let path = repo_root.join(rel);
    let Ok(content) = fs::read_to_string(&path) else {
        errors.push(format!("Missing or unreadable WiX manifest '{rel}'."));
        return;
    };
    let trimmed = content.trim();
    if !trimmed.contains("<Wix") || !trimmed.contains("</Wix>") {
        errors.push(format!(
            "WiX manifest '{rel}' must contain <Wix> and </Wix> tags."
        ));
    }
    if crate::package::has_desktop_crates(repo_root) {
        for bin in crate::package::V01_DESKTOP_BINS {
            let needle = format!("$(var.SourceDir)\\{bin}.exe");
            if !content.contains(&needle) {
                errors.push(format!(
                    "WiX manifest '{rel}' is missing desktop binary '{bin}.exe'."
                ));
            }
        }
        for font in crate::package::DESKTOP_SIDECAR_FONT_FILES {
            let needle = format!("$(var.SourceDir)\\fonts\\{font}");
            if !content.contains(&needle) {
                errors.push(format!(
                    "WiX manifest '{rel}' is missing sidecar font 'fonts\\{font}'."
                ));
            }
        }
    }
}

const MAX_SHOP_CATALOG_BYTES: u64 = 64 * 1024;

fn check_brand_svgs(repo_root: &Path, errors: &mut Vec<String>) {
    check_svg_dir(repo_root, "brand/assets", true, errors);
    check_svg_dir(repo_root, "brand/print", false, errors);
    check_svg_dir(repo_root, "pitch/assets", false, errors);
}

fn check_journey_svgs(repo_root: &Path, errors: &mut Vec<String>) {
    let rel_dir = "journeys/generated/svg";
    let dir = repo_root.join(rel_dir);
    if matches!(
        fs::symlink_metadata(&dir),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    ) {
        return;
    }
    check_svg_dir(repo_root, rel_dir, true, errors);
}

fn has_forbidden_svg_tag(lower: &str, tag: &str) -> bool {
    let bytes = lower.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'/' {
                i = j + 1;
                continue;
            }
            let name_start = j;
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || matches!(bytes[j], b':' | b'_' | b'-'))
            {
                j += 1;
            }
            let raw_name = &bytes[name_start..j];
            let local = raw_name
                .iter()
                .rposition(|&b| b == b':')
                .map_or(raw_name, |pos| &raw_name[pos + 1..]);
            if local == tag_bytes
                && bytes
                    .get(j)
                    .is_some_and(|b| b.is_ascii_whitespace() || matches!(b, b'/' | b'>'))
            {
                return true;
            }
            i = j;
            continue;
        }
        i += 1;
    }
    false
}

fn has_forbidden_svg_attr(lower: &str, attr: &str) -> bool {
    let bytes = lower.as_bytes();
    let attr_bytes = attr.as_bytes();
    let mut i = 0usize;
    while i + attr_bytes.len() <= bytes.len() {
        if &bytes[i..i + attr_bytes.len()] == attr_bytes {
            let prev_ok = i > 0 && bytes[i - 1].is_ascii_whitespace();
            if prev_ok {
                let mut j = i + attr_bytes.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'=') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_protocol_relative_svg_url(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    for attr in ["href", "xlink:href", "src"] {
        let ab = attr.as_bytes();
        let mut i = 0usize;
        while i + ab.len() <= bytes.len() {
            if &bytes[i..i + ab.len()] == ab && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                let mut j = i + ab.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'=') {
                    j += 1;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        if bytes.get(j..j + 2) == Some(b"//") {
                            return true;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    let mut i = 0usize;
    while i + 4 <= bytes.len() {
        if &bytes[i..i + 4] == b"url(" {
            let mut j = i + 4;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if matches!(bytes.get(j), Some(b'"' | b'\'')) {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
            }
            if bytes.get(j..j + 2) == Some(b"//") {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn check_svg_dir(repo_root: &Path, rel_dir: &str, require_dir: bool, errors: &mut Vec<String>) {
    let dir = repo_root.join(rel_dir);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.file_type().is_symlink() => {
            errors.push(format!("SVG directory '{rel_dir}' cannot be a symlink."));
            return;
        }
        Ok(m) if !m.file_type().is_dir() => {
            errors.push(format!("SVG path '{rel_dir}' must be a directory."));
            return;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if require_dir {
                errors.push(format!("Missing {rel_dir} directory."));
            }
            return;
        }
        Err(e) => {
            errors.push(format!("Cannot inspect {rel_dir} directory: {e}."));
            return;
        }
        Ok(_) => {}
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        errors.push(format!("Cannot read {rel_dir} directory."));
        return;
    };
    let mut svgs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("svg") {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown.svg")
            .to_owned();
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(format!("Symlinked SVG is forbidden in {rel_dir}/{name}."));
            }
            Ok(meta) if meta.is_file() => {
                svgs.push((name, path));
            }
            _ => {
                errors.push(format!("Cannot inspect {rel_dir}/{name}."));
            }
        }
    }
    svgs.sort_by(|a, b| a.0.cmp(&b.0));
    if require_dir && svgs.is_empty() {
        errors.push(format!("No SVG files found in {rel_dir}."));
        return;
    }
    for (name, path) in svgs {
        let content = match crate::dispatch::read_regular_utf8_capped(&path, MAX_SVG_FILE_BYTES) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("Cannot read SVG {rel_dir}/{name}: {e}"));
                continue;
            }
        };
        let trimmed = content.trim();
        let has_open = trimmed.starts_with("<svg")
            || (trimmed.starts_with("<?xml") && trimmed.contains("<svg"));
        let has_close = trimmed.ends_with("</svg>");
        if !has_open || !has_close {
            errors.push(format!(
                "Invalid SVG wrapper in {rel_dir}/{name} (expected <svg ...>...</svg>)."
            ));
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        for forbidden in [
            "<script",
            "<!doctype",
            "<!entity",
            "<!element",
            "<![cdata[",
            "<foreignobject",
            "javascript:",
            "vbscript:",
            "data:",
            "https://",
            "<?xml-stylesheet",
        ] {
            if lower.contains(forbidden) {
                errors.push(format!(
                    "Forbidden SVG construct '{forbidden}' in {rel_dir}/{name}."
                ));
            }
        }
        for tag in [
            "iframe",
            "object",
            "embed",
            "animate",
            "animatetransform",
            "animatemotion",
            "animatecolor",
            "set",
        ] {
            if has_forbidden_svg_tag(&lower, tag) {
                errors.push(format!(
                    "Forbidden SVG element '<{tag}>' in {rel_dir}/{name}."
                ));
            }
        }
        if has_forbidden_svg_attr(&lower, "srcdoc") {
            errors.push(format!(
                "Forbidden SVG attribute 'srcdoc' in {rel_dir}/{name}."
            ));
        }
        if has_protocol_relative_svg_url(&lower) {
            errors.push(format!(
                "Forbidden protocol-relative URL in {rel_dir}/{name}."
            ));
        }
        let cleaned_http = lower
            .replace("http://www.w3.org/2000/svg", "")
            .replace("http://www.w3.org/1999/xlink", "");
        if cleaned_http.contains("http://") {
            errors.push(format!(
                "Forbidden external http:// URL in {rel_dir}/{name}."
            ));
        }
        if has_inline_svg_event_handler(&lower) {
            errors.push(format!(
                "Forbidden inline SVG event handler in {rel_dir}/{name}."
            ));
        }
    }
}

fn unquote_yaml_scalar(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn contains_forbidden_shop_prefix(title: &str) -> Option<&'static str> {
    const FORBIDDEN: &[&str] = &["srx", "srxd", "sn", "pn", "prx", "pg"];
    for token in title.split(|c: char| !c.is_ascii_alphanumeric()) {
        if token.is_empty() {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        if let Some(&hit) = FORBIDDEN.iter().find(|&&p| lower == p) {
            return Some(hit);
        }
    }
    None
}

#[derive(Default)]
struct ShopSku {
    id: String,
    pillar: String,
    title: String,
    register: String,
    master_svg: String,
}

fn validate_shop_sku(
    repo_root: &Path,
    sku: &ShopSku,
    seen_ids: &mut std::collections::BTreeSet<String>,
    pillar_statuses: &std::collections::BTreeMap<String, String>,
    errors: &mut Vec<String>,
) {
    if sku.id.is_empty() {
        errors.push("brand/shop/catalog.yaml SKU is missing non-empty id.".to_owned());
        return;
    }
    if !seen_ids.insert(sku.id.clone()) {
        errors.push(format!(
            "brand/shop/catalog.yaml has duplicate SKU id '{}'.",
            sku.id
        ));
    }
    if sku.pillar.is_empty() {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' is missing pillar.",
            sku.id
        ));
    } else if matches!(sku.pillar.as_str(), "shulni" | "prangri")
        && pillar_statuses.get(&sku.pillar).map(String::as_str) == Some("gated_m4")
    {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' targets '{}' while pillar status is 'gated_m4' (ADR-0020).",
            sku.id, sku.pillar
        ));
    }
    if sku.register != "Register A" {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' must use register 'Register A' (got '{}').",
            sku.id, sku.register
        ));
    }
    if let Some(prefix) = contains_forbidden_shop_prefix(&sku.title) {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' title contains forbidden prefix token '{prefix}'.",
            sku.id
        ));
    }
    let svg = sku.master_svg.as_str();
    if !svg.starts_with("brand/print/")
        || !svg.ends_with(".svg")
        || svg.contains("..")
        || svg.contains('\\')
    {
        errors.push(format!(
            "brand/shop/catalog.yaml SKU '{}' master_svg '{svg}' must be a clean relative brand/print/*.svg path.",
            sku.id
        ));
    } else {
        let svg_path = repo_root.join(svg);
        match fs::symlink_metadata(&svg_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                errors.push(format!(
                    "brand/shop/catalog.yaml SKU '{}' master_svg '{svg}' must not be a symlink.",
                    sku.id
                ));
            }
            Ok(meta) if meta.is_file() => {}
            _ => {
                errors.push(format!(
                    "brand/shop/catalog.yaml SKU '{}' master_svg '{svg}' does not exist as a regular file.",
                    sku.id
                ));
            }
        }
    }
}

fn check_shop_catalog(repo_root: &Path, errors: &mut Vec<String>) {
    let shop_dir = repo_root.join("brand/shop");
    if !shop_dir.exists() {
        return;
    }
    let Ok(entries) = fs::read_dir(&shop_dir) else {
        errors.push("Cannot read brand/shop directory.".to_owned());
        return;
    };
    let mut found_catalog = false;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "catalog.yaml" {
            found_catalog = true;
        } else {
            errors.push(format!(
                "Unexpected entry 'brand/shop/{name}'; brand/shop/ may contain only catalog.yaml."
            ));
        }
    }
    if !found_catalog {
        errors.push("Missing brand/shop/catalog.yaml.".to_owned());
        return;
    }

    let catalog_path = shop_dir.join("catalog.yaml");
    let Ok(meta) = fs::symlink_metadata(&catalog_path) else {
        errors.push("Cannot inspect brand/shop/catalog.yaml.".to_owned());
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        errors.push("brand/shop/catalog.yaml must be a regular non-symlink file.".to_owned());
        return;
    }
    if meta.len() > MAX_SHOP_CATALOG_BYTES {
        errors.push(format!(
            "brand/shop/catalog.yaml exceeds size cap ({} > {MAX_SHOP_CATALOG_BYTES} bytes).",
            meta.len()
        ));
        return;
    }
    let Ok(text) = fs::read_to_string(&catalog_path) else {
        errors.push("Cannot read brand/shop/catalog.yaml as UTF-8.".to_owned());
        return;
    };

    const BANNED_KEYS: &[&str] = &[
        "price",
        "price_usd",
        "price_inr",
        "price_eur",
        "unit_price",
        "stock",
        "stock_count",
        "inventory",
        "qty",
        "quantity",
    ];
    let mut schema_version: Option<String> = None;
    let mut launch_state: Option<String> = None;
    let mut checkout_origin: Option<String> = None;
    let mut section = String::new();
    let mut active_pillar: Option<String> = None;
    let mut pillar_statuses: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut skus: Vec<ShopSku> = Vec::new();
    let mut current_sku: Option<ShopSku> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.contains('\t') {
            errors.push(format!(
                "brand/shop/catalog.yaml:{line_no} contains forbidden tab indentation."
            ));
        }
        if raw_line.chars().any(is_bidi_control) {
            errors.push(format!(
                "brand/shop/catalog.yaml:{line_no} contains forbidden control, invisible, or Unicode BiDi character."
            ));
        }
        let code = strip_toml_comment(raw_line).trim_end();
        if code.trim().is_empty() {
            continue;
        }
        for currency in ['$', '₹', '€', '£'] {
            if code.contains(currency) {
                errors.push(format!(
                    "brand/shop/catalog.yaml:{line_no} contains forbidden currency symbol '{currency}'."
                ));
            }
        }
        let indent = code.len() - code.trim_start_matches(' ').len();
        let trimmed = code.trim();
        let kv_line = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if let Some((raw_key, raw_val)) = kv_line.split_once(':') {
            let key = raw_key.trim();
            if BANNED_KEYS.contains(&key) {
                errors.push(format!(
                    "brand/shop/catalog.yaml:{line_no} contains forbidden live commerce key '{key}'."
                ));
            }
            let val = unquote_yaml_scalar(raw_val).to_owned();
            if indent == 0 {
                if let Some(sku) = current_sku.take() {
                    skus.push(sku);
                }
                section = key.to_owned();
                active_pillar = None;
                match key {
                    "schema_version" => schema_version = Some(val),
                    "launch_state" => launch_state = Some(val),
                    "checkout_origin" => checkout_origin = Some(val),
                    _ => {}
                }
            } else if section == "pillars" {
                if indent == 2 {
                    active_pillar = Some(key.to_owned());
                } else if indent == 4
                    && key == "status"
                    && let Some(pillar) = active_pillar.as_ref()
                {
                    pillar_statuses.insert(pillar.clone(), val);
                }
            } else if section == "skus" {
                if indent == 2 && trimmed.starts_with("- ") && key == "id" {
                    if let Some(sku) = current_sku.take() {
                        skus.push(sku);
                    }
                    current_sku = Some(ShopSku {
                        id: val,
                        ..ShopSku::default()
                    });
                } else if indent == 4
                    && let Some(sku) = current_sku.as_mut()
                {
                    match key {
                        "id" => sku.id = val,
                        "pillar" => sku.pillar = val,
                        "title" => sku.title = val,
                        "register" => sku.register = val,
                        "master_svg" => sku.master_svg = val,
                        _ => {}
                    }
                }
            }
        }
    }
    if let Some(sku) = current_sku.take() {
        skus.push(sku);
    }

    if schema_version.as_deref() != Some("1") {
        errors.push(format!(
            "brand/shop/catalog.yaml must set schema_version: 1 (got {:?}).",
            schema_version
        ));
    }
    if checkout_origin.as_deref() != Some("https://sharbh.shop") {
        errors.push(format!(
            "brand/shop/catalog.yaml checkout_origin must be 'https://sharbh.shop' (got {:?}).",
            checkout_origin
        ));
    }
    let version = fs::read_to_string(repo_root.join("VERSION"))
        .ok()
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if version.starts_with("0.0.") && launch_state.as_deref() != Some("staged") {
        errors.push(format!(
            "brand/shop/catalog.yaml must keep launch_state: staged during VERSION {version} (got {:?}).",
            launch_state
        ));
    }
    if skus.is_empty() {
        errors.push("brand/shop/catalog.yaml must declare at least one SKU.".to_owned());
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    for sku in &skus {
        validate_shop_sku(repo_root, sku, &mut seen_ids, &pillar_statuses, errors);
    }
}

fn has_inline_svg_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 3 < bytes.len() {
        if (bytes[i].is_ascii_whitespace() || matches!(bytes[i], b'/' | b'"' | b'\''))
            && bytes[i + 1] == b'o'
            && bytes[i + 2] == b'n'
        {
            let mut j = i + 3;
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            let after_ident = j;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if after_ident > start && bytes.get(j) == Some(&b'=') {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn check_git_hooks(repo_root: &Path, errors: &mut Vec<String>) {
    for name in crate::hook::HOOK_NAMES {
        let rel = format!(".githooks/{name}");
        let path = repo_root.join(&rel);
        let Ok(content) = fs::read_to_string(&path) else {
            errors.push(format!("Missing Git hook '{rel}'."));
            continue;
        };
        if !content.contains("cargo xtask hook") && !content.contains("srx-xtask hook") {
            errors.push(format!(
                "Git hook '{rel}' must delegate to 'cargo xtask hook' or 'srx-xtask hook'."
            ));
        }
    }
}

fn check_allowed_signers(repo_root: &Path, errors: &mut Vec<String>) {
    let path = repo_root.join(".srx/allowed_signers");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        errors.push("Missing required .srx/allowed_signers file.".to_owned());
        return;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        errors.push(".srx/allowed_signers must be a regular file (not a symlink).".to_owned());
        return;
    }
    let Ok(content) = fs::read_to_string(&path) else {
        errors.push("Cannot read .srx/allowed_signers.".to_owned());
        return;
    };
    if content.to_ascii_lowercase().contains("private key") {
        errors.push(".srx/allowed_signers must never contain a private key.".to_owned());
    }
    if content
        .chars()
        .any(|c| (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_bidi_control(c))
    {
        errors.push(
            ".srx/allowed_signers must not contain control, invisible, or Unicode BiDi characters."
                .to_owned(),
        );
    }
    for required in ["sarvex@sharbh", "namespaces=\"file,git\"", "ssh-ed25519 "] {
        if !content.contains(required) {
            errors.push(format!(
                ".srx/allowed_signers missing required entry '{required}'."
            ));
        }
    }
    const RETIRED_CI_KEY: &str =
        "AAAAC3NzaC1lZDI1NTE5AAAAIFT4YLf2P+HKJipB0rJGdey15CWgiO5mDYHEycHkpEXP";
    let active_lines: String = content
        .lines()
        .map(|l| l.split('#').next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    if active_lines.contains(RETIRED_CI_KEY) {
        errors.push(".srx/allowed_signers contains retired CI signing key.".to_owned());
    }
}

fn check_codeowners(repo_root: &Path, errors: &mut Vec<String>) {
    let co_path = repo_root.join(".github/CODEOWNERS");
    let root_manifest = repo_root.join("Cargo.toml");
    let is_workspace = fs::read_to_string(&root_manifest)
        .map(|c| {
            c.lines()
                .map(strip_toml_comment)
                .any(|l| l.trim() == "[workspace]")
        })
        .unwrap_or(false);
    let meta = match fs::symlink_metadata(&co_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if is_workspace {
                errors.push("Missing required .github/CODEOWNERS file.".to_owned());
            }
            return;
        }
        Err(e) => {
            errors.push(format!("Cannot inspect .github/CODEOWNERS: {e}."));
            return;
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        errors.push(".github/CODEOWNERS must be a regular non-symlink file.".to_owned());
        return;
    }
    let Ok(content) = crate::dispatch::read_regular_utf8_capped(&co_path, MAX_MANIFEST_BYTES)
    else {
        errors.push("Cannot read .github/CODEOWNERS.".to_owned());
        return;
    };
    const REQUIRED_LOCKS: &[&str] = &[
        "/LICENSE",
        "/NOTICE",
        "/DCO",
        "/TRADEMARKS.md",
        "/REUSE.toml",
        "/SECURITY.md",
        "/GOVERNANCE.md",
        "/.srx/allowed_signers",
        "/.github/workflows/",
        "/vendor/",
        "**/build.rs",
    ];
    let entries: Vec<&str> = content
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    for lock in REQUIRED_LOCKS {
        if !entries.contains(lock) {
            errors.push(format!(
                ".github/CODEOWNERS missing required sovereignty path lock '{lock}'."
            ));
        }
    }
}

pub const ALLOWED_SUBMODULES: &[(&str, &str)] = &[
    ("shulni", "https://github.com/SharbhDev/shulni.git"),
    ("prangri", "https://github.com/SharbhDev/prangri.git"),
    ("gateway", "https://github.com/SharbhDev/gateway.git"),
    ("hub", "https://github.com/SharbhDev/hub.git"),
    ("catalog", "https://github.com/SharbhDev/catalog.git"),
];

fn strip_git_config_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b'#' || b == b';' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn find_git_section_close(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b']' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn unescape_git_quoted(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn parse_gitmodules_header(header: &str) -> Option<String> {
    let trimmed = header.trim();
    if let Some(dot_pos) = trimmed.find('.') {
        let first_ws = trimmed.find(char::is_whitespace).unwrap_or(usize::MAX);
        if dot_pos < first_ws {
            let section = trimmed[..dot_pos].trim().to_ascii_lowercase();
            if section == "submodule" {
                let name = trimmed[dot_pos + 1..].trim();
                if !name.is_empty() {
                    return Some(name.to_owned());
                }
            }
            return None;
        }
    }
    let split_idx = trimmed.find(char::is_whitespace)?;
    let section = trimmed[..split_idx].to_ascii_lowercase();
    if section != "submodule" {
        return None;
    }
    let rest = trimmed[split_idx..].trim();
    let inner = rest.strip_prefix('"')?.strip_suffix('"')?;
    Some(unescape_git_quoted(inner))
}

fn parse_gitmodules_kv(
    line: &str,
    current_path: &mut Option<String>,
    current_url: &mut Option<String>,
) {
    let Some((k, v)) = line.split_once('=') else {
        return;
    };
    let key = k.trim().to_ascii_lowercase();
    let raw_val = v.trim();
    let val = if raw_val.len() >= 2 && raw_val.starts_with('"') && raw_val.ends_with('"') {
        unescape_git_quoted(&raw_val[1..raw_val.len() - 1])
    } else {
        raw_val.to_owned()
    };
    match key.as_str() {
        "path" => *current_path = Some(val),
        "url" => *current_url = Some(val),
        _ => {}
    }
}

pub fn check_gitmodules_allowlist(repo_root: &Path, errors: &mut Vec<String>) {
    let path = repo_root.join(".gitmodules");
    match fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => {
            errors.push(".gitmodules cannot be a symlink.".to_owned());
            return;
        }
        Ok(m) if !m.file_type().is_file() => {
            errors.push(".gitmodules must be a regular file.".to_owned());
            return;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("Cannot inspect .gitmodules: {e}."));
            return;
        }
        Ok(_) => {}
    }
    let content = match crate::dispatch::read_regular_utf8_capped(&path, MAX_GITMODULES_BYTES) {
        Ok(c) => c,
        Err(e) => {
            errors.push(format!("Cannot read .gitmodules: {e}"));
            return;
        }
    };
    let mut current_name: Option<String> = None;
    let mut current_path: Option<String> = None;
    let mut current_url: Option<String> = None;
    let mut found: Vec<(String, String, String)> = Vec::new();
    let flush = |name: &mut Option<String>,
                 spath: &mut Option<String>,
                 url: &mut Option<String>,
                 out: &mut Vec<(String, String, String)>| {
        if let Some(n) = name.take() {
            out.push((
                n,
                spath.take().unwrap_or_default(),
                url.take().unwrap_or_default(),
            ));
        } else {
            spath.take();
            url.take();
        }
    };
    for raw in content.lines() {
        let line = strip_git_config_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[')
            && let Some(close_idx) = find_git_section_close(line)
        {
            flush(
                &mut current_name,
                &mut current_path,
                &mut current_url,
                &mut found,
            );
            current_name = parse_gitmodules_header(&line[1..close_idx]);
            let rest = line[close_idx + 1..].trim();
            if current_name.is_some() && rest.contains('=') {
                parse_gitmodules_kv(rest, &mut current_path, &mut current_url);
            }
            continue;
        }
        if current_name.is_some() {
            parse_gitmodules_kv(line, &mut current_path, &mut current_url);
        }
    }
    flush(
        &mut current_name,
        &mut current_path,
        &mut current_url,
        &mut found,
    );
    let mut seen_names = std::collections::BTreeSet::new();
    for (name, spath, url) in &found {
        if !seen_names.insert(name.clone()) {
            errors.push(format!("Duplicate submodule '{name}' in .gitmodules."));
            continue;
        }
        let allowed = ALLOWED_SUBMODULES
            .iter()
            .any(|(an, au)| an == name && an == spath && au == url);
        if !allowed {
            errors.push(format!(
                "Disallowed submodule '{name}' (path='{spath}', url='{url}') in .gitmodules."
            ));
        }
    }
}

#[cfg(test)]
mod gitmodules_tests {
    use super::check_gitmodules_allowlist;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn allows_only_sharbhdev_https_submodules() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-gm-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"shulni\"]\n  path = shulni\n  url = https://github.com/SharbhDev/shulni.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"zed\"]\n  path = zed\n  url = https://github.com/zed-industries/zed.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert_eq!(errs.len(), 1);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

const PROHIBITED_ENTITLEMENT_TOKENS: &[&str] = &[
    "sharbh-enterprise",
    "check_entitlement",
    "license_expiry",
    "license_key_expired",
    "LicenseEnforcer",
    "MeterUsage",
    "RegisterUsage",
];

const ZERO_ENTITLEMENT_SUBMODULES: &[&str] = &["shulni", "prangri", "gateway", "hub", "catalog"];
const SELF_VALIDATOR_RELPATHS: &[&str] = &[
    "crates/srx-xtask/src/validate.rs",
    "shulni/crates/sn-xtask/src/gates.rs",
    "prangri/crates/pn-xtask/src/gates.rs",
];

pub fn check_zero_entitlement_boundary(repo_root: &Path, errors: &mut Vec<String>) {
    check_zero_entitlement_tree(repo_root, repo_root, errors);
    for sub in ZERO_ENTITLEMENT_SUBMODULES {
        let sub_root = repo_root.join(sub);
        if is_non_empty_dir(&sub_root) {
            check_zero_entitlement_tree(repo_root, &sub_root, errors);
        }
    }
}

fn is_non_empty_dir(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    fs::read_dir(path)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

fn check_zero_entitlement_tree(repo_root: &Path, tree_root: &Path, errors: &mut Vec<String>) {
    let root_manifest = tree_root.join("Cargo.toml");
    if root_manifest.is_file()
        && let Ok(text) = fs::read_to_string(&root_manifest)
        && text.contains("sharbh-enterprise")
    {
        let rel = root_manifest
            .strip_prefix(repo_root)
            .unwrap_or(&root_manifest)
            .display();
        errors.push(format!(
            "Prohibited reference to 'sharbh-enterprise' in {rel}."
        ));
    }

    let crates_dir = tree_root.join("crates");
    match fs::symlink_metadata(&crates_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            let rel = crates_dir
                .strip_prefix(repo_root)
                .unwrap_or(&crates_dir)
                .display();
            errors.push(format!("Symlinked crates directory '{rel}' is forbidden."));
        }
        Ok(m) if m.file_type().is_dir() => {
            for manifest in read_crate_manifests(repo_root, &crates_dir, errors) {
                if let Ok(text) = fs::read_to_string(&manifest)
                    && text.contains("sharbh-enterprise")
                {
                    let rel = manifest
                        .strip_prefix(repo_root)
                        .unwrap_or(&manifest)
                        .display();
                    errors.push(format!(
                        "Prohibited reference to 'sharbh-enterprise' in {rel}."
                    ));
                }
            }
            walk_zero_entitlement_rs(repo_root, &crates_dir, &crates_dir, false, 0, errors);
        }
        _ => {}
    }

    let root_src = tree_root.join("src");
    if root_src.is_dir() {
        walk_zero_entitlement_rs(repo_root, &root_src, &root_src, true, 0, errors);
    }
}

fn read_crate_manifests(
    repo_root: &Path,
    crates_dir: &Path,
    errors: &mut Vec<String>,
) -> Vec<std::path::PathBuf> {
    let mut manifests = Vec::new();
    let Ok(entries) = fs::read_dir(crates_dir) else {
        return manifests;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(repo_root).unwrap_or(&path).display();
        let Ok(ft) = entry.file_type() else {
            errors.push(format!("Cannot inspect file type for {rel}."));
            continue;
        };
        if ft.is_symlink() {
            errors.push(format!("Symlinked crate entry '{rel}' is forbidden."));
            continue;
        }
        if !ft.is_dir() {
            continue;
        }
        let manifest = path.join("Cargo.toml");
        let manifest_rel = manifest
            .strip_prefix(repo_root)
            .unwrap_or(&manifest)
            .display();
        match fs::symlink_metadata(&manifest) {
            Ok(m) if m.file_type().is_symlink() => {
                errors.push(format!("Symlinked manifest '{manifest_rel}' is forbidden."));
            }
            Ok(m) if m.file_type().is_file() => {
                manifests.push(manifest);
            }
            Ok(_) => {
                errors.push(format!(
                    "Non-regular manifest '{manifest_rel}' is forbidden."
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                errors.push(format!("Cannot inspect manifest '{manifest_rel}': {e}."));
            }
        }
    }
    manifests.sort();
    manifests
}

fn is_self_validator(repo_root: &Path, path: &Path) -> bool {
    SELF_VALIDATOR_RELPATHS
        .iter()
        .any(|rel| path == repo_root.join(rel))
}

fn walk_zero_entitlement_rs(
    repo_root: &Path,
    scan_root: &Path,
    dir: &Path,
    already_in_src: bool,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some("target") {
                continue;
            }
            walk_zero_entitlement_rs(
                repo_root,
                scan_root,
                &path,
                already_in_src,
                depth + 1,
                errors,
            );
            continue;
        }
        if !meta.is_file() || path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if is_self_validator(repo_root, &path) {
            continue;
        }
        if !already_in_src {
            let Ok(rel) = path.strip_prefix(scan_root) else {
                continue;
            };
            if !rel.components().any(|c| c.as_os_str() == "src") {
                continue;
            }
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        for token in PROHIBITED_ENTITLEMENT_TOKENS {
            if text.contains(token) {
                let display = path.strip_prefix(repo_root).unwrap_or(&path).display();
                errors.push(format!(
                    "Prohibited commercial entitlement token '{token}' in {display}."
                ));
            }
        }
    }
}

fn check_trinity_nx_parity(repo_root: &Path, errors: &mut Vec<String>) {
    const CANON_CSS: &str = "crates/srx-site/assets/nx.css";
    const CANON_RS: &str = "crates/srx-site/src/nx.rs";
    let Ok(canon_css) = fs::read(repo_root.join(CANON_CSS)) else {
        return;
    };
    let Ok(canon_rs) = fs::read(repo_root.join(CANON_RS)) else {
        return;
    };
    let targets: &[(&str, &str, &str)] = &[
        (
            "prangri/Cargo.toml",
            "prangri/crates/pn-site/assets/nx.css",
            "prangri/crates/pn-site/src/core/nx.rs",
        ),
        (
            "shulni/Cargo.toml",
            "shulni/crates/sn-site/assets/nx.css",
            "shulni/crates/sn-site/src/nx.rs",
        ),
    ];
    for &(sentinel, css_rel, rs_rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        match fs::read(repo_root.join(css_rel)) {
            Ok(bytes) if bytes == canon_css => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity nx.css drift: '{css_rel}' differs from '{CANON_CSS}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{css_rel}': {e}")),
        }
        match fs::read(repo_root.join(rs_rel)) {
            Ok(bytes) if bytes == canon_rs => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity nx.rs drift: '{rs_rel}' differs from '{CANON_RS}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{rs_rel}': {e}")),
        }
    }
}

fn check_trinity_icon_ir_parity(repo_root: &Path, errors: &mut Vec<String>) {
    const CANON_DIR: &str = "crates/srx-icons/src";
    const FILES: &[&str] = &[
        "ir.rs",
        "ui_icons.rs",
        "file_icons.rs",
        "trinity_vectors.rs",
    ];
    let mut canonical = Vec::with_capacity(FILES.len());
    for &name in FILES {
        let Ok(bytes) = fs::read(repo_root.join(CANON_DIR).join(name)) else {
            return;
        };
        canonical.push((name, bytes));
    }
    let targets: &[(&str, &str)] = &[
        ("prangri/Cargo.toml", "prangri/crates/pn-site/src/icons"),
        ("shulni/Cargo.toml", "shulni/crates/sn-site/src/icons"),
    ];
    for &(sentinel, icons_rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        let icons_dir = repo_root.join(icons_rel);
        let any_present = FILES
            .iter()
            .any(|&name| fs::symlink_metadata(icons_dir.join(name)).is_ok());
        if !any_present {
            continue;
        }
        for (name, canon_bytes) in &canonical {
            let dst = icons_dir.join(name);
            let rel = format!("{icons_rel}/{name}");
            match fs::symlink_metadata(&dst) {
                Ok(m) if m.file_type().is_symlink() => errors.push(format!(
                    "Cross-Trinity icon IR mirror '{rel}' cannot be a symlink."
                )),
                Ok(_) => match fs::read(&dst) {
                    Ok(bytes) if bytes == *canon_bytes => {}
                    Ok(_) => errors.push(format!(
                        "Cross-Trinity icon IR drift: '{rel}' differs from '{CANON_DIR}/{name}'."
                    )),
                    Err(e) => errors.push(format!("Cannot read '{rel}': {e}")),
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => errors.push(format!(
                    "Cross-Trinity icon IR missing: '{rel}' required when mirror is present."
                )),
                Err(e) => errors.push(format!("Cannot inspect '{rel}': {e}")),
            }
        }
    }
}

fn check_trinity_og_card_parity(repo_root: &Path, errors: &mut Vec<String>) {
    const CANON: &str = "crates/srx-site/src/og_card.rs";
    let Ok(canonical) = fs::read(repo_root.join(CANON)) else {
        return;
    };
    let targets: &[(&str, &str)] = &[
        (
            "prangri/Cargo.toml",
            "prangri/crates/pn-site/src/core/og_card.rs",
        ),
        ("shulni/Cargo.toml", "shulni/crates/sn-site/src/og_card.rs"),
    ];
    for &(sentinel, rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        let path = repo_root.join(rel);
        if !path.exists() {
            continue;
        }
        match fs::read(&path) {
            Ok(bytes) if bytes == canonical => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity og_card.rs drift: '{rel}' differs from '{CANON}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{rel}': {e}")),
        }
    }
}

#[cfg(test)]
mod trinity_og_card_parity_tests {
    use super::check_trinity_og_card_parity;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn og_card_parity_passes_on_match_and_detects_drift() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!(
            "srx-og-card-parity-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let canon = dir.join("crates/srx-site/src/og_card.rs");
        fs::create_dir_all(canon.parent().ok_or("canonical og_card parent missing")?)?;
        fs::write(&canon, b"// og_card\n")?;

        // Uninitialized submodule skips cleanly.
        let mut errs = Vec::new();
        check_trinity_og_card_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Initialized submodule without mirror skips cleanly.
        fs::create_dir_all(dir.join("shulni"))?;
        fs::write(dir.join("shulni/Cargo.toml"), "[workspace]\n")?;
        let mut errs = Vec::new();
        check_trinity_og_card_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Byte-identical mirror passes.
        let mirror = dir.join("shulni/crates/sn-site/src/og_card.rs");
        fs::create_dir_all(mirror.parent().ok_or("mirror og_card parent missing")?)?;
        fs::write(&mirror, b"// og_card\n")?;
        let mut errs = Vec::new();
        check_trinity_og_card_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Drifted mirror fails.
        fs::write(&mirror, b"// drift\n")?;
        let mut errs = Vec::new();
        check_trinity_og_card_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("og_card.rs drift"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod trinity_icon_ir_parity_tests {
    use super::check_trinity_icon_ir_parity;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn icon_ir_parity_passes_on_match_and_detects_drift() -> Result<(), Box<dyn std::error::Error>>
    {
        let dir = std::env::temp_dir().join(format!(
            "srx-icon-ir-parity-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let canon = dir.join("crates/srx-icons/src");
        fs::create_dir_all(&canon)?;
        let files = [
            "ir.rs",
            "ui_icons.rs",
            "file_icons.rs",
            "trinity_vectors.rs",
        ];
        for name in files {
            fs::write(canon.join(name), format!("// {name}\n"))?;
        }

        // Uninitialized submodule skips cleanly.
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Initialized submodule without mirror dir yet skips cleanly.
        fs::create_dir_all(dir.join("shulni"))?;
        fs::write(dir.join("shulni/Cargo.toml"), "[workspace]\n")?;
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Complete byte-identical mirror passes.
        let mirror = dir.join("shulni/crates/sn-site/src/icons");
        fs::create_dir_all(&mirror)?;
        for name in files {
            fs::write(mirror.join(name), format!("// {name}\n"))?;
        }
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Drifted file fails.
        fs::write(mirror.join("ir.rs"), b"// drift\n")?;
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("icon IR drift"));

        // Missing file in partial mirror fails.
        fs::write(mirror.join("ir.rs"), b"// ir.rs\n")?;
        fs::remove_file(mirror.join("file_icons.rs"))?;
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("icon IR missing"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod trinity_nx_parity_tests {
    use super::check_trinity_nx_parity;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn nx_parity_passes_on_match_and_detects_drift() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-nx-parity-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("crates/srx-site/assets"))?;
        fs::create_dir_all(dir.join("crates/srx-site/src"))?;
        fs::write(dir.join("crates/srx-site/assets/nx.css"), b".nx{}\n")?;
        fs::write(dir.join("crates/srx-site/src/nx.rs"), b"pub fn ok() {}\n")?;

        // Skips uninitialized submodules cleanly.
        let mut errs = Vec::new();
        check_trinity_nx_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Matching submodule copies pass.
        fs::create_dir_all(dir.join("prangri/crates/pn-site/assets"))?;
        fs::create_dir_all(dir.join("prangri/crates/pn-site/src/core"))?;
        fs::write(dir.join("prangri/Cargo.toml"), "[workspace]\n")?;
        fs::write(dir.join("prangri/crates/pn-site/assets/nx.css"), b".nx{}\n")?;
        fs::write(
            dir.join("prangri/crates/pn-site/src/core/nx.rs"),
            b"pub fn ok() {}\n",
        )?;
        let mut errs = Vec::new();
        check_trinity_nx_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Drifted copy fails loudly.
        fs::write(
            dir.join("prangri/crates/pn-site/assets/nx.css"),
            b".drift{}\n",
        )?;
        let mut errs = Vec::new();
        check_trinity_nx_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("nx.css drift"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod zero_entitlement_tests {
    use super::check_zero_entitlement_boundary;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_zero_entitlement_boundary() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-ze-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let clean_src = dir.join("crates/srx-clean/src");
        let self_src = dir.join("crates/srx-xtask/src");
        fs::create_dir_all(&clean_src)?;
        fs::create_dir_all(&self_src)?;
        fs::write(dir.join("Cargo.toml"), "[workspace]\nmembers = []\n")?;
        fs::write(
            dir.join("crates/srx-clean/Cargo.toml"),
            "[package]\nname = \"srx-clean\"\n",
        )?;
        fs::write(clean_src.join("lib.rs"), "pub fn ok() -> bool { true }\n")?;
        fs::write(
            self_src.join("validate.rs"),
            "const X: &str = \"sharbh-enterprise check_entitlement MeterUsage\";\n",
        )?;

        let mut errs = Vec::new();
        check_zero_entitlement_boundary(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        #[cfg(unix)]
        {
            let outside = dir.join("outside_crate");
            fs::create_dir_all(&outside)?;
            fs::write(
                outside.join("Cargo.toml"),
                "[dependencies]\nsharbh-enterprise = \"0.1\"\n",
            )?;
            let linked_crate = dir.join("crates/srx-linked");
            std::os::unix::fs::symlink(&outside, &linked_crate)?;
            let mut link_errs = Vec::new();
            check_zero_entitlement_boundary(&dir, &mut link_errs);
            assert!(
                link_errs
                    .iter()
                    .any(|e| e.contains("Symlinked crate entry")),
                "expected fail-closed error for symlinked crate dir: {link_errs:?}"
            );
            let mut hygiene_errs = Vec::new();
            super::check_workspace_hygiene(&dir, &mut hygiene_errs);
            assert!(
                hygiene_errs
                    .iter()
                    .any(|e| e.contains("Symlinked crate entry")),
                "expected hygiene fail-closed error for symlinked crate dir: {hygiene_errs:?}"
            );
            fs::remove_file(&linked_crate)?;

            let sym_manifest_dir = dir.join("crates/srx-symmanifest");
            fs::create_dir_all(&sym_manifest_dir)?;
            std::os::unix::fs::symlink(
                outside.join("Cargo.toml"),
                sym_manifest_dir.join("Cargo.toml"),
            )?;
            let mut manifest_errs = Vec::new();
            check_zero_entitlement_boundary(&dir, &mut manifest_errs);
            assert!(
                manifest_errs
                    .iter()
                    .any(|e| e.contains("Symlinked manifest")),
                "expected fail-closed error for symlinked Cargo.toml: {manifest_errs:?}"
            );
            let mut hygiene_manifest_errs = Vec::new();
            super::check_workspace_hygiene(&dir, &mut hygiene_manifest_errs);
            assert!(
                hygiene_manifest_errs
                    .iter()
                    .any(|e| e.contains("Symlinked manifest")),
                "expected hygiene fail-closed error for symlinked Cargo.toml: {hygiene_manifest_errs:?}"
            );
            fs::remove_dir_all(&sym_manifest_dir)?;
        }

        let foo_src = dir.join("crates/srx-foo/src");
        fs::create_dir_all(&foo_src)?;
        fs::write(
            dir.join("crates/srx-foo/Cargo.toml"),
            "[dependencies]\nsharbh-enterprise = \"0.1\"\n",
        )?;
        fs::write(
            foo_src.join("lib.rs"),
            "pub fn check_entitlement() {}\npub struct MeterUsage;\n",
        )?;

        let mut errs = Vec::new();
        check_zero_entitlement_boundary(&dir, &mut errs);
        assert_eq!(errs.len(), 3, "expected 3 errors, got: {errs:?}");

        // Clean submodule self-validators are not flagged, while hub leaks are caught.
        let sn_gates = dir.join("shulni/crates/sn-xtask/src");
        let pn_gates = dir.join("prangri/crates/pn-xtask/src");
        fs::create_dir_all(&sn_gates)?;
        fs::create_dir_all(&pn_gates)?;
        fs::write(
            sn_gates.join("gates.rs"),
            "const X: &str = \"sharbh-enterprise MeterUsage\";\n",
        )?;
        fs::write(
            pn_gates.join("gates.rs"),
            "const X: &str = \"sharbh-enterprise LicenseEnforcer\";\n",
        )?;
        let hub_src = dir.join("hub/crates/srx-hub/src");
        fs::create_dir_all(&hub_src)?;
        fs::write(
            dir.join("hub/Cargo.toml"),
            "[dependencies]\nsharbh-enterprise = \"0.1\"\n",
        )?;
        fs::write(hub_src.join("lib.rs"), "pub struct RegisterUsage;\n")?;
        let gateway_src = dir.join("gateway/src");
        fs::create_dir_all(&gateway_src)?;
        fs::write(gateway_src.join("lib.rs"), "pub struct MeterUsage;\n")?;

        let mut errs = Vec::new();
        check_zero_entitlement_boundary(&dir, &mut errs);
        assert_eq!(errs.len(), 6, "expected 6 errors, got: {errs:?}");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

const FORBIDDEN_GITHUB_EXTS: &[&str] = &[
    ".py", ".js", ".mjs", ".cjs", ".ts", ".sh", ".bash", ".ps1", ".rb", ".pl", ".php",
];

const FORBIDDEN_WORKFLOW_INTERPS: &[&str] =
    &["python", "python3", "py", "node", "ruby", "perl", "php"];

fn check_github_script_policy(repo_root: &Path, errors: &mut Vec<String>) {
    let gh_dir = repo_root.join(".github");
    match fs::symlink_metadata(&gh_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            errors.push(".github directory cannot be a symlink.".to_owned());
            return;
        }
        Ok(m) if !m.file_type().is_dir() => {
            errors.push(".github path must be a directory.".to_owned());
            return;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
        Err(e) => {
            errors.push(format!("Cannot inspect .github directory: {e}."));
            return;
        }
        Ok(_) => {}
    }
    let mut forbidden_files = Vec::new();
    let mut workflow_files = Vec::new();
    walk_github_files(
        repo_root,
        &gh_dir,
        0,
        &mut forbidden_files,
        &mut workflow_files,
        errors,
    );
    forbidden_files.sort();
    for rel in forbidden_files {
        errors.push(format!(
            "Forbidden script file '{rel}' under .github/. Use pure Rust in crates/srx-xtask or crates/srx-flow."
        ));
    }
    workflow_files.sort();
    for rel in workflow_files {
        let abs = repo_root.join(&rel);
        let content = match crate::dispatch::read_regular_utf8_capped(&abs, MAX_MANIFEST_BYTES) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("Cannot read workflow '{rel}': {e}"));
                continue;
            }
        };
        check_workflow_yaml(&rel, &content, errors);
    }
}

fn walk_github_files(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    forbidden_files: &mut Vec<String>,
    workflow_files: &mut Vec<String>,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory nesting exceeded {MAX_WALK_DEPTH} under {}",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("Cannot read {}", dir.display()));
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            let rel = path
                .strip_prefix(repo_root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            errors.push(format!("Symlink '{rel}' under .github/ is not allowed."));
            continue;
        }
        if file_type.is_dir() {
            walk_github_files(
                repo_root,
                &path,
                depth + 1,
                forbidden_files,
                workflow_files,
                errors,
            );
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let lower = rel.to_ascii_lowercase();
        if FORBIDDEN_GITHUB_EXTS.iter().any(|ext| lower.ends_with(ext)) {
            forbidden_files.push(rel);
        } else if lower.starts_with(".github/workflows/")
            && (lower.ends_with(".yml") || lower.ends_with(".yaml"))
        {
            workflow_files.push(rel);
        }
    }
}

fn match_forbidden_interp_token(token: &str) -> Option<&'static str> {
    let base = token.rsplit(['/', '\\']).next().unwrap_or(token);
    let lower = base.to_ascii_lowercase();
    let stem = lower
        .strip_suffix(".exe")
        .or_else(|| lower.strip_suffix(".cmd"))
        .or_else(|| lower.strip_suffix(".bat"))
        .unwrap_or(&lower);
    if let Some(&interp) = FORBIDDEN_WORKFLOW_INTERPS.iter().find(|&&i| i == stem) {
        return Some(interp);
    }
    if let Some(rest) = stem.strip_prefix("python3.")
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return Some("python3");
    }
    None
}

fn find_forbidden_interp(command_line: &str) -> Option<&'static str> {
    let bytes = command_line.as_bytes();
    let mut i = 0usize;
    let mut at_cmd_pos = true;
    let mut in_wrapper = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let b = bytes[i];
        if b == b'#' {
            break;
        }
        if matches!(b, b';' | b'|' | b'&' | b'(' | b'`') {
            i += 1;
            at_cmd_pos = true;
            in_wrapper = false;
            continue;
        }
        if b == b')' {
            i += 1;
            continue;
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
            i += 2;
            at_cmd_pos = true;
            in_wrapper = false;
            continue;
        }
        let mut token = String::new();
        while i < bytes.len() {
            let c = bytes[i];
            if c.is_ascii_whitespace() || matches!(c, b';' | b'|' | b'&' | b'(' | b')' | b'`') {
                break;
            }
            if c == b'\'' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    token.push(bytes[i] as char);
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else if c == b'"' {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                        token.push('"');
                        i += 2;
                        continue;
                    }
                    token.push(bytes[i] as char);
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                token.push(c as char);
                i += 1;
            }
        }
        if !at_cmd_pos || token.is_empty() {
            continue;
        }
        if let Some(eq_idx) = token.find('=') {
            let slash_idx = token.find(['/', '\\']).unwrap_or(usize::MAX);
            if eq_idx > 0 && eq_idx < slash_idx {
                continue;
            }
        }
        if in_wrapper && token.starts_with('-') {
            continue;
        }
        let base_lower = token
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(&token)
            .to_ascii_lowercase();
        if matches!(
            base_lower.as_str(),
            "env" | "sudo" | "command" | "exec" | "nohup" | "time" | "xargs"
        ) {
            in_wrapper = true;
            continue;
        }
        in_wrapper = false;
        if let Some(interp) = match_forbidden_interp_token(&token) {
            return Some(interp);
        }
        at_cmd_pos = false;
    }
    None
}

fn is_block_scalar_indicator(rhs: &str) -> bool {
    matches!(rhs, "|" | ">" | "|-" | ">-" | "|+" | ">+")
}

fn check_workflow_yaml(rel: &str, content: &str, errors: &mut Vec<String>) {
    let mut run_block_indent: Option<usize> = None;
    for (idx, raw) in content.lines().enumerate() {
        let line_no = idx + 1;
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(block_indent) = run_block_indent {
            if indent > block_indent {
                let is_pitch_uv_bootstrap = rel == ".github/workflows/pitch-release.yml"
                    && trimmed == "python3 -m pip install --user uv";
                if !is_pitch_uv_bootstrap && let Some(interp) = find_forbidden_interp(trimmed) {
                    errors.push(format!(
                        "Forbidden workflow interpreter '{interp}' in '{rel}:{line_no}' run block."
                    ));
                }
                continue;
            }
            run_block_indent = None;
        }
        let active = strip_toml_comment(raw);
        let active_trimmed = active.trim();
        if let Some(after_uses) = active_trimmed
            .strip_prefix("uses:")
            .or_else(|| active_trimmed.strip_prefix("- uses:"))
            && after_uses
                .to_ascii_lowercase()
                .contains("actions/github-script")
        {
            errors.push(format!(
                "Forbidden action 'actions/github-script' in '{rel}:{line_no}'."
            ));
            continue;
        }
        if let Some(after_run) = active_trimmed
            .strip_prefix("run:")
            .or_else(|| active_trimmed.strip_prefix("- run:"))
        {
            let rhs = after_run.trim();
            if is_block_scalar_indicator(rhs) {
                run_block_indent = Some(indent);
            } else if let Some(interp) = find_forbidden_interp(rhs) {
                errors.push(format!(
                    "Forbidden workflow interpreter '{interp}' in '{rel}:{line_no}' run step."
                ));
            }
        }
    }
}

#[cfg(test)]
mod github_script_policy_tests {
    use super::check_github_script_policy;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn enforces_github_script_policy_without_false_positives()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-gh-policy-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let wf_dir = dir.join(".github/workflows");
        fs::create_dir_all(&wf_dir)?;

        fs::write(
            wf_dir.join("clean.yml"),
            "name: clean\njobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          python-version: \"3.12\"\n          node-version: \"22\"\n      - run: cargo test --workspace\n      - run: |\n          echo node_modules\n          # python3 comment ignored\n          cargo check\n",
        )?;
        fs::write(
            wf_dir.join("pitch-release.yml"),
            "jobs:\n  j:\n    steps:\n      - run: |\n          python3 -m pip install --user uv\n",
        )?;
        let mut errs = Vec::new();
        check_github_script_policy(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        fs::write(
            wf_dir.join("pitch-release.yml"),
            "jobs:\n  j:\n    steps:\n      - run: |\n          python3 -c \"print(1)\"\n",
        )?;
        let mut pitch_errs = Vec::new();
        check_github_script_policy(&dir, &mut pitch_errs);
        assert!(
            pitch_errs
                .iter()
                .any(|e| e.contains("pitch-release.yml") && e.contains("python3")),
            "expected pitch-release.yml ad-hoc python3 to fail: {pitch_errs:?}"
        );
        fs::remove_file(wf_dir.join("pitch-release.yml"))?;

        fs::create_dir_all(dir.join(".github/scripts"))?;
        fs::write(dir.join(".github/helper.py"), "print(1)\n")?;
        fs::write(dir.join(".github/scripts/run.sh"), "echo hi\n")?;
        fs::write(
            wf_dir.join("bad-action.yml"),
            "jobs:\n  j:\n    steps:\n      - uses: actions/github-script@v7\n",
        )?;
        fs::write(
            wf_dir.join("bad-run.yml"),
            "jobs:\n  j:\n    steps:\n      - run: python3 -c \"print(1)\"\n      - run: |\n          echo ok\n          node index.js\n",
        )?;
        let mut errs = Vec::new();
        check_github_script_policy(&dir, &mut errs);
        assert!(errs.iter().any(|e| e.contains(".github/helper.py")));
        assert!(errs.iter().any(|e| e.contains(".github/scripts/run.sh")));
        assert!(errs.iter().any(|e| e.contains("actions/github-script")));
        assert!(errs.iter().any(|e| e.contains("python3")));
        assert!(errs.iter().any(|e| e.contains("'node'")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod shop_catalog_tests {
    use super::{check_brand_svgs, check_journey_svgs, check_shop_catalog};
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn live_shop_catalog_and_print_svgs_validate_cleanly() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut errors = Vec::new();
        check_brand_svgs(&root, &mut errors);
        check_shop_catalog(&root, &mut errors);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn shop_catalog_and_print_svg_guards_reject_policy_violations()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-shop-val-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join("brand/print"))?;
        fs::create_dir_all(dir.join("brand/shop"))?;
        fs::write(dir.join("VERSION"), "0.0.1\n")?;
        fs::write(
            dir.join("brand/assets/mark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("brand/print/mark-dark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("brand/print/bad.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>\n",
        )?;
        fs::write(dir.join("brand/shop/sample.png"), b"not-allowed")?;
        fs::write(
            dir.join("brand/shop/catalog.yaml"),
            r#"schema_version: 1
launch_state: live
checkout_origin: "https://shop.sharbh.dev"
pillars:
  sharbh:
    status: "active_after_0c"
  shulni:
    status: "gated_m4"
skus:
  - id: "bad-missing"
    pillar: "shulni"
    title: "SRX Sticker"
    register: "Register A"
    master_svg: "brand/print/missing.svg"
    price_usd: 29
    stock: 10
  - id: "bad-escape"
    pillar: "sharbh"
    title: "Clean Tee"
    register: "Register A"
    master_svg: "../brand/assets/mark.svg"
"#,
        )?;

        let mut errors = Vec::new();
        check_brand_svgs(&dir, &mut errors);
        check_shop_catalog(&dir, &mut errors);

        for needle in [
            "brand/print/bad.svg",
            "brand/shop/sample.png",
            "launch_state: staged",
            "checkout_origin",
            "price_usd",
            "stock",
            "gated_m4",
            "forbidden prefix token 'srx'",
            "brand/print/missing.svg",
            "../brand/assets/mark.svg",
        ] {
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected error containing '{needle}', got: {errors:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn pitch_svg_guards_reject_malicious_and_symlinked_light_slides()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-pitch-svg-val-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join("pitch/assets"))?;
        fs::write(
            dir.join("brand/assets/mark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("pitch/assets/slide-01.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("pitch/assets/slide-01-light.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" onmouseover=\"alert(1)\"></svg>\n",
        )?;
        fs::write(
            dir.join("pitch/assets/slide-02-light.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><!-- --><!DOCTYPE svg></svg>\n",
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("slide-01.svg", dir.join("pitch/assets/slide-03-light.svg"))?;

        let mut errors = Vec::new();
        check_brand_svgs(&dir, &mut errors);

        assert!(
            errors.iter().any(|e| {
                e.contains("pitch/assets/slide-01-light.svg")
                    && e.contains("inline SVG event handler")
            }),
            "expected inline event handler error for slide-01-light.svg, got: {errors:?}"
        );
        assert!(
            errors.iter().any(|e| {
                e.contains("pitch/assets/slide-02-light.svg") && e.contains("<!doctype")
            }),
            "expected <!doctype error for slide-02-light.svg, got: {errors:?}"
        );
        #[cfg(unix)]
        assert!(
            errors.iter().any(|e| {
                e.contains("pitch/assets/slide-03-light.svg") && e.contains("Symlinked SVG")
            }),
            "expected symlink error for slide-03-light.svg, got: {errors:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn svg_dir_guards_reject_external_urls_data_uris_and_journey_symlinks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-svg-unified-val-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("brand/assets"))?;
        fs::create_dir_all(dir.join("journeys/generated/svg"))?;
        fs::write(
            dir.join("brand/assets/mark.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\" xmlns:xlink=\"http://www.w3.org/1999/xlink\"></svg>\n",
        )?;
        fs::write(
            dir.join("journeys/generated/svg/cli.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/ext-https.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"https://example.com/x.png\"/></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/ext-http.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"http://example.com/x.png\"/></svg>\n",
        )?;
        fs::write(
            dir.join("brand/assets/data-uri.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><image href=\"data:image/svg+xml;base64,AA==\"/></svg>\n",
        )?;
        #[cfg(unix)]
        std::os::unix::fs::symlink("cli.svg", dir.join("journeys/generated/svg/sym.svg"))?;

        let mut errors = Vec::new();
        check_brand_svgs(&dir, &mut errors);
        check_journey_svgs(&dir, &mut errors);

        for (file, token) in [
            ("brand/assets/ext-https.svg", "https://"),
            ("brand/assets/ext-http.svg", "http://"),
            ("brand/assets/data-uri.svg", "data:"),
        ] {
            assert!(
                errors.iter().any(|e| e.contains(file) && e.contains(token)),
                "expected error for {file} containing '{token}', got: {errors:?}"
            );
        }
        #[cfg(unix)]
        assert!(
            errors.iter().any(|e| {
                e.contains("journeys/generated/svg/sym.svg") && e.contains("Symlinked SVG")
            }),
            "expected symlink error for journeys/generated/svg/sym.svg, got: {errors:?}"
        );
        assert!(
            !errors.iter().any(|e| e.contains("brand/assets/mark.svg")),
            "valid SVG namespaces should not fail: {errors:?}"
        );
        assert!(
            !errors
                .iter()
                .any(|e| e.contains("journeys/generated/svg/cli.svg")),
            "valid journey SVG should not fail: {errors:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod srx_web_unsafe_boundary_tests {
    use super::{check_srx_web_unsafe_boundary, check_workspace_hygiene};
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn live_workspace_hygiene_accepts_srx_web_wasm_abi_boundary() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut errors = Vec::new();
        check_workspace_hygiene(&root, &mut errors);
        assert!(errors.is_empty(), "unexpected errors: {errors:?}");
    }

    #[test]
    fn srx_web_unsafe_boundary_rejects_native_weakening_and_unsafe_blocks()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-web-unsafe-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("src"))?;
        fs::write(
            dir.join("src/lib.rs"),
            "pub mod wasm_abi;\npub mod server;\n",
        )?;
        fs::write(
            dir.join("src/wasm_abi.rs"),
            "#[cfg_attr(target_arch = \"wasm32\", allow(unsafe_code))]\n\
#[cfg_attr(target_arch = \"wasm32\", unsafe(no_mangle))]\n\
pub extern \"C\" fn ok_fn() {}\n\
pub fn bad() { unsafe { let _ = 1; } }\n",
        )?;
        fs::write(
            dir.join("src/server.rs"),
            "#[allow(unsafe_code)]\npub fn bad_server() {}\n",
        )?;

        let mut errors = Vec::new();
        check_srx_web_unsafe_boundary(&dir, &mut errors);

        for needle in [
            "crates/srx-web/src/lib.rs",
            "crates/srx-web/src/wasm_abi.rs:4",
            "crates/srx-web/src/server.rs:1",
        ] {
            assert!(
                errors.iter().any(|e| e.contains(needle)),
                "expected error containing '{needle}', got: {errors:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod validate_hardening_tests {
    use super::{
        MAX_SVG_FILE_BYTES, check_allowed_signers, check_clippy_profiles, check_codeowners,
        check_fuzz_manifest_license, check_github_script_policy, check_gitmodules_allowlist,
        check_journey_svgs, check_k_inv_15_source_walls, check_k_inv_15_tree_bans, check_svg_dir,
        check_workspace_hygiene, find_forbidden_interp, is_bidi_control,
    };
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp(prefix: &str) -> Result<std::path::PathBuf, Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn root_cargo_toml_strips_comments_before_checking_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-cargo")?;
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\n# edition = \"2024\"\n# rust-version = \"1.92.0\"\n# license = \"Apache-2.0\"\n# unsafe_code = \"forbid\"\n",
        )?;
        let mut errs = Vec::new();
        check_workspace_hygiene(&dir, &mut errs);
        assert!(errs.iter().any(|e| e.contains("edition = \"2024\"")));
        assert!(errs.iter().any(|e| e.contains("unsafe_code = \"forbid\"")));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn svg_checks_block_active_elements_srcdoc_protocol_relative_and_size_limit()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-svg")?;
        let assets = dir.join("brand/assets");
        fs::create_dir_all(&assets)?;
        fs::write(
            assets.join("safe.svg"),
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><text>setting offset srcdoc word</text></svg>",
        )?;
        let mut errs = Vec::new();
        check_svg_dir(&dir, "brand/assets", true, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        for (name, body, needle) in [
            ("iframe.svg", "<svg><iframe/></svg>", "<iframe>"),
            ("object.svg", "<svg><object/></svg>", "<object>"),
            ("embed.svg", "<svg><embed/></svg>", "<embed>"),
            ("animate.svg", "<svg><animate/></svg>", "<animate>"),
            (
                "anim-tx.svg",
                "<svg><animateTransform/></svg>",
                "<animatetransform>",
            ),
            (
                "anim-mo.svg",
                "<svg><animateMotion/></svg>",
                "<animatemotion>",
            ),
            (
                "anim-co.svg",
                "<svg><animateColor/></svg>",
                "<animatecolor>",
            ),
            ("ns-anim.svg", "<svg><svg:animate/></svg>", "<animate>"),
            ("set.svg", "<svg><set/></svg>", "<set>"),
            ("srcdoc.svg", "<svg><rect srcdoc = \"x\"/></svg>", "srcdoc"),
            (
                "proto-href.svg",
                "<svg><a href = \"//evil.example\">x</a></svg>",
                "protocol-relative",
            ),
            (
                "proto-url.svg",
                "<svg><rect fill=\"url( //evil.example/a.svg )\"/></svg>",
                "protocol-relative",
            ),
            (
                "proto-src.svg",
                "<svg><image src=\"//evil.example/a.png\"/></svg>",
                "protocol-relative",
            ),
        ] {
            let p = assets.join(name);
            fs::write(&p, body)?;
            let mut e = Vec::new();
            check_svg_dir(&dir, "brand/assets", true, &mut e);
            assert!(
                e.iter().any(|msg| msg.contains(needle)),
                "expected '{needle}' for {name}, got: {e:?}"
            );
            fs::remove_file(&p)?;
        }

        let big = format!("<svg>{}</svg>", "a".repeat(MAX_SVG_FILE_BYTES as usize + 1));
        fs::write(assets.join("big.svg"), big)?;
        let mut big_errs = Vec::new();
        check_svg_dir(&dir, "brand/assets", true, &mut big_errs);
        assert!(big_errs.iter().any(|e| e.contains("byte limit")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn gitmodules_parser_handles_variants_and_rejects_duplicates()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-gm")?;

        fs::write(
            dir.join(".gitmodules"),
            "[submodule\t\"shulni\"] # comment\n\tpath = shulni\n\turl = https://github.com/SharbhDev/shulni.git\n[submodule \"shulni\"]\n\tpath = shulni\n\turl = https://github.com/SharbhDev/shulni.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert!(
            errs.iter()
                .any(|e| e.contains("Duplicate submodule 'shulni'"))
        );

        for (case, content) in [
            (
                "upper",
                "[SUBMODULE \"evil\"]\n  path = evil\n  URL = https://evil.example/e.git\n",
            ),
            (
                "semi-quoted",
                "[submodule \"evil;x\"]\n  path = evil\n  url = https://evil.example/e.git\n",
            ),
            (
                "legacy",
                "[submodule.evil]\n  path = evil\n  url = https://evil.example/e.git\n",
            ),
            (
                "single-line",
                "[submodule \"evil\"] url = https://evil.example/e.git\n",
            ),
        ] {
            fs::write(dir.join(".gitmodules"), content)?;
            let mut e = Vec::new();
            check_gitmodules_allowlist(&dir, &mut e);
            assert!(
                e.iter().any(|msg| msg.contains("Disallowed submodule")),
                "case {case} should fail, got: {e:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn workflow_policy_checks_command_position_and_case_insensitive_actions()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(find_forbidden_interp("NODE=1 cargo test"), None);
        assert_eq!(
            find_forbidden_interp("echo \"Zero Python or Node runtime\""),
            None
        );
        assert_eq!(
            find_forbidden_interp("C:\\Python312\\python3.exe -c \"print(1)\""),
            Some("python3")
        );
        assert_eq!(find_forbidden_interp("python3.12 script"), Some("python3"));
        assert_eq!(find_forbidden_interp("node.cmd app"), Some("node"));
        assert_eq!(find_forbidden_interp("env -S py.exe -c 1"), Some("py"));

        let dir = make_temp("srx-val-wf")?;
        let wf = dir.join(".github/workflows");
        fs::create_dir_all(&wf)?;
        fs::write(
            wf.join("mixed.yml"),
            "jobs:\n  j:\n    steps:\n      - uses: Actions/GitHub-Script@v7\n",
        )?;
        let mut errs = Vec::new();
        check_github_script_policy(&dir, &mut errs);
        assert!(errs.iter().any(|e| e.contains("actions/github-script")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn invisible_and_bidi_controls_are_rejected() -> Result<(), Box<dyn std::error::Error>> {
        for ch in ['\u{200B}', '\u{2060}', '\u{FEFF}', '\u{E0001}', '\u{202E}'] {
            assert!(
                is_bidi_control(ch),
                "expected control match for U+{:04X}",
                ch as u32
            );
        }
        let dir = make_temp("srx-val-signers")?;
        fs::create_dir_all(dir.join(".srx"))?;
        fs::write(
            dir.join(".srx/allowed_signers"),
            "sarvex@sharbh namespaces=\"file,git\" ssh-ed25519 AAAA\u{200B}\n",
        )?;
        let mut errs = Vec::new();
        check_allowed_signers(&dir, &mut errs);
        assert!(errs.iter().any(|e| e.contains("invisible")));
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_manifest_svg_dir_gitmodules_and_github()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;
        let dir = make_temp("srx-val-sym")?;
        let real_file = dir.join("real.txt");
        fs::write(&real_file, "[workspace]\n")?;
        let real_dir = dir.join("real_dir");
        fs::create_dir_all(&real_dir)?;

        symlink(&real_file, dir.join("Cargo.toml"))?;
        let mut e = Vec::new();
        check_workspace_hygiene(&dir, &mut e);
        assert!(
            e.iter()
                .any(|m| m.contains("Root Cargo.toml cannot be a symlink"))
        );

        symlink(&real_file, dir.join(".gitmodules"))?;
        let mut e = Vec::new();
        check_gitmodules_allowlist(&dir, &mut e);
        assert!(
            e.iter()
                .any(|m| m.contains(".gitmodules cannot be a symlink"))
        );

        fs::create_dir_all(dir.join("journeys/generated"))?;
        symlink(&real_dir, dir.join("journeys/generated/svg"))?;
        let mut e = Vec::new();
        check_journey_svgs(&dir, &mut e);
        assert!(e.iter().any(|m| m.contains("cannot be a symlink")));

        fs::create_dir_all(dir.join(".github"))?;
        symlink(&real_file, dir.join(".github/link.yml"))?;
        let mut e = Vec::new();
        check_github_script_policy(&dir, &mut e);
        assert!(e.iter().any(|m| m.contains(".github/link.yml")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn sovereignty_guards_enforce_apache2_retired_key_and_codeowners()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-sov-guards-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(dir.join("fuzz"))?;
        fs::create_dir_all(dir.join(".srx"))?;
        fs::create_dir_all(dir.join(".github"))?;

        fs::write(
            dir.join("fuzz/Cargo.toml"),
            "[package]\nname = \"f\"\nlicense = \"MIT\"\n",
        )?;
        let mut e = Vec::new();
        check_fuzz_manifest_license(&dir, &mut e);
        assert!(e.iter().any(|m| m.contains("fuzz/Cargo.toml")));

        fs::write(
            dir.join("fuzz/Cargo.toml"),
            "[package]\nname = \"f\"\nlicense = \"Apache-2.0\"\n",
        )?;
        let mut e = Vec::new();
        check_fuzz_manifest_license(&dir, &mut e);
        assert!(e.is_empty(), "expected clean fuzz manifest, got {e:?}");

        fs::write(
            dir.join(".srx/allowed_signers"),
            "sarvex@sharbh namespaces=\"file,git\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFT4YLf2P+HKJipB0rJGdey15CWgiO5mDYHEycHkpEXP\n",
        )?;
        let mut e = Vec::new();
        check_allowed_signers(&dir, &mut e);
        assert!(e.iter().any(|m| m.contains("retired CI signing key")));

        fs::write(dir.join(".github/CODEOWNERS"), "* @sarvex\n")?;
        let mut e = Vec::new();
        check_codeowners(&dir, &mut e);
        assert!(e.iter().any(|m| m.contains("missing required sovereignty")));

        fs::write(
            dir.join(".github/CODEOWNERS"),
            "/LICENSE @sarvex\n/NOTICE @sarvex\n/DCO @sarvex\n/TRADEMARKS.md @sarvex\n/REUSE.toml @sarvex\n/SECURITY.md @sarvex\n/GOVERNANCE.md @sarvex\n/.srx/allowed_signers @sarvex\n/.github/workflows/ @sarvex\n/vendor/ @sarvex\n**/build.rs @sarvex\n* @sarvex\n",
        )?;
        let mut e = Vec::new();
        check_codeowners(&dir, &mut e);
        assert!(e.is_empty(), "expected clean CODEOWNERS, got {e:?}");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn k_inv_15_tree_bans_match_exact_crate_names() {
        let mut errs = Vec::new();
        check_k_inv_15_tree_bans(
            "srx-proto",
            "--no-default-features",
            "srx-proto v0.0.1\n├── tokio-util v0.7.0\n└── my-hyper v0.1.0\n",
            &mut errs,
        );
        assert!(
            errs.is_empty(),
            "substring crate names must not trip K-INV-15: {errs:?}"
        );

        check_k_inv_15_tree_bans(
            "srx-proto",
            "--no-default-features",
            "srx-proto v0.0.1\n├── tokio v1.40.0\n└── hyper v1.5.0\n",
            &mut errs,
        );
        assert!(errs.iter().any(|m| m.contains("'tokio'")));
        assert!(errs.iter().any(|m| m.contains("'hyper'")));
    }

    #[test]
    fn k_inv_15_source_walls_reject_from_env_and_ambient_api_keys()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-kinv15")?;
        let llm_src = dir.join("crates/srx-llm/src");
        let agent_src = dir.join("crates/srx-agent/src");
        fs::create_dir_all(&llm_src)?;
        fs::create_dir_all(&agent_src)?;

        fs::write(
            llm_src.join("ok.rs"),
            "// cfg.from_env()\npub fn s() -> &'static str { \"x.from_env()\" }\n",
        )?;
        let mut errs = Vec::new();
        check_k_inv_15_source_walls(&dir, &mut errs);
        assert!(errs.is_empty(), "comment/string must not trip: {errs:?}");

        fs::write(llm_src.join("bad.rs"), "pub fn f() { cfg.from_env(); }\n")?;
        fs::write(
            agent_src.join("bad.rs"),
            "pub const K: &str = \"OPENAI_API_KEY\";\n",
        )?;
        let mut errs = Vec::new();
        check_k_inv_15_source_walls(&dir, &mut errs);
        assert!(errs.iter().any(|m| m.contains(".from_env(")));
        assert!(errs.iter().any(|m| m.contains("OPENAI_API_KEY")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn clippy_profiles_check_requires_root_std_and_baseline()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-clippy")?;
        let mut errs = Vec::new();
        check_clippy_profiles(&dir, &mut errs);
        assert!(errs.iter().any(|m| m.contains("clippy.toml")));
        assert!(
            errs.iter()
                .any(|m| m.contains(".srx/clippy-std/clippy.toml"))
        );
        assert!(errs.iter().any(|m| m.contains(".srx/lint-baseline.yaml")));

        fs::create_dir_all(dir.join(".srx/clippy-std"))?;
        fs::write(dir.join("clippy.toml"), "disallowed-methods = []\n")?;
        fs::write(
            dir.join(".srx/clippy-std/clippy.toml"),
            "disallowed-methods = [\n  { path = \"std::os::unix::fs::PermissionsExt::from_mode\" },\n  { path = \"std::os::unix::fs::symlink\" },\n]\n",
        )?;
        fs::write(
            dir.join(".srx/lint-baseline.yaml"),
            "schema_version: 1\ncrates: {}\n",
        )?;
        let mut errs = Vec::new();
        check_clippy_profiles(&dir, &mut errs);
        assert!(errs.is_empty(), "expected clean clippy profiles: {errs:?}");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
