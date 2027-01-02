//! Unified purity wall gate (`cargo xtask wall check`, `design/apps.md` §6, `ADR-0056`).
//!
//! Covers `Layer0Pure` (`--no-default-features` dependency trees with zero `srx-*` edges),
//! `K-INV-12` fallback redactor marker parity against `srx-policy::LinearSecretMatcher`, and
//! delegates `Layer2Surface` / `K-INV-15` checks to [`crate::gui::run_wall`].

use crate::{capture_cargo_stdout, gui};
use std::fs;
use std::path::Path;

/// Crates strictly forbidden inside any `Layer0Pure` `--no-default-features` dependency tree.
pub const FORBIDDEN_LAYER0_CRATES: &[&str] = &[
    "srxd",
    "srx-proto",
    "srx-policy",
    "srx-store",
    "srx-kernel",
    "srx-sandbox",
    "srx-ui",
    "gpui",
    "ratatui",
    "rusqlite",
    "tokio",
    "rustls",
    "openssl-sys",
    "webkit2gtk-sys",
    "gtk4-sys",
    "webview2-com",
    "mupdf",
    "wry",
    "tao",
    "uniffi",
    "cbindgen",
    "srx-sn",
    "pn-sbc",
];

/// `Core 4` crates that have completed Layer 0 extraction (`--no-default-features`, zero `srx-*`).
pub const LAYER0_GRADUATED_CRATES: &[&str] = &["srx-editor", "srx-pty", "srx-webview", "srx-kit"];

/// Wave 2B secondary internal seam dependency rules (`--no-default-features`, `design/apps.md` item 16).
pub struct SecondaryPureSeamRule {
    pub crate_name: &'static str,
    pub reject_all_srx_deps: bool,
    pub forbidden_deps: &'static [&'static str],
}

pub const SECONDARY_PURE_SEAM_RULES: &[SecondaryPureSeamRule] = &[
    SecondaryPureSeamRule {
        crate_name: "srx-vcs",
        reject_all_srx_deps: true,
        forbidden_deps: &["gix", "rusqlite", "tokio", "srx-sn", "pn-sbc"],
    },
    SecondaryPureSeamRule {
        crate_name: "srx-debug",
        reject_all_srx_deps: true,
        forbidden_deps: &["rusqlite", "libc", "tokio", "srx-sn", "pn-sbc"],
    },
    SecondaryPureSeamRule {
        crate_name: "srx-index",
        reject_all_srx_deps: false,
        forbidden_deps: &[
            "rusqlite",
            "tokio",
            "srx-policy",
            "srx-store",
            "srx-index-sys",
            "srx-sandbox",
            "srx-sys",
            "srx-editor",
            "srx-onnx",
            "ort",
            "srxd",
            "srx-sn",
            "pn-sbc",
        ],
    },
];

/// Layer 0 fallback redactor hook files checked for `K-INV-12` marker parity.
pub const LAYER0_HOOK_FILES: &[&str] = &[
    "apps/granth/src/hooks.rs",
    "apps/shankh/src/hooks.rs",
    "apps/netrh/src/hooks.rs",
    "apps/sutrh/src/hooks.rs",
];

/// Path-linked Layer 0 and pure Secondary app submodules required for workspace builds (`ADR-0056`).
pub const REQUIRED_APP_SUBMODULES: &[&str] = &[
    "apps/granth",
    "apps/shankh",
    "apps/netrh",
    "apps/sutrh",
    "apps/shakh",
    "apps/shodh",
    "apps/suchi",
];

/// Tokens forbidden in non-comment code lines under `crates/srx-webview/src/`.
pub const FORBIDDEN_WEBVIEW_TOKENS: &[&str] = &[
    "TrustedChromeVault",
    "AutofillLease",
    "autofill_for_trusted_chrome",
    "store_credential",
    "eprintln!(",
];

/// Canonical `K-INV-12` secret prefixes required in Layer 0 fallback redactors.
pub const REQUIRED_K_INV_12_MARKERS: &[&str] = &["SRX-RK1-", "Bearer ", "sk-", "ghp_", "AKIA"];

/// Dedicated `Tantrh/<name>` app submodules mapped to their primary Sharbh crate (`ADR-0056`).
pub const APP_SUBMODULE_DIRS: &[(&str, &str)] = &[
    ("apps/shankh", "srx-pty"),
    ("apps/granth", "srx-editor"),
    ("apps/sutrh", "srx-kit"),
    ("apps/netrh", "srx-webview"),
    ("apps/bhedh", "srx-editor"),
    ("apps/kramh", "srx-editor"),
    ("apps/shakh", "srx-vcs"),
    ("apps/shodh", "srx-debug"),
    ("apps/suchi", "srx-index"),
    ("apps/chitr", "srx-webview"),
    ("apps/vyuhh", "srx-kernel"),
    ("apps/sarni", "srx-mcp"),
    ("apps/swarh", "srx-voice"),
    ("apps/sabha", "srx-collab"),
];

/// Verifies initialized `apps/<name>` submodules carry Apache-2.0 `LICENSE`, sovereignty/CI files,
/// `deny.toml` with `allow-git = []`, and zero Track B deps. Set `SRX_WALL_REQUIRE_ALL_APPS=1`
/// to require all 14 `APP_SUBMODULE_DIRS` to be initialized.
pub fn check_app_submodules_layout(repo_root: &Path) -> Result<(), String> {
    let require_all = std::env::var("SRX_WALL_REQUIRE_ALL_APPS").ok().as_deref() == Some("1");
    check_app_submodules_layout_with_mode(repo_root, require_all)
}

/// Validates app submodules with explicit `require_all` control (testable without env mutation).
pub fn check_app_submodules_layout_with_mode(
    repo_root: &Path,
    require_all: bool,
) -> Result<(), String> {
    const REQUIRED_APP_FILES: &[&str] = &[
        "NOTICE",
        "DCO",
        "REUSE.toml",
        "deny.toml",
        ".github/CODEOWNERS",
        ".github/workflows/ci.yml",
    ];
    let mut violations = Vec::new();
    for &(rel_dir, _primary_crate) in APP_SUBMODULE_DIRS {
        let sub_dir = repo_root.join(rel_dir);
        if !sub_dir.join(".git").exists() {
            if require_all {
                violations.push(format!(
                    "{rel_dir} is not initialized; run: git submodule update --init apps/granth apps/shankh apps/netrh apps/sutrh apps/shakh apps/shodh apps/suchi apps/bhedh apps/kramh apps/chitr apps/vyuhh apps/sarni apps/swarh apps/sabha"
                ));
            } else if REQUIRED_APP_SUBMODULES.contains(&rel_dir) {
                violations.push(format!(
                    "{rel_dir} is not initialized; run: git submodule update --init apps/granth apps/shankh apps/netrh apps/sutrh apps/shakh apps/shodh apps/suchi"
                ));
            }
            continue;
        }
        let license_path = sub_dir.join("LICENSE");
        match fs::read_to_string(&license_path) {
            Ok(text) if text.contains("Apache License") && text.contains("Version 2.0") => {}
            Ok(_) => violations.push(format!("{rel_dir}/LICENSE is not Apache-2.0")),
            Err(e) => violations.push(format!("{rel_dir}/LICENSE unreadable: {e}")),
        }
        for &req_file in REQUIRED_APP_FILES {
            let path = sub_dir.join(req_file);
            if !path.is_file() {
                violations.push(format!("{rel_dir}/{req_file} is missing"));
            }
        }
        let deny_path = sub_dir.join("deny.toml");
        if let Ok(deny_text) = fs::read_to_string(&deny_path)
            && !deny_text.contains("allow-git = []")
        {
            violations.push(format!("{rel_dir}/deny.toml must enforce allow-git = []"));
        }
        let cargo_path = sub_dir.join("Cargo.toml");
        if let Ok(cargo_text) = fs::read_to_string(&cargo_path) {
            let (deps, _) = crate::arch::parse_all_deps_and_paths(&cargo_text);
            for dep in deps {
                if dep.starts_with("pn-")
                    || dep.starts_with("sn-")
                    || dep.starts_with("mn-")
                    || dep == "srx-sn"
                    || dep == "srx-sbc"
                {
                    violations.push(format!(
                        "{rel_dir}/Cargo.toml pulls forbidden Track B dep '{dep}'"
                    ));
                }
            }
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "app submodule wall violation(s):\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

fn extract_crate_name(tree_line: &str) -> Option<&str> {
    let trimmed = tree_line.trim_start_matches([' ', '│', '├', '└', '─', '\t']);
    let name = trimmed.split_whitespace().next()?;
    if name.is_empty() || name.starts_with('[') || name.starts_with('(') {
        None
    } else {
        Some(name)
    }
}

/// Validates a `cargo tree -p <pkg> --no-default-features --edges normal` dump against
/// [`FORBIDDEN_LAYER0_CRATES`] and rejects any other `srx-*` crate dependency.
pub fn check_layer0_tree_text(pkg: &str, tree_stdout: &str) -> Result<(), String> {
    let mut violations = Vec::new();
    for line in tree_stdout.lines() {
        let Some(dep) = extract_crate_name(line) else {
            continue;
        };
        if dep == pkg {
            continue;
        }
        if FORBIDDEN_LAYER0_CRATES.contains(&dep) {
            violations.push(format!("{pkg} pulls forbidden Layer 0 crate '{dep}'"));
        } else if dep.starts_with("srx-") || dep == "srxd" {
            violations.push(format!("{pkg} pulls workspace crate '{dep}' in Layer 0"));
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Layer0Pure wall violation(s):\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

/// Validates a `cargo tree -p <pkg> --no-default-features --edges normal` dump against
/// a Wave 2B [`SecondaryPureSeamRule`].
pub fn check_secondary_seam_tree_text(
    rule: &SecondaryPureSeamRule,
    tree_stdout: &str,
) -> Result<(), String> {
    let mut violations = Vec::new();
    for line in tree_stdout.lines() {
        let Some(dep) = extract_crate_name(line) else {
            continue;
        };
        if dep == rule.crate_name {
            continue;
        }
        if rule.forbidden_deps.contains(&dep) {
            violations.push(format!(
                "{} pulls forbidden secondary-seam crate '{dep}'",
                rule.crate_name
            ));
        } else if rule.reject_all_srx_deps && (dep.starts_with("srx-") || dep == "srxd") {
            violations.push(format!(
                "{} pulls workspace crate '{dep}' under --no-default-features",
                rule.crate_name
            ));
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "SecondaryPureSeam wall violation(s):\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

/// Verifies Layer 0 fallback redactors carry every required `K-INV-12` marker present in `srx-policy`.
pub fn check_k_inv_12_parity(repo_root: &Path) -> Result<(), String> {
    let policy_path = repo_root.join("crates/srx-policy/src/secrets.rs");
    let policy_text = fs::read_to_string(&policy_path)
        .map_err(|e| format!("read {}: {e}", policy_path.display()))?;

    let mut missing = Vec::new();
    for &marker in REQUIRED_K_INV_12_MARKERS {
        let needle = format!("\"{marker}\"");
        if !policy_text.contains(&needle) {
            missing.push(format!("srx-policy/src/secrets.rs missing marker {needle}"));
        }
    }
    for &rel in LAYER0_HOOK_FILES {
        let hooks_path = repo_root.join(rel);
        let hooks_text = fs::read_to_string(&hooks_path)
            .map_err(|e| format!("read {}: {e}", hooks_path.display()))?;
        for &marker in REQUIRED_K_INV_12_MARKERS {
            let needle = format!("\"{marker}\"");
            if !hooks_text.contains(&needle) {
                missing.push(format!("{rel} missing marker {needle}"));
            }
        }
    }
    let compat_path = repo_root.join("apps/sutrh/src/secret_compat.rs");
    let compat_lower = fs::read_to_string(&compat_path)
        .map_err(|e| format!("read {}: {e}", compat_path.display()))?
        .to_ascii_lowercase();
    for &marker in REQUIRED_K_INV_12_MARKERS {
        let needle = format!("\"{}\"", marker.to_ascii_lowercase());
        if !compat_lower.contains(&needle) {
            missing.push(format!(
                "apps/sutrh/src/secret_compat.rs missing marker {needle}"
            ));
        }
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "K-INV-12 redactor parity violation(s):\n  - {}",
            missing.join("\n  - ")
        ))
    }
}

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Scans `crates/srx-webview/src/` and `apps/netrh/src/` code lines (skipping `//` comments)
/// for forbidden vault custody and unstructured `eprintln!` calls, and confirms
/// `TrustedChromeVault` lives in `srxd`.
pub fn check_layer1_webview_walls(repo_root: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    for rel_dir in ["crates/srx-webview/src", "apps/netrh/src"] {
        let dir = repo_root.join(rel_dir);
        if dir.is_dir() {
            collect_rs_files(&dir, &mut files)?;
        }
    }
    files.sort();
    let mut violations = Vec::new();
    for path in files {
        let text =
            fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let rel = path
            .strip_prefix(repo_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        for (line_no, line) in text.lines().enumerate() {
            let trimmed = line.trim_start();
            if trimmed.starts_with("//") {
                continue;
            }
            for &token in FORBIDDEN_WEBVIEW_TOKENS {
                if line.contains(token) {
                    violations.push(format!(
                        "{rel}:{} contains forbidden '{token}'",
                        line_no + 1
                    ));
                }
            }
        }
    }
    let srxd_vault = repo_root.join("crates/srxd/src/vault.rs");
    let srxd_text = fs::read_to_string(&srxd_vault)
        .map_err(|e| format!("read {}: {e}", srxd_vault.display()))?;
    if !srxd_text.contains("pub struct TrustedChromeVault") {
        violations
            .push("crates/srxd/src/vault.rs missing 'pub struct TrustedChromeVault'".to_owned());
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "Layer1Driver webview wall violation(s):\n  - {}",
            violations.join("\n  - ")
        ))
    }
}

/// Runs `cargo xtask wall check` across `Layer0Pure`, `Layer1Driver`, `K-INV-12` parity, and `gui::run_wall`.
pub fn run_check(repo_root: &Path) -> Result<(), String> {
    gui::run_wall(repo_root)?;
    for &pkg in LAYER0_GRADUATED_CRATES {
        let stdout = capture_cargo_stdout(
            repo_root,
            &[
                "tree",
                "-p",
                pkg,
                "--no-default-features",
                "--edges",
                "normal",
            ],
        )?;
        check_layer0_tree_text(pkg, &stdout)?;
    }
    for rule in SECONDARY_PURE_SEAM_RULES {
        let stdout = capture_cargo_stdout(
            repo_root,
            &[
                "tree",
                "-p",
                rule.crate_name,
                "--no-default-features",
                "--edges",
                "normal",
            ],
        )?;
        check_secondary_seam_tree_text(rule, &stdout)?;
    }
    check_k_inv_12_parity(repo_root)?;
    check_app_submodules_layout(repo_root)?;
    check_layer1_webview_walls(repo_root)?;
    let secondary_names: Vec<&str> = SECONDARY_PURE_SEAM_RULES
        .iter()
        .map(|r| r.crate_name)
        .collect();
    println!(
        "OK: unified wall check passed (Layer0Pure=[{}], SecondarySeams=[{}], Layer1Driver webview custody wall, app submodules layout, K-INV-12 parity, K-INV-15 gui wall).",
        LAYER0_GRADUATED_CRATES.join(", "),
        secondary_names.join(", ")
    );
    Ok(())
}

/// CLI entrypoint for `cargo xtask wall <check>`.
pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("check") => run_check(repo_root),
        Some(other) => Err(format!(
            "Unknown wall subcommand '{other}' (expected 'check')."
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layer0_tree_accepts_pure_deps_and_rejects_srx_and_forbidden_crates() {
        let clean = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
├── blake3 v1.8.9
│   └── arrayvec v0.7.9
└── ropey v1.6.1
";
        assert!(check_layer0_tree_text("srx-editor", clean).is_ok());

        let with_proto = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
└── srx-proto v0.0.1 (/repo/crates/srx-proto)
";
        assert!(check_layer0_tree_text("srx-editor", with_proto).is_err());

        let with_tokio = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
└── tokio v1.54.2
";
        assert!(check_layer0_tree_text("srx-editor", with_tokio).is_err());

        let with_other_srx = "\
srx-editor v0.0.1 (/repo/crates/srx-editor)
└── srx-icons v0.0.1 (/repo/crates/srx-icons)
";
        assert!(check_layer0_tree_text("srx-editor", with_other_srx).is_err());

        let clean_pty = "\
srx-pty v0.0.1 (/repo/crates/srx-pty)
├── alacritty_terminal v0.26.0
│   └── vte v0.15.0
└── vte v0.15.0 (*)
";
        assert!(check_layer0_tree_text("srx-pty", clean_pty).is_ok());

        let pty_with_policy = "\
srx-pty v0.0.1 (/repo/crates/srx-pty)
└── srx-policy v0.0.1 (/repo/crates/srx-policy)
";
        assert!(check_layer0_tree_text("srx-pty", pty_with_policy).is_err());

        let clean_webview = "\
srx-webview v0.0.1 (/repo/crates/srx-webview)
├── blake3 v1.8.9
└── miniz_oxide v0.8.9
";
        assert!(check_layer0_tree_text("srx-webview", clean_webview).is_ok());

        let webview_with_kit = "\
srx-webview v0.0.1 (/repo/crates/srx-webview)
└── srx-kit v0.0.1 (/repo/crates/srx-kit)
";
        assert!(check_layer0_tree_text("srx-webview", webview_with_kit).is_err());

        let clean_kit = "\
srx-kit v0.0.1 (/repo/crates/srx-kit)
├── pulldown-cmark v0.13.6
├── serde v1.0.230
└── thiserror v2.0.21
";
        assert!(check_layer0_tree_text("srx-kit", clean_kit).is_ok());

        let kit_with_proto = "\
srx-kit v0.0.1 (/repo/crates/srx-kit)
└── srx-proto v0.0.1 (/repo/crates/srx-proto)
";
        assert!(check_layer0_tree_text("srx-kit", kit_with_proto).is_err());

        let kit_with_policy = "\
srx-kit v0.0.1 (/repo/crates/srx-kit)
└── srx-policy v0.0.1 (/repo/crates/srx-policy)
";
        assert!(check_layer0_tree_text("srx-kit", kit_with_policy).is_err());
    }

    #[test]
    fn secondary_seam_trees_enforce_wave_2b_rules() {
        let vcs_rule = &SECONDARY_PURE_SEAM_RULES[0];
        assert_eq!(vcs_rule.crate_name, "srx-vcs");
        assert!(
            check_secondary_seam_tree_text(
                vcs_rule,
                "srx-vcs v0.0.1\n├── blake3 v1.8.9\n├── serde v1.0.230\n└── thiserror v2.0.21\n"
            )
            .is_ok()
        );
        assert!(
            check_secondary_seam_tree_text(vcs_rule, "srx-vcs v0.0.1\n└── gix v0.90.0\n").is_err()
        );
        assert!(
            check_secondary_seam_tree_text(vcs_rule, "srx-vcs v0.0.1\n└── srx-policy v0.0.1\n")
                .is_err()
        );

        let debug_rule = &SECONDARY_PURE_SEAM_RULES[1];
        assert_eq!(debug_rule.crate_name, "srx-debug");
        assert!(
            check_secondary_seam_tree_text(
                debug_rule,
                "srx-debug v0.0.1\n├── serde v1.0.230\n├── serde_json v1.0.157\n└── thiserror v2.0.21\n"
            )
            .is_ok()
        );
        assert!(
            check_secondary_seam_tree_text(debug_rule, "srx-debug v0.0.1\n└── rusqlite v0.44.0\n")
                .is_err()
        );
        assert!(
            check_secondary_seam_tree_text(debug_rule, "srx-debug v0.0.1\n└── libc v0.2.192\n")
                .is_err()
        );
        assert!(
            check_secondary_seam_tree_text(debug_rule, "srx-debug v0.0.1\n└── srx-store v0.0.1\n")
                .is_err()
        );

        let index_rule = &SECONDARY_PURE_SEAM_RULES[2];
        assert_eq!(index_rule.crate_name, "srx-index");
        assert!(
            check_secondary_seam_tree_text(
                index_rule,
                "srx-index v0.0.1\n├── blake3 v1.8.9\n├── serde v1.0.230\n└── srx-proto v0.0.1\n"
            )
            .is_ok()
        );
        for bad in ["rusqlite", "tokio", "srx-policy", "srx-onnx"] {
            let tree = format!("srx-index v0.0.1\n└── {bad} v0.1.0\n");
            assert!(
                check_secondary_seam_tree_text(index_rule, &tree).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn k_inv_12_parity_and_webview_walls_match_live_repo() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap_or_else(|| Path::new("."));
        assert!(LAYER0_GRADUATED_CRATES.contains(&"srx-editor"));
        assert!(LAYER0_GRADUATED_CRATES.contains(&"srx-pty"));
        assert!(LAYER0_GRADUATED_CRATES.contains(&"srx-webview"));
        assert!(LAYER0_GRADUATED_CRATES.contains(&"srx-kit"));
        assert_eq!(check_k_inv_12_parity(repo_root), Ok(()));
        assert_eq!(check_layer1_webview_walls(repo_root), Ok(()));
    }

    #[test]
    fn app_submodules_layout_checks_ci_deny_and_require_all()
    -> Result<(), Box<dyn std::error::Error>> {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("srx-wall-apps-{}-{stamp}", std::process::id()));
        let write_valid_app = |rel: &str| -> Result<(), Box<dyn std::error::Error>> {
            let dir = root.join(rel);
            fs::create_dir_all(dir.join(".github/workflows"))?;
            fs::write(dir.join(".git"), "gitdir: ../.git/modules/app\n")?;
            fs::write(dir.join("LICENSE"), "Apache License\nVersion 2.0\n")?;
            fs::write(dir.join("NOTICE"), "NOTICE\n")?;
            fs::write(dir.join("DCO"), "DCO\n")?;
            fs::write(dir.join("REUSE.toml"), "version = 1\n")?;
            fs::write(dir.join("deny.toml"), "[sources]\nallow-git = []\n")?;
            fs::write(dir.join(".github/CODEOWNERS"), "* @sarvex\n")?;
            fs::write(dir.join(".github/workflows/ci.yml"), "name: CI\n")?;
            fs::write(dir.join("Cargo.toml"), "[package]\nname = \"x\"\n")?;
            Ok(())
        };

        for &(rel, _) in APP_SUBMODULE_DIRS {
            write_valid_app(rel)?;
        }
        assert!(check_app_submodules_layout_with_mode(&root, true).is_ok());

        // Missing deny.toml fails.
        fs::remove_file(root.join("apps/shankh/deny.toml"))?;
        let err = check_app_submodules_layout_with_mode(&root, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("apps/shankh/deny.toml is missing"), "{err}");

        // Non-empty allow-git fails.
        fs::write(
            root.join("apps/shankh/deny.toml"),
            "[sources]\nallow-git = [\"https://evil.example/x\"]\n",
        )?;
        let err = check_app_submodules_layout_with_mode(&root, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("allow-git = []"), "{err}");
        fs::write(
            root.join("apps/shankh/deny.toml"),
            "[sources]\nallow-git = []\n",
        )?;

        // Missing ci.yml fails.
        fs::remove_file(root.join("apps/bhedh/.github/workflows/ci.yml"))?;
        let err = check_app_submodules_layout_with_mode(&root, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("ci.yml is missing"), "{err}");
        fs::write(
            root.join("apps/bhedh/.github/workflows/ci.yml"),
            "name: CI\n",
        )?;

        // Track B dep fails.
        fs::write(
            root.join("apps/sabha/Cargo.toml"),
            "[package]\nname = \"sabha\"\n[dependencies]\npn-sbc = \"0.1\"\n",
        )?;
        let err = check_app_submodules_layout_with_mode(&root, false)
            .err()
            .unwrap_or_default();
        assert!(err.contains("forbidden Track B dep 'pn-sbc'"), "{err}");
        fs::write(
            root.join("apps/sabha/Cargo.toml"),
            "[package]\nname = \"x\"\n",
        )?;

        // Uninitialized scaffold fails only when require_all = true.
        fs::remove_file(root.join("apps/sabha/.git"))?;
        assert!(check_app_submodules_layout_with_mode(&root, false).is_ok());
        assert!(check_app_submodules_layout_with_mode(&root, true).is_err());

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
