use std::fs;
use std::path::Path;

pub fn run(repo_root: &Path) -> Result<(), String> {
    run_with_options(repo_root, false)
}

pub fn run_with_options(repo_root: &Path, strict: bool) -> Result<(), String> {
    let mut errors = Vec::new();
    check_no_shell_scripts(repo_root, &mut errors);
    check_github_script_policy(repo_root, &mut errors);
    check_toml_files(repo_root, &mut errors);
    check_workspace_hygiene(repo_root, &mut errors);
    check_no_room_a_checkout_in_root(repo_root, &mut errors);
    check_manifest_path_containment(repo_root, &mut errors);
    check_vendor_provenance(repo_root, &mut errors);
    check_cleanroom_assets(repo_root, &mut errors);
    check_wxs_manifest(repo_root, &mut errors);
    check_brand_svgs(repo_root, &mut errors);
    check_journey_svgs(repo_root, &mut errors);
    check_shop_catalog(repo_root, &mut errors);
    check_git_hooks(repo_root, &mut errors);
    check_allowed_signers(repo_root, &mut errors);
    check_codeowners(repo_root, &mut errors);
    crate::surface::validate_static_config(repo_root, &mut errors);
    check_gitmodules_allowlist(repo_root, &mut errors);
    check_zero_entitlement_boundary(repo_root, &mut errors);
    check_submodule_file_parity(repo_root, strict, &mut errors);
    check_abi_counters(repo_root, &mut errors);
    check_website_propagation_triggers(repo_root, &mut errors);
    check_clippy_profiles(repo_root, &mut errors);
    check_k_inv_15_source_walls(repo_root, &mut errors);
    check_assurance_liveness_wiring(repo_root, &mut errors);
    check_roadmap_gate_test_ids(repo_root, &mut errors);
    check_rings_arch_strict(repo_root, &mut errors);
    crate::tiers::validate_manifest(repo_root, &mut errors);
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

fn check_abi_file_markers(
    repo_root: &Path,
    rel: &str,
    expected: &[&str],
    label: &str,
    errors: &mut Vec<String>,
) {
    let path = repo_root.join(rel);
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            errors.push(format!("ABI counter file missing ({label}): '{rel}'."));
            return;
        }
        Err(e) => {
            errors.push(format!("Cannot inspect ABI counter file '{rel}': {e}"));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        errors.push(format!("ABI counter file '{rel}' cannot be a symlink."));
        return;
    }
    if !meta.file_type().is_file() {
        errors.push(format!("ABI counter file '{rel}' must be a regular file."));
        return;
    }
    if meta.len() > MAX_SOURCE_SCAN_BYTES {
        errors.push(format!(
            "ABI counter file '{rel}' exceeds max scan size ({} bytes).",
            MAX_SOURCE_SCAN_BYTES
        ));
        return;
    }
    let text = match crate::dispatch::read_regular_utf8_capped(&path, MAX_SOURCE_SCAN_BYTES) {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("Cannot read ABI counter file '{rel}': {e}"));
            return;
        }
    };
    for &needle in expected {
        if !text.contains(needle) {
            errors.push(format!(
                "ABI counter drift ({label}): '{rel}' missing '{needle}'."
            ));
        }
    }
}

fn check_assurance_liveness_wiring(repo_root: &Path, errors: &mut Vec<String>) {
    if !repo_root.join("crates/srxd/Cargo.toml").is_file() {
        return;
    }
    check_assurance_liveness_wiring_strict(repo_root, errors);
}

pub(crate) struct GateTestSpec {
    pub id: &'static str,
    pub prefix: &'static str,
    pub crate_dir: &'static str,
}

const ROADMAP_0A_0C_GATE_SPECS: &[GateTestSpec] = &[
    GateTestSpec {
        id: "KRN-FF-01",
        prefix: "krn_ff_01_",
        crate_dir: "crates/srx-store",
    },
    GateTestSpec {
        id: "KRN-FF-02",
        prefix: "krn_ff_02_",
        crate_dir: "crates/srx-kernel",
    },
    GateTestSpec {
        id: "KRN-FF-03",
        prefix: "krn_ff_03_",
        crate_dir: "crates/srx-vcs",
    },
    GateTestSpec {
        id: "KRN-FF-04",
        prefix: "krn_ff_04_",
        crate_dir: "crates/srxd",
    },
    GateTestSpec {
        id: "KRN-FF-05",
        prefix: "krn_ff_05_",
        crate_dir: "crates/srx-sys",
    },
    GateTestSpec {
        id: "KRN-FF-06",
        prefix: "krn_ff_06_",
        crate_dir: "crates/srxd",
    },
    GateTestSpec {
        id: "KRN-FF-07",
        prefix: "krn_ff_07_",
        crate_dir: "crates/srx-store",
    },
    GateTestSpec {
        id: "KRN-FF-08",
        prefix: "krn_ff_08_",
        crate_dir: "crates/srx-store",
    },
    GateTestSpec {
        id: "KRN-FF-09",
        prefix: "krn_ff_09_",
        crate_dir: "crates/srx-kernel",
    },
    GateTestSpec {
        id: "KRN-FF-10",
        prefix: "krn_ff_10_",
        crate_dir: "crates/srx-store",
    },
    GateTestSpec {
        id: "KRN-FF-11",
        prefix: "krn_ff_11_",
        crate_dir: "crates/srxd",
    },
    GateTestSpec {
        id: "V-LLM-01",
        prefix: "v_llm_01_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-02",
        prefix: "v_llm_02_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-03",
        prefix: "v_llm_03_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-04",
        prefix: "v_llm_04_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-05",
        prefix: "v_llm_05_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-06",
        prefix: "v_llm_06_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-07",
        prefix: "v_llm_07_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-LLM-08",
        prefix: "v_llm_08_",
        crate_dir: "crates/srx-llm",
    },
    GateTestSpec {
        id: "V-AGT-01",
        prefix: "v_agt_01_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-02",
        prefix: "v_agt_02_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-03",
        prefix: "v_agt_03_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-04",
        prefix: "v_agt_04_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-05",
        prefix: "v_agt_05_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-06",
        prefix: "v_agt_06_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-07",
        prefix: "v_agt_07_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-08",
        prefix: "v_agt_08_",
        crate_dir: "crates/srx-mcp",
    },
    GateTestSpec {
        id: "V-AGT-09",
        prefix: "v_agt_09_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-10",
        prefix: "v_agt_10_",
        crate_dir: "crates/srx-agent",
    },
    GateTestSpec {
        id: "V-AGT-11",
        prefix: "v_agt_11_",
        crate_dir: "crates/srx-mcp",
    },
    GateTestSpec {
        id: "V-AGT-12",
        prefix: "v_agt_12_",
        crate_dir: "crates/srx-agent",
    },
];

fn check_roadmap_gate_test_ids(repo_root: &Path, errors: &mut Vec<String>) {
    if !repo_root.join("crates/srx-kernel/Cargo.toml").is_file() {
        return;
    }
    check_gate_test_ids_for(repo_root, ROADMAP_0A_0C_GATE_SPECS, errors);
}

pub(crate) fn check_gate_test_ids_for(
    repo_root: &Path,
    specs: &[GateTestSpec],
    errors: &mut Vec<String>,
) {
    let mut cache: std::collections::BTreeMap<&str, std::collections::BTreeSet<String>> =
        std::collections::BTreeMap::new();
    for spec in specs {
        let names = cache
            .entry(spec.crate_dir)
            .or_insert_with(|| collect_real_test_fn_names(repo_root, spec.crate_dir, errors));
        if !names.iter().any(|n| n.starts_with(spec.prefix)) {
            errors.push(format!(
                "GATE-ID: missing non-ignored test symbol matching '{}*' for {} in '{}'.",
                spec.prefix, spec.id, spec.crate_dir
            ));
        }
    }
}

fn collect_real_test_fn_names(
    repo_root: &Path,
    crate_dir: &str,
    errors: &mut Vec<String>,
) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for sub in ["tests", "src"] {
        let dir = repo_root.join(crate_dir).join(sub);
        if dir.is_dir() {
            walk_test_rs_files(repo_root, &dir, 0, &mut out, errors);
        }
    }
    out
}

fn walk_test_rs_files(
    repo_root: &Path,
    dir: &Path,
    depth: usize,
    out: &mut std::collections::BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "GATE-ID: directory nesting exceeded {MAX_WALK_DEPTH} under {}.",
            dir.display()
        ));
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        errors.push(format!("GATE-ID: cannot read {}.", dir.display()));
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
            errors.push(format!("GATE-ID: symlinked path '{rel}' is forbidden."));
            continue;
        }
        if meta.is_dir() {
            walk_test_rs_files(repo_root, &path, depth + 1, out, errors);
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
                errors.push(format!("GATE-ID: cannot read '{rel}': {e}"));
                continue;
            }
        };
        extract_non_ignored_test_fns(&text, out);
    }
}

fn is_test_attribute_body(raw: &str) -> bool {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact == "test" || compact.starts_with("test(") {
        return true;
    }
    compact == "tokio::test" || compact.starts_with("tokio::test(")
}

fn is_ignore_attribute_body(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed == "ignore"
        || trimmed.starts_with("ignore(")
        || trimmed.starts_with("ignore=")
        || trimmed.starts_with("ignore ")
    {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("cfg_attr")
        && let Some(inner) = rest.trim_start().strip_prefix('(')
        && let Some(inner) = inner.strip_suffix(')')
    {
        return inner.split(',').skip(1).any(|part| {
            let p = part.trim();
            p == "ignore" || p.starts_with("ignore=") || p.starts_with("ignore(")
        });
    }
    false
}

fn extract_non_ignored_test_fns(src: &str, out: &mut std::collections::BTreeSet<String>) {
    let stripped = strip_rust_comments_and_strings(src);
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    let mut saw_test_attr = false;
    let mut saw_ignore_attr = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' && bytes.get(i + 1) == Some(&b'[') {
            let start = i + 2;
            let mut j = start;
            let mut depth = 1usize;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'[' => depth += 1,
                    b']' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            let body = &stripped[start..j.saturating_sub(1)];
            if is_test_attribute_body(body) {
                saw_test_attr = true;
            }
            if is_ignore_attribute_body(body) {
                saw_ignore_attr = true;
            }
            i = j;
            continue;
        }
        if b == b';' || b == b'{' || b == b'}' {
            saw_test_attr = false;
            saw_ignore_attr = false;
            i += 1;
            continue;
        }
        if is_rust_ident_byte(b) && (i == 0 || !is_rust_ident_byte(bytes[i - 1])) {
            let start = i;
            let mut j = i + 1;
            while j < bytes.len() && is_rust_ident_byte(bytes[j]) {
                j += 1;
            }
            let word = &stripped[start..j];
            if word == "fn" {
                let mut k = j;
                while k < bytes.len() && bytes[k].is_ascii_whitespace() {
                    k += 1;
                }
                if let Some(&nb) = bytes.get(k)
                    && (nb.is_ascii_alphabetic() || nb == b'_')
                {
                    let nstart = k;
                    k += 1;
                    while k < bytes.len() && is_rust_ident_byte(bytes[k]) {
                        k += 1;
                    }
                    let ident = &stripped[nstart..k];
                    let mut m = k;
                    while m < bytes.len() && bytes[m].is_ascii_whitespace() {
                        m += 1;
                    }
                    if matches!(bytes.get(m), Some(b'(' | b'<'))
                        && saw_test_attr
                        && !saw_ignore_attr
                    {
                        out.insert(ident.to_owned());
                    }
                }
                saw_test_attr = false;
                saw_ignore_attr = false;
            }
            i = j;
            continue;
        }
        i += 1;
    }
}

pub(crate) fn check_assurance_liveness_wiring_strict(repo_root: &Path, errors: &mut Vec<String>) {
    const MAX_ASSURANCE_FILE_BYTES: u64 = 4 * 1024 * 1024;
    const REQUIREMENTS: &[(&str, &[&str])] = &[
        (
            "crates/srx-verify/src/engine.rs",
            &["UnknownReason::DetectorInert", "run_liveness"],
        ),
        (
            "crates/srx-verify/src/main.rs",
            &["--self-test", "run_liveness"],
        ),
        (
            "crates/srx-wasm/src/main.rs",
            &["--self-test", "--validate-module"],
        ),
        (
            "crates/srxd/src/lib.rs",
            &["LivenessCache", "srx_assure_v1"],
        ),
        (
            "crates/srx/src/workers.rs",
            &["VerifyAction::Gate", "DetectorInert"],
        ),
    ];

    for (rel, needles) in REQUIREMENTS {
        let path = repo_root.join(rel);
        let text = match crate::dispatch::read_regular_utf8_capped(&path, MAX_ASSURANCE_FILE_BYTES)
        {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!(
                    "DetectorInert: SRX-ASSURE-08 missing or unreadable '{rel}': {e}"
                ));
                continue;
            }
        };
        for needle in *needles {
            if !text.contains(needle) {
                errors.push(format!(
                    "DetectorInert: SRX-ASSURE-08 '{rel}' missing required symbol '{needle}'"
                ));
            }
        }
    }
}

fn check_abi_counters(repo_root: &Path, errors: &mut Vec<String>) {
    if repo_root.join("crates/srx-proto/Cargo.toml").is_file() {
        check_abi_file_markers(
            repo_root,
            "crates/srx-proto/src/version.rs",
            &[
                "pub const PROTO_MAJOR: u16 = 1;",
                "pub const PROTO_MINOR: u16 = 1;",
            ],
            "PROTO_MAJOR/PROTO_MINOR",
            errors,
        );
    }
    if repo_root.join("crates/srx-mobile/Cargo.toml").is_file() {
        check_abi_file_markers(
            repo_root,
            "crates/srx-mobile/src/types.rs",
            &["pub const SRX_MOBILE_ABI_VERSION: u32 = 1;"],
            "SRX_MOBILE_ABI_VERSION",
            errors,
        );
    }
    if repo_root.join("prangri/Cargo.toml").is_file() {
        check_abi_file_markers(
            repo_root,
            "prangri/crates/pn-ffi/src/lib.rs",
            &["pub const SRX_ABI_VERSION: u32 = 1;"],
            "SRX_ABI_VERSION",
            errors,
        );
        check_abi_file_markers(
            repo_root,
            "prangri/crates/pn-sbc/src/abi.rs",
            &["pub const SRX_ABI_VERSION: u32 = 1;"],
            "SRX_ABI_VERSION",
            errors,
        );
        check_abi_file_markers(
            repo_root,
            "prangri/crates/pn-ffi/src/host_abi.rs",
            &["pub const PN_HOST_ABI_VERSION: u32 = 1;"],
            "PN_HOST_ABI_VERSION",
            errors,
        );
        check_abi_file_markers(
            repo_root,
            "prangri/crates/pn-ffi/abi/pn_host.h",
            &["#define PN_HOST_ABI_VERSION 1u"],
            "PN_HOST_ABI_VERSION",
            errors,
        );
    }
    if repo_root.join("mandrh/Cargo.toml").is_file() {
        check_abi_file_markers(
            repo_root,
            "mandrh/crates/mn-abi/src/lib.rs",
            &["mn-abi-v1", "pub const MAX_RING0_OPS: usize = 12;"],
            "mn-abi-v1",
            errors,
        );
    }
}

fn check_rings_arch_strict(repo_root: &Path, errors: &mut Vec<String>) {
    if !repo_root.join("crates/srxd/Cargo.toml").is_file() {
        return;
    }
    let report = match crate::arch::check_repo(repo_root) {
        Ok(r) => r,
        Err(e) => {
            errors.push(format!("Rings arch check failed: {e}"));
            return;
        }
    };
    if report.is_ok(true) {
        return;
    }
    for name in &report.unmapped_members {
        errors.push(format!(
            "Rings arch: unmapped workspace member '{name}' (add to LAYER_MAP)"
        ));
    }
    for name in &report.unknown_mapped {
        errors.push(format!(
            "Rings arch: unknown crate '{name}' in LAYER_MAP (not in workspace members)"
        ));
    }
    for (from, dep) in &report.forbidden_deps {
        errors.push(format!(
            "Rings arch: L0/L1 crate '{from}' depends on forbidden crate '{dep}'"
        ));
    }
    for (from, to, kind) in &report.new_violations {
        errors.push(format!(
            "Rings arch: upward layer edge '{from}' -> '{to}' ({kind})"
        ));
    }
    for (from, to) in &report.stale_ratchet {
        errors.push(format!(
            "Rings arch: stale LEGACY_UPWARD_RATCHET entry '{from}' -> '{to}'"
        ));
    }
    for (from, to, kind) in &report.upward_edges {
        errors.push(format!(
            "Rings arch (strict): upward edge '{from}' -> '{to}' ({kind})"
        ));
    }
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
    println!("OK: K-INV-15 46-crate dependency, feature, and environment walls passed.");
    Ok(())
}

pub fn run_cli(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let mut strict = false;
    let mut run_main = false;
    let mut run_k = false;
    for arg in args {
        match arg.as_str() {
            "--strict" => strict = true,
            "--k-inv-15" | "k-inv-15" => run_k = true,
            "--all" => {
                run_main = true;
                run_k = true;
            }
            "-h" | "--help" | "help" => {
                println!("Usage: cargo xtask validate [--strict] [--k-inv-15|--all]");
                return Ok(());
            }
            other => {
                return Err(format!(
                    "Unknown validate argument '{other}'. Use --strict, --k-inv-15, or --all."
                ));
            }
        }
    }
    if !run_main && !run_k {
        run_main = true;
    }
    if run_main {
        run_with_options(repo_root, strict)?;
    }
    if run_k {
        run_k_inv_15(repo_root)?;
    }
    Ok(())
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
    "srx-lsp",
    "srx-pair",
];

const K_INV_15_TRACK_B_BANNED: &[&str] = &[
    "srx-sn",
    "srx-sbc",
    "sn-base",
    "sn-sys",
    "mn-abi",
    "mn-vmm",
    "mn-cli",
    "mn-attest",
    "pn-core",
    "pn-diff",
    "pn-ffi",
    "pn-layout",
    "pn-platform",
    "pn-render",
    "pn-sbc",
    "pn-seam",
    "pn-shell",
    "pn-web",
    "pn-widgets",
    "pn-xtask",
];

const SITE_PN_WEB_MANIFEST: &str = "tools/srx-site/Cargo.toml";
const ALLOWED_FIRST_PARTY_GIT_SOURCES: &[&str] = &["https://github.com/Tantrh/prangri"];

const K_INV_15_GLOBAL_BANNED: &[&str] = &[
    "kube",
    "k8s-openapi",
    "async-nats",
    "spiffe",
    "postgres",
    "tokio-postgres",
    "sqlx",
    "diesel",
    "libpq",
    "pq-sys",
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
        "srxd" => &["rustls", "iroh", "webpki-roots", "landlock", "seccompiler"],
        "srx-sandbox" | "srx-ui" => &[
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
    for banned in K_INV_15_GLOBAL_BANNED.iter().chain(K_INV_15_TRACK_B_BANNED) {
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
    if pkg != "srx"
        && pkg != "srx-tui"
        && pkg != "srx-drive"
        && crate::tree_contains_crate(tree, "ratatui")
    {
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
            "srxd" | "srx-sandbox" | "srx-ui" | "srx-drive" | "srx-llm" | "srx-collab"
            | "srx-wasm" | "srx" | "srx-editor" | "srx-webview" => &["--no-default-features"],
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
            &[
                "tree",
                "--edges",
                "no-dev",
                "-p",
                "srx-llm",
                "--features",
                "local-infer",
            ],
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
        (
            &[
                "tree",
                "--edges",
                "no-dev",
                "--no-default-features",
                "--features",
                "ade,native-ts,grammars",
                "-p",
                "srx-editor",
            ],
            "srx-editor (--no-default-features --features ade,native-ts,grammars)",
            &[
                "rusqlite",
                "tokio",
                "srxd",
                "rustls",
                "native-tls",
                "openssl-sys",
                "aws-lc-rs",
                "hyper",
            ],
        ),
        (
            &[
                "tree",
                "--edges",
                "no-dev",
                "--no-default-features",
                "--features",
                "worker",
                "-p",
                "srx-webview",
            ],
            "srx-webview (--no-default-features --features worker)",
            &[
                "hyper",
                "tokio",
                "rustls",
                "native-tls",
                "rusqlite",
                "srxd",
                "webkit2gtk-sys",
                "gtk4-sys",
                "mupdf",
                "wry",
                "tao",
                "openssl-sys",
                "aws-lc-rs",
            ],
        ),
        (
            &[
                "tree",
                "--edges",
                "no-dev",
                "--all-features",
                "-p",
                "srx-webview",
            ],
            "srx-webview (--all-features)",
            &[
                "rusqlite",
                "srxd",
                "webkit2gtk-sys",
                "gtk4-sys",
                "mupdf",
                "wry",
                "tao",
                "openssl-sys",
                "native-tls",
                "aws-lc-rs",
            ],
        ),
    ];
    for (args, label, banned_list) in feature_walls {
        match crate::capture_cargo_stdout(repo_root, args) {
            Ok(tree) => {
                for banned in banned_list.iter().chain(K_INV_15_TRACK_B_BANNED) {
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

fn is_k_inv_15_dep_section(section: &str) -> bool {
    section == "dependencies"
        || section == "dev-dependencies"
        || section == "build-dependencies"
        || section == "workspace.dependencies"
        || section.ends_with(".dependencies")
        || section.ends_with(".dev-dependencies")
        || section.ends_with(".build-dependencies")
        || section == "patch"
        || section.starts_with("patch.")
        || section == "replace"
        || section.starts_with("replace.")
}

fn k_inv_15_dep_table_crate(section: &str) -> Option<&str> {
    for marker in [
        "workspace.dependencies.",
        ".dev-dependencies.",
        ".build-dependencies.",
        ".dependencies.",
        "dev-dependencies.",
        "build-dependencies.",
        "dependencies.",
    ] {
        if let Some(rest) = section.strip_prefix(marker) {
            return Some(rest.trim_matches('"').trim_matches('\''));
        }
        if let Some(idx) = section.find(marker) {
            let rest = &section[idx + marker.len()..];
            return Some(rest.trim_matches('"').trim_matches('\''));
        }
    }
    None
}

fn extract_toml_string_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut rest = line;
    while let Some(pos) = rest.find(key) {
        let before_ok =
            pos == 0 || matches!(rest.as_bytes()[pos - 1], b' ' | b'\t' | b'{' | b',' | b'\n');
        let after = rest[pos + key.len()..].trim_start();
        if before_ok && let Some(eq_rest) = after.strip_prefix('=') {
            let val = eq_rest.trim_start();
            if let Some(quoted) = val.strip_prefix('"') {
                let end = quoted.find('"')?;
                return Some(&quoted[..end]);
            }
            if let Some(quoted) = val.strip_prefix('\'') {
                let end = quoted.find('\'')?;
                return Some(&quoted[..end]);
            }
        }
        rest = &rest[pos + key.len()..];
    }
    None
}

fn is_forbidden_track_b_path(raw_path: &str) -> bool {
    let norm = raw_path.replace('\\', "/");
    norm == "prangri"
        || norm == "shulni"
        || norm.contains("prangri/")
        || norm.contains("shulni/")
        || norm.ends_with("/prangri")
        || norm.ends_with("/shulni")
}

fn is_full_git_rev(rev: &str) -> bool {
    rev.len() == 40 && rev.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_allowed_site_pn_web_line(rel: &str, key: &str, line: &str) -> bool {
    rel == SITE_PN_WEB_MANIFEST
        && key == "pn-web"
        && extract_toml_string_field(line, "package").is_none_or(|p| p == "pn-web")
        && extract_toml_string_field(line, "path").is_none()
        && extract_toml_string_field(line, "branch").is_none()
        && extract_toml_string_field(line, "tag").is_none()
        && extract_toml_string_field(line, "git")
            .is_some_and(|u| ALLOWED_FIRST_PARTY_GIT_SOURCES.contains(&u))
        && extract_toml_string_field(line, "rev").is_some_and(is_full_git_rev)
}

fn check_k_inv_15_manifest_text(rel: &str, text: &str, errors: &mut Vec<String>) {
    let mut section = String::new();
    let mut in_workspace_exclude = false;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_owned();
            in_workspace_exclude = false;
            if let Some(dep_crate) = k_inv_15_dep_table_crate(&section) {
                if K_INV_15_TRACK_B_BANNED.contains(&dep_crate) {
                    errors.push(format!(
                        "K-INV-15a: forbidden Track B dependency table '{dep_crate}' in '{rel}:{line_no}'."
                    ));
                } else if dep_crate == "srx-site" {
                    errors.push(format!(
                        "K-INV-15a: forbidden dependency table 'srx-site' in '{rel}:{line_no}'."
                    ));
                }
            }
            continue;
        }
        if section == "workspace" {
            if in_workspace_exclude {
                if line.contains(']') {
                    in_workspace_exclude = false;
                }
                continue;
            }
            if line.starts_with("exclude")
                && let Some(eq_rest) = line.split_once('=').map(|(_, rhs)| rhs.trim_start())
                && eq_rest.starts_with('[')
            {
                if !eq_rest.contains(']') {
                    in_workspace_exclude = true;
                }
                continue;
            }
        }
        let in_dep_section =
            is_k_inv_15_dep_section(&section) || k_inv_15_dep_table_crate(&section).is_some();
        if !in_dep_section {
            continue;
        }
        let key = line
            .split_once('=')
            .map(|(lhs, _)| lhs.trim().trim_matches('"').trim_matches('\''))
            .unwrap_or("");
        if key == "srx-site" {
            errors.push(format!(
                "K-INV-15a: forbidden dependency on excluded website generator 'srx-site' in '{rel}:{line_no}'."
            ));
        } else if K_INV_15_TRACK_B_BANNED.contains(&key)
            && !is_allowed_site_pn_web_line(rel, key, line)
        {
            errors.push(format!(
                "K-INV-15a: forbidden Track B dependency '{key}' in '{rel}:{line_no}'."
            ));
        }
        if let Some(pkg) = extract_toml_string_field(line, "package") {
            if pkg == "srx-site" {
                errors.push(format!(
                    "K-INV-15a: forbidden package 'srx-site' in '{rel}:{line_no}'."
                ));
            } else if K_INV_15_TRACK_B_BANNED.contains(&pkg)
                && !is_allowed_site_pn_web_line(rel, key, line)
            {
                errors.push(format!(
                    "K-INV-15a: forbidden Track B package '{pkg}' in '{rel}:{line_no}'."
                ));
            }
        }
        if let Some(path_val) = extract_toml_string_field(line, "path")
            && is_forbidden_track_b_path(path_val)
        {
            errors.push(format!(
                "K-INV-15a: forbidden Track B path edge '{path_val}' in '{rel}:{line_no}'."
            ));
        }
    }
}

fn check_k_inv_15_manifest_walls(repo_root: &Path, errors: &mut Vec<String>) {
    let mut manifests = Vec::new();
    let root_manifest = repo_root.join("Cargo.toml");
    if let Ok(meta) = fs::symlink_metadata(&root_manifest)
        && !meta.file_type().is_symlink()
        && meta.is_file()
    {
        manifests.push(root_manifest);
    }
    for sub_dir_name in ["crates", "tools"] {
        let sub_dir = repo_root.join(sub_dir_name);
        if let Ok(entries) = fs::read_dir(&sub_dir) {
            let mut pkg_dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
            pkg_dirs.sort();
            for dir in pkg_dirs {
                let Ok(dmeta) = fs::symlink_metadata(&dir) else {
                    continue;
                };
                if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                    continue;
                }
                let manifest = dir.join("Cargo.toml");
                if let Ok(mmeta) = fs::symlink_metadata(&manifest)
                    && !mmeta.file_type().is_symlink()
                    && mmeta.is_file()
                {
                    manifests.push(manifest);
                }
            }
        }
    }
    for manifest in manifests {
        let rel = manifest
            .strip_prefix(repo_root)
            .unwrap_or(&manifest)
            .to_string_lossy()
            .replace('\\', "/");
        match crate::dispatch::read_regular_utf8_capped(&manifest, MAX_SOURCE_SCAN_BYTES) {
            Ok(text) => check_k_inv_15_manifest_text(&rel, &text, errors),
            Err(e) => errors.push(format!("K-INV-15a: cannot read '{rel}': {e}")),
        }
    }
}

fn check_k_inv_15_source_walls(repo_root: &Path, errors: &mut Vec<String>) {
    check_k_inv_15_manifest_walls(repo_root, errors);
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
            let is_byok_strip_list = rel == "crates/srx-sandbox/src/byok_guard.rs"
                && !text.contains("env::var")
                && !text.contains("env::vars")
                && !text.contains("option_env!")
                && !text.contains("from_env(");
            if !is_byok_strip_list {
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

    for sub in ["prangri", "shulni", "mandrh"] {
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
        "\"tools/srx-docgen/**\"",
        "\"tools/srx-research/**\"",
        "\"tools/srx-track/**\"",
        "\"crates/srx-policy/policies/**\"",
        "\"tools/srx-font/**\"",
        "\"crates/srx-icons/**\"",
        "\"tools/srx-site/**\"",
        "\"tools/srx-xtask/**\"",
    ];
    for rel in [
        ".github/workflows/website.yml",
        ".github/workflows/pages.yml",
    ] {
        let path = repo_root.join(rel);
        if !path.is_file() {
            continue;
        }
        let Ok(text) = crate::dispatch::read_regular_utf8_capped(&path, MAX_MANIFEST_BYTES) else {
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
    crate::is_invisible_format(c)
}

const MAX_SVG_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_GITMODULES_BYTES: u64 = 256 * 1024;
const MAX_VENDOR_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ALLOWED_SIGNERS_BYTES: u64 = 64 * 1024;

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
            "Forbidden shell or PowerShell script '{rel}'. Use pure Rust in tools/srx-xtask."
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

fn check_no_room_a_checkout_in_root(repo_root: &Path, errors: &mut Vec<String>) {
    const FORBIDDEN_ROOM_A_DIRS: &[&str] = &[
        "orca", "opencode", "t3code", "zed", "multica", "logseq", "sublime",
    ];
    for name in FORBIDDEN_ROOM_A_DIRS {
        if fs::symlink_metadata(repo_root.join(name)).is_ok() {
            errors.push(format!(
                "Room A/B violation: external reference directory '{name}/' must live in SRX_ROOM_A_DIR outside the repository root (see design/labs.md)."
            ));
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
    const FFI_LEAF_UNSAFE_ALLOWLIST: &[&str] = &[
        "srx-editor-ffi",
        "srx-pty-ffi",
        "srx-webview-ffi",
        "srx-kit-ffi",
    ];
    let mut crate_dirs = Vec::new();
    for root_name in ["crates", "tools"] {
        let base_dir = repo_root.join(root_name);
        match fs::symlink_metadata(&base_dir) {
            Ok(m) if m.file_type().is_symlink() => {
                errors.push(format!("Symlinked {root_name}/ directory is forbidden."));
                continue;
            }
            Ok(m) if !m.file_type().is_dir() => continue,
            Err(_) => continue,
            Ok(_) => {}
        }
        let Ok(entries) = fs::read_dir(&base_dir) else {
            errors.push(format!("Cannot read {}", base_dir.display()));
            continue;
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
    }
    crate_dirs.sort();
    for dir in crate_dirs {
        let crate_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        let manifest_path = dir.join("Cargo.toml");
        let manifest_rel = manifest_path
            .strip_prefix(repo_root)
            .unwrap_or(&manifest_path)
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(content) =
            crate::dispatch::read_regular_utf8_capped(&manifest_path, MAX_MANIFEST_BYTES)
        else {
            errors.push(format!("Cannot read {manifest_rel}."));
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

        if UNSAFE_DENY_ALLOWLIST.contains(&crate_name.as_str())
            || FFI_LEAF_UNSAFE_ALLOWLIST.contains(&crate_name.as_str())
        {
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
            if FFI_LEAF_UNSAFE_ALLOWLIST.contains(&crate_name.as_str()) && dir.join("src").is_dir()
            {
                check_ffi_leaf_unsafe_boundary(&dir, &crate_name, errors);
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
            let Ok(text) =
                crate::dispatch::read_regular_utf8_capped(&lib_rs, MAX_SOURCE_SCAN_BYTES)
            else {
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
        let Ok(text) = crate::dispatch::read_regular_utf8_capped(&path, MAX_SOURCE_SCAN_BYTES)
        else {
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

fn contains_ident_word(line: &str, word: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while let Some(offset) = line[i..].find(word) {
        let start = i + offset;
        let end = start + word.len();
        let prev_ident = start > 0 && is_rust_ident_byte(bytes[start - 1]);
        let next_ident = end < bytes.len() && is_rust_ident_byte(bytes[end]);
        if !prev_ident && !next_ident {
            return true;
        }
        i = end;
    }
    false
}

/// Checks post-`M3` `*-ffi` leaves (`design/apps.md` §5):
/// - `src/lib.rs` must declare `#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]`.
/// - `unsafe` tokens and `allow(unsafe_code)` are restricted strictly to `src/ffi.rs`.
/// - `#[repr(C)]` struct bodies must not contain `usize` or `isize` fields.
pub(crate) fn check_ffi_leaf_unsafe_boundary(
    crate_dir: &Path,
    crate_name: &str,
    errors: &mut Vec<String>,
) {
    let lib_rs = crate_dir.join("src/lib.rs");
    match fs::symlink_metadata(&lib_rs) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            errors.push(format!(
                "crates/{crate_name}/src/lib.rs must be a regular non-symlink file."
            ));
            return;
        }
        Ok(_) => {
            let Ok(text) =
                crate::dispatch::read_regular_utf8_capped(&lib_rs, MAX_SOURCE_SCAN_BYTES)
            else {
                errors.push(format!("Cannot read crates/{crate_name}/src/lib.rs."));
                return;
            };
            let compact: String = text
                .lines()
                .map(|l| l.split("//").next().unwrap_or(l))
                .collect::<Vec<_>>()
                .join("\n")
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            if compact.contains("#![allow(unsafe_code)]") {
                errors.push(format!(
                    "crates/{crate_name}/src/lib.rs must not declare `#![allow(unsafe_code)]`."
                ));
            }
            if !compact.contains("#![deny(unsafe_code)]")
                && !compact.contains("#![forbid(unsafe_code)]")
            {
                errors.push(format!(
                    "crates/{crate_name}/src/lib.rs must declare `#![deny(unsafe_code)]` or `#![forbid(unsafe_code)]`."
                ));
            }
        }
        Err(_) => {
            errors.push(format!("Missing crates/{crate_name}/src/lib.rs."));
            return;
        }
    }
    let src_dir = crate_dir.join("src");
    walk_ffi_leaf_rs(&src_dir, &src_dir, crate_name, 0, errors);
}

fn walk_ffi_leaf_rs(
    src_root: &Path,
    dir: &Path,
    crate_name: &str,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if depth > MAX_WALK_DEPTH {
        errors.push(format!(
            "Directory recursion limit exceeded under crates/{crate_name}/src at {}.",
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
            errors.push(format!("Cannot inspect crates/{crate_name}/src/{rel}."));
            continue;
        };
        if meta.file_type().is_symlink() {
            errors.push(format!(
                "Symlinked entry 'crates/{crate_name}/src/{rel}' is forbidden."
            ));
            continue;
        }
        if meta.is_dir() {
            walk_ffi_leaf_rs(src_root, &path, crate_name, depth + 1, errors);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(text) = crate::dispatch::read_regular_utf8_capped(&path, MAX_SOURCE_SCAN_BYTES)
        else {
            errors.push(format!("Cannot read crates/{crate_name}/src/{rel}."));
            continue;
        };
        let is_ffi_rs = rel == "ffi.rs";
        let stripped = strip_rust_comments_and_strings(&text);
        check_ffi_leaf_source(crate_name, &rel, is_ffi_rs, &stripped, errors);
    }
}

fn check_ffi_leaf_source(
    crate_name: &str,
    rel: &str,
    is_ffi_rs: bool,
    stripped: &str,
    errors: &mut Vec<String>,
) {
    let mut pending_repr_c = false;
    let mut in_repr_c_struct = false;
    let mut brace_depth: usize = 0;

    for (idx, code_line) in stripped.lines().enumerate() {
        let line_no = idx + 1;
        let compact: String = code_line
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();

        if !is_ffi_rs {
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
                errors.push(format!(
                    "Forbidden `unsafe` token in crates/{crate_name}/src/{rel}:{line_no} (only src/ffi.rs may use `unsafe`)."
                ));
            }
            if compact.contains("allow(unsafe_code)") {
                errors.push(format!(
                    "Forbidden `allow(unsafe_code)` in crates/{crate_name}/src/{rel}:{line_no} (only src/ffi.rs may allow `unsafe`)."
                ));
            }
        }

        if compact.contains("repr(C)") || compact.contains("repr(C,") {
            pending_repr_c = true;
        }
        if pending_repr_c && contains_ident_word(code_line, "struct") {
            pending_repr_c = false;
            in_repr_c_struct = true;
            brace_depth = 0;
        } else if pending_repr_c
            && !compact.is_empty()
            && !compact.starts_with("#[")
            && (contains_ident_word(code_line, "fn")
                || contains_ident_word(code_line, "impl")
                || contains_ident_word(code_line, "mod"))
        {
            pending_repr_c = false;
        }

        if in_repr_c_struct {
            let opens = code_line.chars().filter(|&c| c == '{').count();
            let closes = code_line.chars().filter(|&c| c == '}').count();
            let active_body = brace_depth > 0 || opens > 0;
            if active_body {
                if contains_ident_word(code_line, "usize") {
                    errors.push(format!(
                        "Forbidden `usize` field in `#[repr(C)]` struct at crates/{crate_name}/src/{rel}:{line_no} (use fixed-width u32/u64)."
                    ));
                }
                if contains_ident_word(code_line, "isize") {
                    errors.push(format!(
                        "Forbidden `isize` field in `#[repr(C)]` struct at crates/{crate_name}/src/{rel}:{line_no} (use fixed-width i32/i64)."
                    ));
                }
            }
            brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
            if (opens > 0 || active_body)
                && brace_depth == 0
                && (closes > 0 || code_line.contains(';'))
            {
                in_repr_c_struct = false;
            }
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

#[derive(Default)]
struct VendorCrateProvenance {
    name: Option<String>,
    version: Option<String>,
    path: Option<String>,
    license: Option<String>,
    upstream_repo: Option<String>,
    source_url: Option<String>,
    crate_sha256: Option<String>,
    local_tree_sha256: Option<String>,
    modified_files: Vec<String>,
    rationale: Option<String>,
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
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

fn unquote_yaml_value(raw: &str) -> String {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    } else if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        inner.to_owned()
    } else {
        s.to_owned()
    }
}

fn parse_vendor_provenance_yaml(text: &str) -> Result<Vec<VendorCrateProvenance>, String> {
    let mut schema_version: Option<u32> = None;
    let mut in_crates = false;
    let mut in_modified_files = false;
    let mut items: Vec<VendorCrateProvenance> = Vec::new();
    let mut current: Option<VendorCrateProvenance> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let without_comment = strip_yaml_comment(raw_line);
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !in_crates {
            if let Some(val) = trimmed.strip_prefix("schema_version:") {
                let parsed = val.trim().parse::<u32>().map_err(|_| {
                    format!("vendor/PROVENANCE.yaml:{line_no}: invalid schema_version")
                })?;
                schema_version = Some(parsed);
                continue;
            }
            if trimmed == "crates:" {
                in_crates = true;
                continue;
            }
            return Err(format!(
                "vendor/PROVENANCE.yaml:{line_no}: unexpected line '{trimmed}'"
            ));
        }

        let indent = without_comment.len() - without_comment.trim_start().len();
        if in_modified_files
            && indent >= 6
            && let Some(rest) = trimmed.strip_prefix("- ")
        {
            let entry = current.as_mut().ok_or_else(|| {
                format!("vendor/PROVENANCE.yaml:{line_no}: modified_files item without crate entry")
            })?;
            entry.modified_files.push(unquote_yaml_value(rest));
            continue;
        }

        if indent <= 2
            && let Some(rest) = trimmed.strip_prefix("- ")
        {
            if let Some(prev) = current.take() {
                items.push(prev);
            }
            in_modified_files = false;
            let mut next = VendorCrateProvenance::default();
            let (k, v) = rest.split_once(':').ok_or_else(|| {
                format!("vendor/PROVENANCE.yaml:{line_no}: expected key: value after '- '")
            })?;
            apply_vendor_kv(
                &mut next,
                k.trim(),
                v.trim(),
                line_no,
                &mut in_modified_files,
            )?;
            current = Some(next);
            continue;
        }

        in_modified_files = false;
        let entry = current.as_mut().ok_or_else(|| {
            format!("vendor/PROVENANCE.yaml:{line_no}: field without leading crate entry")
        })?;
        let (k, v) = trimmed
            .split_once(':')
            .ok_or_else(|| format!("vendor/PROVENANCE.yaml:{line_no}: expected key: value"))?;
        apply_vendor_kv(entry, k.trim(), v.trim(), line_no, &mut in_modified_files)?;
    }
    if let Some(prev) = current.take() {
        items.push(prev);
    }
    if schema_version != Some(1) {
        return Err(format!(
            "vendor/PROVENANCE.yaml: expected schema_version: 1 (got {schema_version:?})"
        ));
    }
    Ok(items)
}

fn apply_vendor_kv(
    entry: &mut VendorCrateProvenance,
    key: &str,
    raw_val: &str,
    line_no: usize,
    in_modified_files: &mut bool,
) -> Result<(), String> {
    if key == "modified_files" {
        if !raw_val.is_empty() {
            return Err(format!(
                "vendor/PROVENANCE.yaml:{line_no}: modified_files must be a YAML list"
            ));
        }
        *in_modified_files = true;
        return Ok(());
    }
    let val = unquote_yaml_value(raw_val);
    match key {
        "name" => entry.name = Some(val),
        "version" => entry.version = Some(val),
        "path" => entry.path = Some(val),
        "license" => entry.license = Some(val),
        "upstream_repo" => entry.upstream_repo = Some(val),
        "source_url" => entry.source_url = Some(val),
        "crate_sha256" => entry.crate_sha256 = Some(val.to_ascii_lowercase()),
        "local_tree_sha256" => entry.local_tree_sha256 = Some(val.to_ascii_lowercase()),
        "rationale" => entry.rationale = Some(val),
        other => {
            return Err(format!(
                "vendor/PROVENANCE.yaml:{line_no}: unknown field '{other}'"
            ));
        }
    }
    Ok(())
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn has_banned_vendor_license(license: &str) -> bool {
    let upper = license.to_ascii_uppercase();
    [
        "GPL",
        "AGPL",
        "LGPL",
        "MPL",
        "EPL",
        "SSPL",
        "BSL",
        "FSL",
        "SUL",
        "ELV2",
        "COMMONS",
        "ALL RIGHTS",
        "PROPRIETARY",
    ]
    .iter()
    .any(|tok| upper.contains(tok))
}

fn collect_vendor_tree_files(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur)
        .map_err(|e| format!("cannot read vendor dir '{}': {e}", cur.display()))?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("cannot iterate '{}': {e}", cur.display()))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink disallowed inside vendored crate: '{}'",
                path.display()
            ));
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if meta.is_dir() {
            if name_str == ".git" || name_str == "target" {
                continue;
            }
            collect_vendor_tree_files(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| format!("strip_prefix failed for '{}': {e}", path.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = crate::dispatch::read_regular_bytes_capped(&path, MAX_VENDOR_FILE_BYTES)
                .map_err(|e| format!("cannot read '{}': {e}", path.display()))?;
            out.push((rel, bytes));
        } else {
            return Err(format!(
                "non-regular entry disallowed inside vendored crate: '{}'",
                path.display()
            ));
        }
    }
    Ok(())
}

fn compute_vendor_tree_sha256(crate_dir: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    collect_vendor_tree_files(crate_dir, crate_dir, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = crate::sha256::Sha256::new();
    for (rel, bytes) in files {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(bytes.len().to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn parse_package_manifest_meta(text: &str) -> (Option<String>, Option<String>, bool) {
    let mut section = String::new();
    let mut name = None;
    let mut version = None;
    let mut publish_false = false;
    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_owned();
            continue;
        }
        if section != "package" {
            continue;
        }
        if let Some(v) = extract_toml_string_field(line, "name") {
            name = Some(v.to_owned());
        } else if let Some(v) = extract_toml_string_field(line, "version") {
            version = Some(v.to_owned());
        } else if let Some((k, rhs)) = line.split_once('=')
            && k.trim() == "publish"
            && rhs.trim() == "false"
        {
            publish_false = true;
        }
    }
    (name, version, publish_false)
}

fn check_vendor_provenance(repo_root: &Path, errors: &mut Vec<String>) {
    let vendor_dir = repo_root.join("vendor");
    let prov_path = vendor_dir.join("PROVENANCE.yaml");
    if !vendor_dir.exists() {
        return;
    }

    let mut disk_dirs = std::collections::BTreeSet::new();
    match fs::read_dir(&vendor_dir) {
        Ok(entries) => {
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    errors.push("vendor/: failed to iterate directory".to_owned());
                    continue;
                };
                let p = entry.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    errors.push(format!("vendor/: cannot stat '{}'", p.display()));
                    continue;
                };
                if meta.file_type().is_symlink() {
                    errors.push(format!(
                        "vendor/: symlink disallowed directly under vendor/: '{}'",
                        entry.file_name().to_string_lossy()
                    ));
                    continue;
                }
                if meta.is_dir() {
                    disk_dirs.insert(format!("vendor/{}", entry.file_name().to_string_lossy()));
                }
            }
        }
        Err(e) => {
            errors.push(format!("vendor/: cannot read directory: {e}"));
            return;
        }
    }

    let prov_text = match crate::dispatch::read_regular_utf8_capped(&prov_path, MAX_MANIFEST_BYTES)
    {
        Ok(t) => t,
        Err(e) => {
            errors.push(format!("vendor/PROVENANCE.yaml missing or unreadable: {e}"));
            return;
        }
    };
    let entries = match parse_vendor_provenance_yaml(&prov_text) {
        Ok(v) => v,
        Err(e) => {
            errors.push(e);
            return;
        }
    };

    let notice_text =
        crate::dispatch::read_regular_utf8_capped(&repo_root.join("NOTICE"), MAX_MANIFEST_BYTES)
            .unwrap_or_default();
    let reuse_text = crate::dispatch::read_regular_utf8_capped(
        &repo_root.join("REUSE.toml"),
        MAX_MANIFEST_BYTES,
    )
    .unwrap_or_default();
    if !reuse_text.contains("vendor/PROVENANCE.yaml") {
        errors.push("REUSE.toml must annotate 'vendor/PROVENANCE.yaml'.".to_owned());
    }

    let mut seen_names = std::collections::BTreeSet::new();
    let mut manifest_paths = std::collections::BTreeSet::new();

    for item in entries {
        let Some(name) = item.name else {
            errors.push("vendor/PROVENANCE.yaml: crate entry missing 'name'".to_owned());
            continue;
        };
        if !seen_names.insert(name.clone()) {
            errors.push(format!(
                "vendor/PROVENANCE.yaml: duplicate crate name '{name}'"
            ));
        }
        let Some(version) = item.version else {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): missing 'version'"
            ));
            continue;
        };
        let Some(rel_path) = item.path else {
            errors.push(format!("vendor/PROVENANCE.yaml ({name}): missing 'path'"));
            continue;
        };
        let expected_path = format!("vendor/{name}");
        if rel_path != expected_path {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): path '{rel_path}' must equal '{expected_path}'"
            ));
        }
        if !manifest_paths.insert(rel_path.clone()) {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): duplicate path '{rel_path}'"
            ));
        }

        let license = item.license.unwrap_or_default();
        if license.trim().is_empty() || has_banned_vendor_license(&license) {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): disallowed or empty license '{license}'"
            ));
        }
        let upstream_repo = item.upstream_repo.unwrap_or_default();
        if !upstream_repo.starts_with("https://github.com/")
            || upstream_repo.to_ascii_lowercase().contains("sharbhlabs")
        {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): upstream_repo '{upstream_repo}' must be canonical https://github.com/ (never SharbhLabs)"
            ));
        }
        let source_url = item.source_url.unwrap_or_default();
        if !source_url.starts_with("https://crates.io/")
            || !source_url.contains(&name)
            || !source_url.contains(&version)
        {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): source_url '{source_url}' must be https://crates.io/ containing name and version"
            ));
        }
        let crate_sha = item.crate_sha256.unwrap_or_default();
        if !is_lower_hex_64(&crate_sha) {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): crate_sha256 must be 64 lowercase hex chars"
            ));
        }
        let local_sha = item.local_tree_sha256.unwrap_or_default();
        if !is_lower_hex_64(&local_sha) {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): local_tree_sha256 must be 64 lowercase hex chars"
            ));
        }
        if item
            .rationale
            .as_deref()
            .is_none_or(|r| r.trim().is_empty())
        {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): missing non-empty 'rationale'"
            ));
        }

        let crate_dir = repo_root.join(&rel_path);
        if !crate_dir.is_dir() {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): directory '{rel_path}' missing on disk"
            ));
            continue;
        }
        let cargo_toml_path = crate_dir.join("Cargo.toml");
        match crate::dispatch::read_regular_utf8_capped(&cargo_toml_path, MAX_MANIFEST_BYTES) {
            Ok(cargo_text) => {
                let (pkg_name, pkg_ver, publish_false) = parse_package_manifest_meta(&cargo_text);
                if pkg_name.as_deref() != Some(name.as_str()) {
                    errors.push(format!(
                        "{rel_path}/Cargo.toml: package.name {pkg_name:?} does not match '{name}'"
                    ));
                }
                if pkg_ver.as_deref() != Some(version.as_str()) {
                    errors.push(format!(
                        "{rel_path}/Cargo.toml: package.version {pkg_ver:?} does not match '{version}'"
                    ));
                }
                if !publish_false {
                    errors.push(format!("{rel_path}/Cargo.toml: must set publish = false"));
                }
            }
            Err(e) => errors.push(format!("{rel_path}/Cargo.toml unreadable: {e}")),
        }

        if item.modified_files.is_empty() {
            errors.push(format!(
                "vendor/PROVENANCE.yaml ({name}): modified_files must be non-empty"
            ));
        }
        for mod_rel in &item.modified_files {
            if mod_rel.starts_with('/') || mod_rel.contains("..") {
                errors.push(format!(
                    "vendor/PROVENANCE.yaml ({name}): invalid modified_files path '{mod_rel}'"
                ));
                continue;
            }
            let mod_path = crate_dir.join(mod_rel);
            let Ok(meta) = fs::symlink_metadata(&mod_path) else {
                errors.push(format!(
                    "vendor/PROVENANCE.yaml ({name}): modified file '{rel_path}/{mod_rel}' missing"
                ));
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                errors.push(format!(
                    "vendor/PROVENANCE.yaml ({name}): modified file '{rel_path}/{mod_rel}' must be a regular non-symlink file"
                ));
                continue;
            }
            match crate::dispatch::read_regular_utf8_capped(&mod_path, MAX_SOURCE_SCAN_BYTES) {
                Ok(content) => {
                    let has_header = content
                        .lines()
                        .take(25)
                        .any(|line| line.contains("Modified "));
                    if !has_header {
                        errors.push(format!(
                            "{rel_path}/{mod_rel}: missing Apache-2.0 Section 4(b) 'Modified ' notice in first 25 lines"
                        ));
                    }
                }
                Err(e) => errors.push(format!("{rel_path}/{mod_rel} unreadable: {e}")),
            }
        }

        match compute_vendor_tree_sha256(&crate_dir) {
            Ok(actual) => {
                if actual != local_sha {
                    errors.push(format!(
                        "vendor/PROVENANCE.yaml ({name}): local_tree_sha256 mismatch (manifest={local_sha}, actual={actual})"
                    ));
                }
            }
            Err(e) => errors.push(format!("vendor/PROVENANCE.yaml ({name}): {e}")),
        }

        if !notice_text.contains(&name) || !notice_text.contains(&version) {
            errors.push(format!(
                "NOTICE must cite vendored crate '{name}' version '{version}'."
            ));
        }
        let reuse_pat = format!("{rel_path}/**");
        if !reuse_text.contains(&reuse_pat) {
            errors.push(format!("REUSE.toml must annotate '{reuse_pat}'."));
        }
    }

    for extra in disk_dirs.difference(&manifest_paths) {
        errors.push(format!(
            "vendor/ directory '{extra}' is missing from vendor/PROVENANCE.yaml"
        ));
    }
    for missing in manifest_paths.difference(&disk_dirs) {
        errors.push(format!(
            "vendor/PROVENANCE.yaml entry '{missing}' does not exist under vendor/"
        ));
    }
}

fn check_cleanroom_assets(repo_root: &Path, errors: &mut Vec<String>) {
    const SKIP_DIRS: &[&str] = &[
        ".git",
        "target",
        "dist",
        ".srx",
        "shulni",
        "prangri",
        "mandrh",
        "gateway",
        "hub",
        "catalog",
        "apps",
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
        && let Ok(content) =
            crate::dispatch::read_regular_utf8_capped(&deny_path, MAX_MANIFEST_BYTES)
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
        check_deny_sources_no_git(&active, errors);
    }
}

fn allow_org_inline_has_entries(body: &str) -> bool {
    body.contains('"')
        || body.contains('\'')
        || body
            .split('[')
            .skip(1)
            .filter_map(|part| part.split(']').next())
            .any(|inner| inner.chars().any(|c| !c.is_ascii_whitespace() && c != ','))
}

fn validate_allow_git_fragment(fragment: &str, errors: &mut Vec<String>) {
    for raw_item in fragment.split(',') {
        let item = raw_item.trim();
        if item.is_empty() {
            continue;
        }
        let url = item
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| item.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')));
        let Some(url) = url.filter(|u| !u.is_empty()) else {
            errors.push(
                "deny.toml [sources] allow-git must contain only quoted allowed first-party URLs or remain empty (P-01 / design/labs.md)."
                    .to_owned(),
            );
            continue;
        };
        if !ALLOWED_FIRST_PARTY_GIT_SOURCES.contains(&url) {
            errors.push(format!(
                "deny.toml [sources] allow-git entry '{url}' is forbidden; only empty [] or {:?} is permitted (P-01 / design/labs.md).",
                ALLOWED_FIRST_PARTY_GIT_SOURCES
            ));
        }
    }
}

fn check_deny_sources_no_git(active: &str, errors: &mut Vec<String>) {
    let mut section = String::new();
    let mut in_allow_git = false;
    let mut in_allow_org_inline = false;
    let mut allow_org_nonempty = false;
    let mut in_allow_org_array = false;

    for raw_line in active.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_allow_git {
            if let Some((body, _)) = trimmed.split_once(']') {
                validate_allow_git_fragment(body, errors);
                in_allow_git = false;
            } else {
                validate_allow_git_fragment(trimmed, errors);
            }
            continue;
        }
        if in_allow_org_inline {
            if let Some((body, _)) = trimmed.split_once('}') {
                if allow_org_inline_has_entries(body) {
                    allow_org_nonempty = true;
                }
                if allow_org_nonempty {
                    errors.push(
                        "deny.toml [sources] must not allow external Git organizations via `allow-org` (P-01 / design/labs.md)."
                            .to_owned(),
                    );
                }
                in_allow_org_inline = false;
                allow_org_nonempty = false;
            } else if allow_org_inline_has_entries(trimmed) {
                allow_org_nonempty = true;
            }
            continue;
        }
        if in_allow_org_array {
            if let Some((body, _)) = trimmed.split_once(']') {
                if body.chars().any(|c| !c.is_ascii_whitespace() && c != ',') {
                    allow_org_nonempty = true;
                }
                if allow_org_nonempty {
                    errors.push(
                        "deny.toml [sources.allow-org] must stay empty (P-01 / design/labs.md)."
                            .to_owned(),
                    );
                }
                in_allow_org_array = false;
                allow_org_nonempty = false;
            } else if trimmed
                .chars()
                .any(|c| !c.is_ascii_whitespace() && c != ',')
            {
                allow_org_nonempty = true;
            }
            continue;
        }

        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = inner.trim().to_owned();
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();

        if section == "sources" {
            if key == "allow-git" {
                if let Some(rest) = val.strip_prefix('[') {
                    if let Some((body, _)) = rest.split_once(']') {
                        validate_allow_git_fragment(body, errors);
                    } else {
                        validate_allow_git_fragment(rest, errors);
                        in_allow_git = true;
                    }
                } else if !val.is_empty() {
                    errors.push(
                        "deny.toml [sources] allow-git must contain only quoted allowed first-party URLs or remain empty (P-01 / design/labs.md)."
                            .to_owned(),
                    );
                }
            } else if key == "allow-org" {
                if let Some(rest) = val.strip_prefix('{') {
                    if let Some((body, _)) = rest.split_once('}') {
                        if allow_org_inline_has_entries(body) {
                            errors.push(
                                "deny.toml [sources] must not allow external Git organizations via `allow-org` (P-01 / design/labs.md)."
                                    .to_owned(),
                            );
                        }
                    } else {
                        in_allow_org_inline = true;
                        allow_org_nonempty = allow_org_inline_has_entries(rest);
                    }
                } else if !val.is_empty() {
                    errors.push(
                        "deny.toml [sources] must not allow external Git organizations via `allow-org` (P-01 / design/labs.md)."
                            .to_owned(),
                    );
                }
            }
        } else if section == "sources.allow-org" || section.starts_with("sources.allow-org.") {
            if let Some(rest) = val.strip_prefix('[') {
                if let Some((body, _)) = rest.split_once(']') {
                    if body.chars().any(|c| !c.is_ascii_whitespace() && c != ',') {
                        errors.push(
                            "deny.toml [sources.allow-org] must stay empty (P-01 / design/labs.md)."
                                .to_owned(),
                        );
                    }
                } else {
                    in_allow_org_array = true;
                    allow_org_nonempty = rest.chars().any(|c| !c.is_ascii_whitespace() && c != ',');
                }
            } else if !val.is_empty() {
                errors.push(
                    "deny.toml [sources.allow-org] must stay empty (P-01 / design/labs.md)."
                        .to_owned(),
                );
            }
        }
    }
}

fn manifest_path_escapes_root(manifest_rel: &str, raw_path: &str) -> bool {
    let norm = raw_path.replace('\\', "/");
    let bytes = norm.as_bytes();
    if norm.is_empty()
        || norm.starts_with('/')
        || norm.starts_with('~')
        || norm.contains('$')
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
    {
        return true;
    }
    let mut depth = manifest_rel.rsplit_once('/').map_or(0usize, |(parent, _)| {
        parent
            .split('/')
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .count()
    });
    for seg in norm.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return true;
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    false
}

fn check_manifest_path_containment(repo_root: &Path, errors: &mut Vec<String>) {
    let mut manifests = Vec::new();
    for rel in ["Cargo.toml", "fuzz/Cargo.toml"] {
        let p = repo_root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&p)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            manifests.push((rel.to_owned(), p));
        }
    }
    for root_name in ["crates", "tools"] {
        let base = repo_root.join(root_name);
        let Ok(base_meta) = fs::symlink_metadata(&base) else {
            continue;
        };
        if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for dir in dirs {
            let Ok(dmeta) = fs::symlink_metadata(&dir) else {
                continue;
            };
            if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                continue;
            }
            let manifest = dir.join("Cargo.toml");
            if let Ok(mmeta) = fs::symlink_metadata(&manifest)
                && !mmeta.file_type().is_symlink()
                && mmeta.is_file()
            {
                let rel = manifest
                    .strip_prefix(repo_root)
                    .unwrap_or(&manifest)
                    .to_string_lossy()
                    .replace('\\', "/");
                manifests.push((rel, manifest));
            }
        }
    }

    for (rel, path) in manifests {
        let text = match crate::dispatch::read_regular_utf8_capped(&path, MAX_MANIFEST_BYTES) {
            Ok(t) => t,
            Err(e) => {
                errors.push(format!("Cannot read manifest '{rel}': {e}"));
                continue;
            }
        };
        let mut section = String::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = inner.trim().to_owned();
                continue;
            }
            let in_dep_section =
                is_k_inv_15_dep_section(&section) || k_inv_15_dep_table_crate(&section).is_some();
            if !in_dep_section {
                continue;
            }
            if let Some(raw_path) = extract_toml_string_field(line, "path")
                && manifest_path_escapes_root(&rel, raw_path)
            {
                errors.push(format!(
                    "Manifest '{rel}:{}' declares escaping dependency path '{raw_path}' outside repository root (P-01 / design/labs.md).",
                    idx + 1
                ));
            }
            if let Some(git_url) = extract_toml_string_field(line, "git") {
                let key = line
                    .split_once('=')
                    .map(|(lhs, _)| lhs.trim().trim_matches('"').trim_matches('\''))
                    .unwrap_or("");
                if !is_allowed_site_pn_web_line(&rel, key, line) {
                    errors.push(format!(
                        "Manifest '{rel}:{}' declares forbidden git dependency '{git_url}' (only 40-hex rev-pinned 'pn-web' in '{SITE_PN_WEB_MANIFEST}' is permitted; P-01 / design/labs.md).",
                        idx + 1
                    ));
                }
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
        let Ok(content) = crate::dispatch::read_regular_utf8_capped(&path, MAX_MANIFEST_BYTES)
        else {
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
    let Ok(content) = crate::dispatch::read_regular_utf8_capped(&path, MAX_MANIFEST_BYTES) else {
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
    const FORBIDDEN: &[&str] = &["srx", "srxd", "sn", "pn", "prx", "pg", "mn", "mnx"];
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
    } else if matches!(sku.pillar.as_str(), "shulni" | "prangri" | "mandrh")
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
    let Ok(text) = crate::dispatch::read_regular_utf8_capped(&catalog_path, MAX_SHOP_CATALOG_BYTES)
    else {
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
    let version =
        crate::dispatch::read_regular_utf8_capped(&repo_root.join("VERSION"), MAX_MANIFEST_BYTES)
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
        let Ok(content) = crate::dispatch::read_regular_utf8_capped(&path, MAX_MANIFEST_BYTES)
        else {
            errors.push(format!("Missing Git hook '{rel}'."));
            continue;
        };
        if !content.contains("cargo xtask hook")
            && !content.contains("srx-xtask hook")
            && !content.contains("srx-flow xtask hook")
        {
            errors.push(format!(
                "Git hook '{rel}' must delegate to 'cargo xtask hook', 'srx-xtask hook', or 'srx-flow xtask hook'."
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
    let Ok(content) = crate::dispatch::read_regular_utf8_capped(&path, MAX_ALLOWED_SIGNERS_BYTES)
    else {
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
    let is_workspace =
        crate::dispatch::read_regular_utf8_capped(&root_manifest, MAX_MANIFEST_BYTES)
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
        "/Cargo.lock",
        "/SECURITY.md",
        "/GOVERNANCE.md",
        "/.srx/allowed_signers",
        "/.srx/ratchet.toml",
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
    ("shulni", "https://github.com/Tantrh/shulni.git"),
    ("prangri", "https://github.com/Tantrh/prangri.git"),
    ("mandrh", "https://github.com/Tantrh/mandrh.git"),
    ("gateway", "https://github.com/Tantrh/gateway.git"),
    ("hub", "https://github.com/Tantrh/hub.git"),
    ("catalog", "https://github.com/Tantrh/catalog.git"),
];

/// Dedicated application repositories submoduled under `apps/<name>` (`ADR-0056`).
pub const ALLOWED_APP_SUBMODULES: &[(&str, &str, &str)] = &[
    (
        "shankh",
        "apps/shankh",
        "https://github.com/Tantrh/shankh.git",
    ),
    (
        "granth",
        "apps/granth",
        "https://github.com/Tantrh/granth.git",
    ),
    ("sutrh", "apps/sutrh", "https://github.com/Tantrh/sutrh.git"),
    ("netrh", "apps/netrh", "https://github.com/Tantrh/netrh.git"),
    ("bhedh", "apps/bhedh", "https://github.com/Tantrh/bhedh.git"),
    ("kramh", "apps/kramh", "https://github.com/Tantrh/kramh.git"),
    ("shakh", "apps/shakh", "https://github.com/Tantrh/shakh.git"),
    ("shodh", "apps/shodh", "https://github.com/Tantrh/shodh.git"),
    ("suchi", "apps/suchi", "https://github.com/Tantrh/suchi.git"),
    ("chitr", "apps/chitr", "https://github.com/Tantrh/chitr.git"),
    ("vyuhh", "apps/vyuhh", "https://github.com/Tantrh/vyuhh.git"),
    ("sarni", "apps/sarni", "https://github.com/Tantrh/sarni.git"),
    ("swarh", "apps/swarh", "https://github.com/Tantrh/swarh.git"),
    ("sabha", "apps/sabha", "https://github.com/Tantrh/sabha.git"),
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
            .any(|(an, au)| an == name && an == spath && au == url)
            || ALLOWED_APP_SUBMODULES.iter().any(|(slug, apath, aurl)| {
                (name == apath || name == slug) && spath == apath && url == aurl
            });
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
    fn allows_only_tantrh_https_submodules() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-gm-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"shulni\"]\n  path = shulni\n  url = https://github.com/Tantrh/shulni.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"apps/shankh\"]\n  path = apps/shankh\n  url = https://github.com/Tantrh/shankh.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert!(
            errs.is_empty(),
            "unexpected errors for app submodule: {errs:?}"
        );

        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"apps/shankh\"]\n  path = shankh\n  url = https://github.com/Tantrh/shankh.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert_eq!(errs.len(), 1);

        fs::write(
            dir.join(".gitmodules"),
            "[submodule \"apps/shankh\"]\n  path = apps/shankh\n  url = https://github.com/evil/shankh.git\n",
        )?;
        let mut errs = Vec::new();
        check_gitmodules_allowlist(&dir, &mut errs);
        assert_eq!(errs.len(), 1);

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

const ZERO_ENTITLEMENT_SUBMODULES: &[&str] = &[
    "shulni",
    "prangri",
    "mandrh",
    "gateway",
    "hub",
    "catalog",
    "apps/shankh",
    "apps/granth",
    "apps/sutrh",
    "apps/netrh",
    "apps/bhedh",
    "apps/kramh",
    "apps/shakh",
    "apps/shodh",
    "apps/suchi",
    "apps/chitr",
    "apps/vyuhh",
    "apps/sarni",
    "apps/swarh",
    "apps/sabha",
];
const SELF_VALIDATOR_RELPATHS: &[&str] = &[
    "tools/srx-xtask/src/validate.rs",
    "shulni/crates/sn-xtask/src/gates.rs",
    "prangri/crates/pn-xtask/src/gates.rs",
    "mandrh/crates/mn-xtask/src/gates.rs",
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
        && let Ok(text) =
            crate::dispatch::read_regular_utf8_capped(&root_manifest, MAX_MANIFEST_BYTES)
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

    for root_name in ["crates", "tools"] {
        let crates_dir = tree_root.join(root_name);
        match fs::symlink_metadata(&crates_dir) {
            Ok(m) if m.file_type().is_symlink() => {
                let rel = crates_dir
                    .strip_prefix(repo_root)
                    .unwrap_or(&crates_dir)
                    .display();
                errors.push(format!(
                    "Symlinked {root_name} directory '{rel}' is forbidden."
                ));
            }
            Ok(m) if m.file_type().is_dir() => {
                for manifest in read_crate_manifests(repo_root, &crates_dir, errors) {
                    if let Ok(text) =
                        crate::dispatch::read_regular_utf8_capped(&manifest, MAX_MANIFEST_BYTES)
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
        let Ok(text) = crate::dispatch::read_regular_utf8_capped(&path, MAX_SOURCE_SCAN_BYTES)
        else {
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

fn check_submodule_file_parity(repo_root: &Path, strict: bool, errors: &mut Vec<String>) {
    for &(sub, _url) in ALLOWED_SUBMODULES {
        let sub_dir = repo_root.join(sub);
        let initialized = sub_dir.join(".git").exists();
        if !initialized {
            if strict {
                errors.push(format!(
                    "Uninitialized submodule '{sub}' under --strict parity check."
                ));
            } else {
                println!("NOTE: Skipped_UninitializedSubmodule({sub})");
            }
        }
    }

    check_trinity_nx_parity(repo_root, errors);
    check_trinity_icon_ir_parity(repo_root, errors);
    check_trinity_og_card_parity(repo_root, errors);
    check_trinity_http_parity(repo_root, errors);

    const THEME_PARITY: &[(&str, &str, &str)] = &[
        (
            "shulni/Cargo.toml",
            "brand/themes/shulni.toml",
            "shulni/brand/themes/shulni.toml",
        ),
        (
            "prangri/Cargo.toml",
            "brand/themes/prangri.toml",
            "prangri/brand/themes/prangri.toml",
        ),
        (
            "mandrh/Cargo.toml",
            "brand/themes/mandrh.toml",
            "mandrh/brand/themes/mandrh.toml",
        ),
    ];
    for &(sentinel, canon_rel, sub_rel) in THEME_PARITY {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        let Ok(canon_bytes) = crate::dispatch::read_regular_bytes_capped(
            &repo_root.join(canon_rel),
            MAX_SOURCE_SCAN_BYTES,
        ) else {
            continue;
        };
        let sub_path = repo_root.join(sub_rel);
        let result = match fs::symlink_metadata(&sub_path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(format!(
                "Cross-Vyuha theme mirror '{sub_rel}' cannot be a symlink."
            )),
            Ok(_) => {
                match crate::dispatch::read_regular_bytes_capped(&sub_path, MAX_SOURCE_SCAN_BYTES) {
                    Ok(bytes) if bytes == canon_bytes => Ok(()),
                    Ok(_) => Err(format!(
                        "Cross-Vyuha theme drift: '{sub_rel}' differs from '{canon_rel}'."
                    )),
                    Err(e) => Err(format!("Cannot read '{sub_rel}': {e}")),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(format!(
                "Cross-Vyuha theme missing: '{sub_rel}' is required."
            )),
            Err(e) => Err(format!("Cannot inspect '{sub_rel}': {e}")),
        };
        if let Err(msg) = result {
            errors.push(msg);
        }
    }
}

fn check_trinity_nx_parity(repo_root: &Path, errors: &mut Vec<String>) {
    const CANON_CSS: &str = "tools/srx-site/assets/nx.css";
    const CANON_RS: &str = "tools/srx-site/src/nx.rs";
    let Ok(canon_css) = crate::dispatch::read_regular_bytes_capped(
        &repo_root.join(CANON_CSS),
        MAX_SOURCE_SCAN_BYTES,
    ) else {
        return;
    };
    let Ok(canon_rs) = crate::dispatch::read_regular_bytes_capped(
        &repo_root.join(CANON_RS),
        MAX_SOURCE_SCAN_BYTES,
    ) else {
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
        (
            "mandrh/Cargo.toml",
            "mandrh/crates/mn-site/assets/nx.css",
            "mandrh/crates/mn-site/src/nx.rs",
        ),
    ];
    for &(sentinel, css_rel, rs_rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        match crate::dispatch::read_regular_bytes_capped(
            &repo_root.join(css_rel),
            MAX_SOURCE_SCAN_BYTES,
        ) {
            Ok(bytes) if bytes == canon_css => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity nx.css drift: '{css_rel}' differs from '{CANON_CSS}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{css_rel}': {e}")),
        }
        match crate::dispatch::read_regular_bytes_capped(
            &repo_root.join(rs_rel),
            MAX_SOURCE_SCAN_BYTES,
        ) {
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
        let Ok(bytes) = crate::dispatch::read_regular_bytes_capped(
            &repo_root.join(CANON_DIR).join(name),
            MAX_SOURCE_SCAN_BYTES,
        ) else {
            return;
        };
        canonical.push((name, bytes));
    }
    let targets: &[(&str, &str)] = &[
        ("prangri/Cargo.toml", "prangri/crates/pn-site/src/icons"),
        ("shulni/Cargo.toml", "shulni/crates/sn-site/src/icons"),
        ("mandrh/Cargo.toml", "mandrh/crates/mn-site/src/icons"),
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
                Ok(_) => match crate::dispatch::read_regular_bytes_capped(
                    &dst,
                    MAX_SOURCE_SCAN_BYTES,
                ) {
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
    const CANON: &str = "tools/srx-site/src/og_card.rs";
    let Ok(canonical) =
        crate::dispatch::read_regular_bytes_capped(&repo_root.join(CANON), MAX_SOURCE_SCAN_BYTES)
    else {
        return;
    };
    let targets: &[(&str, &str)] = &[
        (
            "prangri/Cargo.toml",
            "prangri/crates/pn-site/src/core/og_card.rs",
        ),
        ("shulni/Cargo.toml", "shulni/crates/sn-site/src/og_card.rs"),
        ("mandrh/Cargo.toml", "mandrh/crates/mn-site/src/og_card.rs"),
    ];
    for &(sentinel, rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        let path = repo_root.join(rel);
        if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        match crate::dispatch::read_regular_bytes_capped(&path, MAX_SOURCE_SCAN_BYTES) {
            Ok(bytes) if bytes == canonical => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity og_card.rs drift: '{rel}' differs from '{CANON}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{rel}': {e}")),
        }
    }
}

fn check_trinity_http_parity(repo_root: &Path, errors: &mut Vec<String>) {
    const CANON: &str = "tools/srx-site/src/http.rs";
    let Ok(canonical) =
        crate::dispatch::read_regular_bytes_capped(&repo_root.join(CANON), MAX_SOURCE_SCAN_BYTES)
    else {
        return;
    };
    let targets: &[(&str, &str)] = &[
        (
            "prangri/Cargo.toml",
            "prangri/crates/pn-site/src/core/http.rs",
        ),
        ("shulni/Cargo.toml", "shulni/crates/sn-site/src/http.rs"),
        ("mandrh/Cargo.toml", "mandrh/crates/mn-site/src/http.rs"),
    ];
    for &(sentinel, rel) in targets {
        if !repo_root.join(sentinel).is_file() {
            continue;
        }
        let path = repo_root.join(rel);
        if matches!(fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            continue;
        }
        match crate::dispatch::read_regular_bytes_capped(&path, MAX_SOURCE_SCAN_BYTES) {
            Ok(bytes) if bytes == canonical => {}
            Ok(_) => errors.push(format!(
                "Cross-Trinity http.rs drift: '{rel}' differs from '{CANON}'."
            )),
            Err(e) => errors.push(format!("Cannot read '{rel}': {e}")),
        }
    }
}

#[cfg(test)]
mod trinity_http_parity_tests {
    use super::check_trinity_http_parity;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn http_parity_passes_on_match_and_detects_drift() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!(
            "srx-http-parity-{}",
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        ));
        let canon = dir.join("tools/srx-site/src/http.rs");
        fs::create_dir_all(canon.parent().ok_or("canonical http parent missing")?)?;
        fs::write(&canon, b"// http\n")?;

        // Uninitialized submodule skips cleanly.
        let mut errs = Vec::new();
        check_trinity_http_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Initialized submodule without mirror skips cleanly.
        fs::create_dir_all(dir.join("shulni"))?;
        fs::write(dir.join("shulni/Cargo.toml"), "[workspace]\n")?;
        let mut errs = Vec::new();
        check_trinity_http_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Byte-identical mirrors pass (shulni + mandrh).
        let mirror = dir.join("shulni/crates/sn-site/src/http.rs");
        fs::create_dir_all(mirror.parent().ok_or("mirror http parent missing")?)?;
        fs::write(&mirror, b"// http\n")?;
        fs::create_dir_all(dir.join("mandrh"))?;
        fs::write(dir.join("mandrh/Cargo.toml"), "[workspace]\n")?;
        let mn_mirror = dir.join("mandrh/crates/mn-site/src/http.rs");
        fs::create_dir_all(mn_mirror.parent().ok_or("mandrh http parent missing")?)?;
        fs::write(&mn_mirror, b"// http\n")?;
        let mut errs = Vec::new();
        check_trinity_http_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Drifted mirrors fail (shulni + mandrh).
        fs::write(&mirror, b"// drift\n")?;
        fs::write(&mn_mirror, b"// drift-mn\n")?;
        let mut errs = Vec::new();
        check_trinity_http_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 2, "expected 2 errors, got: {errs:?}");
        assert!(errs[0].contains("shulni/crates/sn-site/src/http.rs"));
        assert!(errs[1].contains("mandrh/crates/mn-site/src/http.rs"));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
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
        let canon = dir.join("tools/srx-site/src/og_card.rs");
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

        // Byte-identical mirrors pass (shulni + mandrh).
        let mirror = dir.join("shulni/crates/sn-site/src/og_card.rs");
        fs::create_dir_all(mirror.parent().ok_or("mirror og_card parent missing")?)?;
        fs::write(&mirror, b"// og_card\n")?;
        fs::create_dir_all(dir.join("mandrh/crates/mn-site/src"))?;
        fs::write(dir.join("mandrh/Cargo.toml"), "[workspace]\n")?;
        let mn_mirror = dir.join("mandrh/crates/mn-site/src/og_card.rs");
        fs::write(&mn_mirror, b"// og_card\n")?;
        let mut errs = Vec::new();
        check_trinity_og_card_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        // Drifted mirrors fail (shulni + mandrh).
        fs::write(&mirror, b"// drift\n")?;
        fs::write(&mn_mirror, b"// mn drift\n")?;
        let mut errs = Vec::new();
        check_trinity_og_card_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 2, "expected 2 errors, got: {errs:?}");
        assert!(errs[0].contains("shulni/crates/sn-site/src/og_card.rs"));
        assert!(errs[1].contains("mandrh/crates/mn-site/src/og_card.rs"));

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

        // Restore shulni and cover mandrh complete mirror, drift, and missing file.
        fs::write(mirror.join("file_icons.rs"), b"// file_icons.rs\n")?;
        fs::create_dir_all(dir.join("mandrh"))?;
        fs::write(dir.join("mandrh/Cargo.toml"), "[workspace]\n")?;
        let mn_mirror = dir.join("mandrh/crates/mn-site/src/icons");
        fs::create_dir_all(&mn_mirror)?;
        for name in files {
            fs::write(mn_mirror.join(name), format!("// {name}\n"))?;
        }
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert!(errs.is_empty(), "unexpected errors: {errs:?}");

        fs::write(mn_mirror.join("ir.rs"), b"// mn drift\n")?;
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("mandrh/crates/mn-site/src/icons/ir.rs"));

        fs::write(mn_mirror.join("ir.rs"), b"// ir.rs\n")?;
        fs::remove_file(mn_mirror.join("ui_icons.rs"))?;
        let mut errs = Vec::new();
        check_trinity_icon_ir_parity(&dir, &mut errs);
        assert_eq!(errs.len(), 1, "expected 1 error, got: {errs:?}");
        assert!(errs[0].contains("mandrh/crates/mn-site/src/icons/ui_icons.rs"));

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
        fs::create_dir_all(dir.join("tools/srx-site/assets"))?;
        fs::create_dir_all(dir.join("tools/srx-site/src"))?;
        fs::write(dir.join("tools/srx-site/assets/nx.css"), b".nx{}\n")?;
        fs::write(dir.join("tools/srx-site/src/nx.rs"), b"pub fn ok() {}\n")?;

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
        let self_src = dir.join("tools/srx-xtask/src");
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
            "Forbidden script file '{rel}' under .github/. Use pure Rust in tools/srx-xtask or tools/srx-flow."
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
            "[submodule\t\"shulni\"] # comment\n\tpath = shulni\n\turl = https://github.com/Tantrh/shulni.git\n[submodule \"shulni\"]\n\tpath = shulni\n\turl = https://github.com/Tantrh/shulni.git\n",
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

    #[test]
    fn adr0034_validate_is_bidi_control_covers_full_canonical_superset() {
        for ch in [
            '\u{00AD}', '\u{034F}', '\u{115F}', '\u{17B4}', '\u{180E}', '\u{2028}', '\u{206A}',
            '\u{3164}', '\u{FFA0}', '\u{FFF9}', '\u{FFFB}',
        ] {
            assert!(is_bidi_control(ch), "missing U+{:04X}", ch as u32);
        }
        assert!(!is_bidi_control('\n'));
        assert!(!is_bidi_control('\t'));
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
            "/LICENSE @sarvex\n/NOTICE @sarvex\n/DCO @sarvex\n/TRADEMARKS.md @sarvex\n/REUSE.toml @sarvex\n/Cargo.lock @sarvex\n/SECURITY.md @sarvex\n/GOVERNANCE.md @sarvex\n/.srx/allowed_signers @sarvex\n/.srx/ratchet.toml @sarvex\n/.github/workflows/ @sarvex\n/vendor/ @sarvex\n**/build.rs @sarvex\n* @sarvex\n",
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
    fn k_inv_15_srx_drive_allows_ratatui_but_keeps_other_bans() {
        let mut errs = Vec::new();
        check_k_inv_15_tree_bans(
            "srx-drive",
            "--no-default-features",
            "srx-drive v0.0.1\n└── ratatui v0.29.0\n",
            &mut errs,
        );
        assert!(
            errs.is_empty(),
            "srx-drive must allow ratatui in TUI harness: {errs:?}"
        );

        check_k_inv_15_tree_bans(
            "srx-drive",
            "--no-default-features",
            "srx-drive v0.0.1\n├── rusqlite v0.32.0\n├── tokio v1.40.0\n└── srxd v0.0.1\n",
            &mut errs,
        );
        assert!(errs.iter().any(|m| m.contains("'rusqlite'")));
        assert!(errs.iter().any(|m| m.contains("'tokio'")));
        assert!(errs.iter().any(|m| m.contains("'srxd'")));
    }

    #[test]
    fn k_inv_15_srxd_allows_ring_only_while_keeping_sandbox_and_ui_banned() {
        let mut errs = Vec::new();
        check_k_inv_15_tree_bans(
            "srxd",
            "--no-default-features",
            "srxd v0.0.1\n└── ring v0.17.14\n",
            &mut errs,
        );
        assert!(
            errs.is_empty(),
            "srxd permits ring for stateless signature verification: {errs:?}"
        );

        check_k_inv_15_tree_bans(
            "srxd",
            "--no-default-features",
            "srxd v0.0.1\n├── rustls v0.23.0\n├── iroh v1.0.0\n├── webpki-roots v0.26.11\n├── landlock v0.4.0\n└── seccompiler v0.5.0\n",
            &mut errs,
        );
        for banned in [
            "'rustls'",
            "'iroh'",
            "'webpki-roots'",
            "'landlock'",
            "'seccompiler'",
        ] {
            assert!(
                errs.iter().any(|m| m.contains(banned)),
                "srxd must still ban {banned}: {errs:?}"
            );
        }

        for pkg in ["srx-sandbox", "srx-ui"] {
            let mut pkg_errs = Vec::new();
            check_k_inv_15_tree_bans(
                pkg,
                "--no-default-features",
                &format!("{pkg} v0.0.1\n└── ring v0.17.14\n"),
                &mut pkg_errs,
            );
            assert!(
                pkg_errs.iter().any(|m| m.contains("'ring'")),
                "{pkg} must still ban ring: {pkg_errs:?}"
            );
        }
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
    fn k_inv_15_byok_guard_allows_pure_strip_list_but_rejects_env_reads()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-byok-guard")?;
        let sandbox_src = dir.join("crates/srx-sandbox/src");
        fs::create_dir_all(&sandbox_src)?;
        fs::write(
            sandbox_src.join("byok_guard.rs"),
            "pub const SENSITIVE_BYOK_ENV_KEYS: &[&str] = &[\"OPENAI_API_KEY\", \"ANTHROPIC_API_KEY\"];\n",
        )?;
        let mut errs = Vec::new();
        check_k_inv_15_source_walls(&dir, &mut errs);
        assert!(errs.is_empty(), "pure strip list must pass: {errs:?}");

        fs::write(
            sandbox_src.join("byok_guard.rs"),
            "pub const K: &str = \"OPENAI_API_KEY\";\npub fn f() { let _ = std::env::var(K); }\n",
        )?;
        let mut errs = Vec::new();
        check_k_inv_15_source_walls(&dir, &mut errs);
        assert!(errs.iter().any(|m| m.contains("OPENAI_API_KEY")));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn k_inv_15a_rejects_prangri_and_shulni_edges() -> Result<(), Box<dyn std::error::Error>> {
        let mut tree_errs = Vec::new();
        for crate_name in [
            "pn-core",
            "pn-sbc",
            "pn-seam",
            "pn-widgets",
            "pn-xtask",
            "srx-sn",
            "sn-base",
            "sn-sys",
        ] {
            let fake_tree = format!("srx-kit v0.0.1\n└── {crate_name} v0.0.1\n");
            check_k_inv_15_tree_bans(
                "srx-kit",
                "--no-default-features",
                &fake_tree,
                &mut tree_errs,
            );
            assert!(
                tree_errs.iter().any(|m| m.contains(crate_name)),
                "expected tree ban for '{crate_name}', got: {tree_errs:?}"
            );
        }

        let dir = make_temp("srx-val-kinv15a")?;
        fs::create_dir_all(dir.join("crates/fake-ok"))?;
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/fake-ok\"]\nexclude = [\n    \"shulni\",\n    \"prangri\",\n]\n",
        )?;
        fs::write(
            dir.join("crates/fake-ok/Cargo.toml"),
            "[package]\nname = \"fake-ok\"\n[dependencies]\n# pn-core is commented out\nserde = \"1\"\n",
        )?;
        let mut ok_errs = Vec::new();
        super::check_k_inv_15_manifest_walls(&dir, &mut ok_errs);
        assert!(ok_errs.is_empty(), "clean manifests must pass: {ok_errs:?}");

        let bad_dir = dir.join("crates/fake-bad");
        fs::create_dir_all(&bad_dir)?;
        fs::write(
            bad_dir.join("Cargo.toml"),
            "[package]\nname = \"fake-bad\"\n[dependencies]\npn-core = { path = \"../../prangri/crates/pn-core\" }\npn-sbc = \"0.0.1\"\npn-seam = \"0.0.1\"\nui-alias = { package = \"pn-widgets\", version = \"0.0.1\" }\n[dev-dependencies.srx-sn]\npath = \"../../shulni/crates/srx-sn\"\n",
        )?;
        let bad_tool_dir = dir.join("tools/fake-tool");
        fs::create_dir_all(&bad_tool_dir)?;
        fs::write(
            bad_tool_dir.join("Cargo.toml"),
            "[package]\nname = \"fake-tool\"\n[dependencies]\npn-xtask = { path = \"../../prangri/crates/pn-xtask\" }\n",
        )?;
        let mut bad_errs = Vec::new();
        super::check_k_inv_15_manifest_walls(&dir, &mut bad_errs);
        for needle in [
            "pn-core",
            "pn-sbc",
            "pn-seam",
            "pn-widgets",
            "srx-sn",
            "../../prangri/crates/pn-core",
            "../../shulni/crates/srx-sn",
            "tools/fake-tool/Cargo.toml",
            "pn-xtask",
        ] {
            assert!(
                bad_errs.iter().any(|m| m.contains(needle)),
                "expected manifest error containing '{needle}', got: {bad_errs:?}"
            );
        }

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

    #[test]
    fn strict_submodule_parity_rejects_uninitialized_and_theme_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-submod-strict")?;
        let mut errs = Vec::new();
        super::check_submodule_file_parity(&dir, true, &mut errs);
        assert!(
            errs.iter()
                .any(|m| m.contains("Uninitialized submodule 'mandrh'")),
            "expected uninitialized mandrh error: {errs:?}"
        );

        let canon_dir = dir.join("brand/themes");
        let mandrh_themes = dir.join("mandrh/brand/themes");
        fs::create_dir_all(&canon_dir)?;
        fs::create_dir_all(&mandrh_themes)?;
        fs::write(dir.join("mandrh/Cargo.toml"), "[package]\nname = \"mn\"\n")?;
        fs::write(canon_dir.join("mandrh.toml"), "bg_canvas = \"#181021\"\n")?;
        fs::write(
            mandrh_themes.join("mandrh.toml"),
            "bg_canvas = \"#18101E\"\n",
        )?;

        let mut non_strict_errs = Vec::new();
        super::check_submodule_file_parity(&dir, false, &mut non_strict_errs);
        assert!(
            non_strict_errs
                .iter()
                .any(|m| m.contains("Cross-Vyuha theme drift")),
            "default mode must reject drifted mandrh.toml: {non_strict_errs:?}"
        );
        assert!(
            !non_strict_errs
                .iter()
                .any(|m| m.contains("Uninitialized submodule 'mandrh'")),
            "default mode must not reject uninitialized submodules: {non_strict_errs:?}"
        );

        let mut strict_errs = Vec::new();
        super::check_submodule_file_parity(&dir, true, &mut strict_errs);
        assert!(
            strict_errs
                .iter()
                .any(|m| m.contains("Cross-Vyuha theme drift")),
            "strict mode must reject drifted mandrh.toml: {strict_errs:?}"
        );
        assert!(
            strict_errs
                .iter()
                .any(|m| m.contains("Uninitialized submodule 'mandrh'")),
            "strict mode must reject uninitialized mandrh: {strict_errs:?}"
        );

        assert_eq!(
            super::contains_forbidden_shop_prefix("mn hoodie"),
            Some("mn")
        );
        assert_eq!(
            super::contains_forbidden_shop_prefix("mnx mug"),
            Some("mnx")
        );
        let mut sku_errs = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut statuses = std::collections::BTreeMap::new();
        statuses.insert("mandrh".to_owned(), "gated_m4".to_owned());
        let sku = super::ShopSku {
            id: "mandrh-tee".to_owned(),
            pillar: "mandrh".to_owned(),
            title: "Mandrh Tee".to_owned(),
            register: "Register A".to_owned(),
            master_svg: "brand/print/mark-dark.svg".to_owned(),
        };
        super::validate_shop_sku(&dir, &sku, &mut seen, &statuses, &mut sku_errs);
        assert!(
            sku_errs.iter().any(|m| m.contains("gated_m4")),
            "expected gated_m4 error for mandrh: {sku_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn deny_sources_rejects_nonempty_allow_git_and_allow_org() {
        for clean in [
            "[sources]\nunknown-registry = \"deny\"\nunknown-git = \"deny\"\n",
            "[sources]\nunknown-git = \"deny\"\nallow-git = []\n",
            "[sources]\nunknown-git = \"deny\"\nallow-git = [\n]\nallow-org = { github = [] }\n",
            "[sources]\nunknown-git = \"deny\"\n[sources.allow-org]\ngithub = []\n",
            "[sources]\nunknown-git = \"deny\"\nallow-git = [\"https://github.com/Tantrh/prangri\"]\n",
            "[sources]\nunknown-git = \"deny\"\nallow-git = [\n  \"https://github.com/Tantrh/prangri\",\n]\n",
        ] {
            let mut errs = Vec::new();
            super::check_deny_sources_no_git(clean, &mut errs);
            assert!(errs.is_empty(), "expected clean deny.toml, got: {errs:?}");
        }

        for (bad, needle) in [
            (
                "[sources]\nallow-git = [\"https://github.com/SharbhLabs/opencode\"]\n",
                "allow-git entry",
            ),
            (
                "[sources]\nallow-git = [\n  \"https://github.com/SharbhLabs/zed\"\n]\n",
                "allow-git entry",
            ),
            (
                "[sources]\nallow-git = [\"https://github.com/Tantrh/shulni\"]\n",
                "allow-git entry",
            ),
            (
                "[sources]\nallow-org = { github = [\"SharbhLabs\"] }\n",
                "allow-org",
            ),
            (
                "[sources.allow-org]\ngithub = [\"SharbhLabs\"]\n",
                "sources.allow-org",
            ),
            (
                "[sources.allow-org]\ngithub = [\n  \"SharbhLabs\"\n]\n",
                "sources.allow-org",
            ),
        ] {
            let mut errs = Vec::new();
            super::check_deny_sources_no_git(bad, &mut errs);
            assert!(
                errs.iter().any(|e| e.contains(needle)),
                "expected error containing '{needle}' for:\n{bad}\ngot: {errs:?}"
            );
        }
    }

    #[test]
    fn k_inv_15_manifest_allows_only_pinned_site_pn_web() {
        let pinned = "pn-web = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }";
        let mut clean_errs = Vec::new();
        super::check_k_inv_15_manifest_text(
            "tools/srx-site/Cargo.toml",
            &format!("[dependencies]\n{pinned}\n"),
            &mut clean_errs,
        );
        assert!(
            clean_errs.is_empty(),
            "expected pinned srx-site pn-web to pass, got: {clean_errs:?}"
        );

        let rejected = [
            ("crates/srx-web/Cargo.toml", format!("[dependencies]\n{pinned}\n")),
            ("tools/srx-xtask/Cargo.toml", format!("[dependencies]\n{pinned}\n")),
            (
                "tools/srx-site/Cargo.toml",
                "[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", branch = \"main\" }\n".to_owned(),
            ),
            (
                "tools/srx-site/Cargo.toml",
                "[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a\" }\n".to_owned(),
            ),
            (
                "tools/srx-site/Cargo.toml",
                "[dependencies]\npn-web = { path = \"../../prangri/crates/pn-web\" }\n".to_owned(),
            ),
            (
                "tools/srx-site/Cargo.toml",
                "[dependencies]\npn-core = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }\n".to_owned(),
            ),
            (
                "tools/srx-site/Cargo.toml",
                "[dependencies]\nfoo = { package = \"pn-web\", git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }\n".to_owned(),
            ),
            (
                "tools/srx-site/Cargo.toml",
                "[dependencies.pn-web]\ngit = \"https://github.com/Tantrh/prangri\"\nrev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\"\n".to_owned(),
            ),
            (
                "crates/srx/Cargo.toml",
                "[dependencies]\nsrx-site = { path = \"../../tools/srx-site\" }\n".to_owned(),
            ),
        ];
        for (rel, text) in rejected {
            let mut errs = Vec::new();
            super::check_k_inv_15_manifest_text(rel, &text, &mut errs);
            assert!(
                !errs.is_empty(),
                "expected K-INV-15a error for {rel}:\n{text}"
            );
        }
    }

    #[test]
    fn manifest_git_containment_restricts_git_deps_to_site_pn_web()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-git-contain")?;
        for rel in ["crates/srx-ui", "tools/srx-site"] {
            fs::create_dir_all(dir.join(rel))?;
        }
        fs::write(
            dir.join("tools/srx-site/Cargo.toml"),
            "[package]\nname = \"srx-site\"\n[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }\n",
        )?;
        let mut clean_errs = Vec::new();
        super::check_manifest_path_containment(&dir, &mut clean_errs);
        assert!(
            clean_errs.is_empty(),
            "expected clean git containment, got: {clean_errs:?}"
        );

        fs::write(
            dir.join("crates/srx-ui/Cargo.toml"),
            "[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }\nzed = { git = \"https://github.com/SharbhLabs/zed\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }\n",
        )?;
        fs::write(
            dir.join("tools/srx-site/Cargo.toml"),
            "[dependencies]\npn-web = { git = \"https://github.com/Tantrh/prangri\", branch = \"main\" }\nother = { git = \"https://github.com/example/other\", rev = \"47c807a4e1e42a71b0c456c65eef19261c6c6dc7\" }\n",
        )?;
        let mut bad_errs = Vec::new();
        super::check_manifest_path_containment(&dir, &mut bad_errs);
        for needle in [
            "crates/srx-ui/Cargo.toml:2",
            "crates/srx-ui/Cargo.toml:3",
            "tools/srx-site/Cargo.toml:2",
            "tools/srx-site/Cargo.toml:3",
        ] {
            assert!(
                bad_errs.iter().any(|e| e.contains(needle)),
                "expected forbidden git error for '{needle}', got: {bad_errs:?}"
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn manifest_path_containment_allows_internal_and_rejects_escaping_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-path-contain")?;
        for rel in ["fuzz", "crates/srx-ui", "tools/srx-xtask"] {
            fs::create_dir_all(dir.join(rel))?;
        }
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\n[workspace.dependencies]\nsrx-proto = { path = \"crates/srx-proto\" }\n",
        )?;
        fs::write(
            dir.join("fuzz/Cargo.toml"),
            "[package]\nname = \"f\"\n[dependencies]\nsrx-proto = { path = \"../crates/srx-proto\" }\n",
        )?;
        fs::write(
            dir.join("crates/srx-ui/Cargo.toml"),
            "[package]\nname = \"srx-ui\"\n[[bin]]\nname = \"ui\"\npath = \"src/main.rs\"\n[dependencies]\nsrx-proto = { path = \"../srx-proto\" }\n[patch.crates-io]\ngpui = { path = \"../../vendor/gpui_platform_apple\" }\n",
        )?;
        fs::write(
            dir.join("tools/srx-xtask/Cargo.toml"),
            "[package]\nname = \"srx-xtask\"\n[dependencies]\nsrx-proto = { path = \"../../crates/srx-proto\" }\n",
        )?;
        let mut errs = Vec::new();
        super::check_manifest_path_containment(&dir, &mut errs);
        assert!(errs.is_empty(), "expected clean manifests, got: {errs:?}");

        fs::create_dir_all(dir.join("crates/srx-bad"))?;
        fs::create_dir_all(dir.join("tools/srx-bad"))?;
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace.dependencies]\nopencode = { path = \"../room-a/opencode\" }\n[patch.crates-io]\nrscode = { path = \"~/room-a/rscode\" }\n",
        )?;
        fs::write(
            dir.join("fuzz/Cargo.toml"),
            "[dependencies]\nopencode = { path = \"../../room-a/opencode\" }\n",
        )?;
        fs::write(
            dir.join("crates/srx-bad/Cargo.toml"),
            "[dependencies]\nzed = { path = \"../../../room-a/zed\" }\nenvdep = { path = \"$SRX_ROOM_A_DIR/opencode\" }\n",
        )?;
        fs::write(
            dir.join("tools/srx-bad/Cargo.toml"),
            "[dependencies.orca]\npath = \"/Volumes/RoomA/orca\"\n",
        )?;
        let mut bad_errs = Vec::new();
        super::check_manifest_path_containment(&dir, &mut bad_errs);
        for needle in [
            "../room-a/opencode",
            "~/room-a/rscode",
            "../../room-a/opencode",
            "../../../room-a/zed",
            "$SRX_ROOM_A_DIR/opencode",
            "/Volumes/RoomA/orca",
        ] {
            assert!(
                bad_errs.iter().any(|e| e.contains(needle)),
                "expected error containing '{needle}', got: {bad_errs:?}"
            );
        }

        let live_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut live_errs = Vec::new();
        super::check_manifest_path_containment(&live_root, &mut live_errs);
        assert!(
            live_errs.is_empty(),
            "live repo must pass path containment: {live_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn vendor_provenance_validates_live_repo_and_rejects_drift_and_sharbhlabs()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-vendor-prov")?;
        let crate_dir = dir.join("vendor/sample_crate");
        fs::create_dir_all(crate_dir.join("src"))?;
        fs::write(
            crate_dir.join("Cargo.toml"),
            "# Modified 2026-12-28 by Test: set publish = false.\n[package]\nname = \"sample_crate\"\nversion = \"1.2.3\"\npublish = false\nlicense = \"Apache-2.0\"\n",
        )?;
        fs::write(
            crate_dir.join("src/lib.rs"),
            "// Modified 2026-12-28 by Test: clean-room patch.\npub fn ok() {}\n",
        )?;
        let tree_sha = super::compute_vendor_tree_sha256(&crate_dir)?;
        let fake_crate_sha = "a".repeat(64);
        let yaml = format!(
            "schema_version: 1\ncrates:\n  - name: sample_crate\n    version: \"1.2.3\"\n    path: vendor/sample_crate\n    license: \"Apache-2.0\"\n    upstream_repo: https://github.com/example/sample\n    source_url: https://crates.io/api/v1/crates/sample_crate/1.2.3/download\n    crate_sha256: \"{fake_crate_sha}\"\n    local_tree_sha256: \"{tree_sha}\"\n    modified_files:\n      - Cargo.toml\n      - src/lib.rs\n    rationale: \"Test vendored crate.\"\n"
        );
        fs::write(dir.join("vendor/PROVENANCE.yaml"), &yaml)?;
        fs::write(
            dir.join("NOTICE"),
            "Vendored sample_crate 1.2.3 (https://github.com/example/sample, Apache-2.0)\n",
        )?;
        fs::write(
            dir.join("REUSE.toml"),
            "[[annotations]]\npath = \"vendor/PROVENANCE.yaml\"\n[[annotations]]\npath = \"vendor/sample_crate/**\"\n",
        )?;

        let mut errs = Vec::new();
        super::check_vendor_provenance(&dir, &mut errs);
        assert!(
            errs.is_empty(),
            "expected clean vendor provenance: {errs:?}"
        );

        // Tree drift detection
        fs::write(
            crate_dir.join("src/lib.rs"),
            "// Modified 2026-12-28 by Test: drifted.\npub fn bad() {}\n",
        )?;
        let mut drift_errs = Vec::new();
        super::check_vendor_provenance(&dir, &mut drift_errs);
        assert!(
            drift_errs
                .iter()
                .any(|e| e.contains("local_tree_sha256 mismatch")),
            "expected local_tree_sha256 mismatch, got: {drift_errs:?}"
        );

        // Restore file, reject SharbhLabs upstream_repo & copyleft license
        fs::write(
            crate_dir.join("src/lib.rs"),
            "// Modified 2026-12-28 by Test: clean-room patch.\npub fn ok() {}\n",
        )?;
        let bad_yaml = yaml
            .replace(
                "https://github.com/example/sample",
                "https://github.com/SharbhLabs/sample",
            )
            .replace("Apache-2.0", "MPL-2.0");
        fs::write(dir.join("vendor/PROVENANCE.yaml"), &bad_yaml)?;
        let mut bad_errs = Vec::new();
        super::check_vendor_provenance(&dir, &mut bad_errs);
        assert!(
            bad_errs
                .iter()
                .any(|e| e.to_ascii_lowercase().contains("sharbhlabs")),
            "expected sharbhlabs rejection, got: {bad_errs:?}"
        );
        assert!(
            bad_errs.iter().any(|e| e.contains("license")),
            "expected license rejection, got: {bad_errs:?}"
        );

        // Reject missing Section 4(b) modification header
        fs::write(dir.join("vendor/PROVENANCE.yaml"), &yaml)?;
        fs::write(crate_dir.join("src/lib.rs"), "pub fn no_header() {}\n")?;
        let mut hdr_errs = Vec::new();
        super::check_vendor_provenance(&dir, &mut hdr_errs);
        assert!(
            hdr_errs.iter().any(|e| e.contains("Modified ")),
            "expected missing Modified header error, got: {hdr_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);

        let live_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut live_errs = Vec::new();
        super::check_vendor_provenance(&live_root, &mut live_errs);
        assert!(
            live_errs.is_empty(),
            "live repo must pass vendor provenance check: {live_errs:?}"
        );
        Ok(())
    }

    #[test]
    fn abi_counters_check_enforces_all_five_frozen_abi_versions()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-abi-counters")?;
        let files: &[(&str, &str)] = &[
            (
                "crates/srx-proto/Cargo.toml",
                "[package]\nname = \"srx-proto\"\n",
            ),
            (
                "crates/srx-proto/src/version.rs",
                "pub const PROTO_MAJOR: u16 = 1;\npub const PROTO_MINOR: u16 = 1;\n",
            ),
            (
                "crates/srx-mobile/Cargo.toml",
                "[package]\nname = \"srx-mobile\"\n",
            ),
            (
                "crates/srx-mobile/src/types.rs",
                "pub const SRX_MOBILE_ABI_VERSION: u32 = 1;\n",
            ),
            ("prangri/Cargo.toml", "[workspace]\n"),
            (
                "prangri/crates/pn-ffi/src/lib.rs",
                "pub const SRX_ABI_VERSION: u32 = 1;\n",
            ),
            (
                "prangri/crates/pn-sbc/src/abi.rs",
                "pub const SRX_ABI_VERSION: u32 = 1;\n",
            ),
            (
                "prangri/crates/pn-ffi/src/host_abi.rs",
                "pub const PN_HOST_ABI_VERSION: u32 = 1;\n",
            ),
            (
                "prangri/crates/pn-ffi/abi/pn_host.h",
                "#define PN_HOST_ABI_VERSION 1u\n",
            ),
            ("mandrh/Cargo.toml", "[workspace]\n"),
            (
                "mandrh/crates/mn-abi/src/lib.rs",
                "//! mn-abi-v1\npub const MAX_RING0_OPS: usize = 12;\n",
            ),
        ];
        for &(rel, body) in files {
            let p = dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&p, body)?;
        }

        let mut ok_errs = Vec::new();
        super::check_abi_counters(&dir, &mut ok_errs);
        assert!(
            ok_errs.is_empty(),
            "expected clean 5 ABI counters: {ok_errs:?}"
        );

        let drift_cases: &[(&str, &str, &str)] = &[
            (
                "crates/srx-proto/src/version.rs",
                "pub const PROTO_MAJOR: u16 = 2;\npub const PROTO_MINOR: u16 = 1;\n",
                "PROTO_MAJOR/PROTO_MINOR",
            ),
            (
                "crates/srx-mobile/src/types.rs",
                "pub const SRX_MOBILE_ABI_VERSION: u32 = 2;\n",
                "SRX_MOBILE_ABI_VERSION",
            ),
            (
                "prangri/crates/pn-ffi/src/lib.rs",
                "pub const SRX_ABI_VERSION: u32 = 2;\n",
                "SRX_ABI_VERSION",
            ),
            (
                "prangri/crates/pn-ffi/abi/pn_host.h",
                "#define PN_HOST_ABI_VERSION 2u\n",
                "PN_HOST_ABI_VERSION",
            ),
            (
                "mandrh/crates/mn-abi/src/lib.rs",
                "//! mn-abi-v1\npub const MAX_RING0_OPS: usize = 13;\n",
                "mn-abi-v1",
            ),
        ];
        for &(rel, bad_body, label) in drift_cases {
            let orig = fs::read_to_string(dir.join(rel))?;
            fs::write(dir.join(rel), bad_body)?;
            let mut drift_errs = Vec::new();
            super::check_abi_counters(&dir, &mut drift_errs);
            assert!(
                drift_errs.iter().any(|e| e.contains(label)),
                "expected drift error mentioning '{label}' for {rel}: {drift_errs:?}"
            );
            fs::write(dir.join(rel), orig)?;
        }

        // Detached worktrees without initialized submodules still pass Track A counters.
        fs::remove_file(dir.join("prangri/Cargo.toml"))?;
        fs::remove_file(dir.join("mandrh/Cargo.toml"))?;
        let mut no_sub_errs = Vec::new();
        super::check_abi_counters(&dir, &mut no_sub_errs);
        assert!(
            no_sub_errs.is_empty(),
            "expected clean check without submodules: {no_sub_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn assurance_liveness_wiring_passes_repo_and_flags_missing_fixture()
    -> Result<(), Box<dyn std::error::Error>> {
        let live_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut live_errs = Vec::new();
        super::check_assurance_liveness_wiring_strict(&live_root, &mut live_errs);
        assert!(
            live_errs.is_empty(),
            "live repo must pass SRX-ASSURE-08 liveness wiring: {live_errs:?}"
        );

        let dir = make_temp("srx-val-assurance-liveness")?;
        let mut missing_errs = Vec::new();
        super::check_assurance_liveness_wiring_strict(&dir, &mut missing_errs);
        assert!(
            !missing_errs.is_empty()
                && missing_errs
                    .iter()
                    .all(|e| e.starts_with("DetectorInert: SRX-ASSURE-08")),
            "expected DetectorInert errors on empty dir, got: {missing_errs:?}"
        );

        let verify_engine = dir.join("crates/srx-verify/src/engine.rs");
        fs::create_dir_all(verify_engine.parent().ok_or("missing parent")?)?;
        fs::write(&verify_engine, "pub fn inert() {}\n")?;
        let mut inert_errs = Vec::new();
        super::check_assurance_liveness_wiring_strict(&dir, &mut inert_errs);
        assert!(
            inert_errs
                .iter()
                .any(|e| e.contains("UnknownReason::DetectorInert")),
            "expected missing symbol error, got: {inert_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn gate_test_id_check_passes_for_real_sync_async_and_proptest_symbols()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-gate-ids-ok")?;
        let test_dir = dir.join("crates/demo/tests");
        fs::create_dir_all(&test_dir)?;
        fs::write(
            test_dir.join("demo.rs"),
            r#"
#[test]
fn krn_ff_01_sync_check() {}

#[tokio::test(flavor = "multi_thread")]
async fn v_llm_01_async_check() {}

proptest! {
    #[test]
    fn v_agt_02_prop_check(x in 0u8..10u8) {
        let _ = x;
    }
}
"#,
        )?;
        let specs = [
            super::GateTestSpec {
                id: "KRN-FF-01",
                prefix: "krn_ff_01_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-LLM-01",
                prefix: "v_llm_01_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-AGT-02",
                prefix: "v_agt_02_",
                crate_dir: "crates/demo",
            },
        ];
        let mut errs = Vec::new();
        super::check_gate_test_ids_for(&dir, &specs, &mut errs);
        assert!(errs.is_empty(), "expected pass, got: {errs:?}");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn gate_test_id_check_fails_on_missing_id_comment_only_or_ignored_test()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-gate-ids-fail")?;
        let test_dir = dir.join("crates/demo/tests");
        fs::create_dir_all(&test_dir)?;
        fs::write(
            test_dir.join("demo.rs"),
            r##"
// #[test]
// fn krn_ff_02_commented_out() {}

fn v_llm_06_not_a_test_helper() {}

#[test]
#[ignore = "skipped"]
fn v_agt_01_ignored_after() {}

#[ignore]
#[tokio::test]
async fn v_agt_04_ignored_before() {}

const FAKE: &str = "#[test] fn v_agt_05_in_string() {}";

#[cfg(test)]
mod nested {
    fn v_agt_06_cfg_test_is_not_test_attr() {}
}
"##,
        )?;
        let specs = [
            super::GateTestSpec {
                id: "KRN-FF-02",
                prefix: "krn_ff_02_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-LLM-06",
                prefix: "v_llm_06_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-AGT-01",
                prefix: "v_agt_01_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-AGT-04",
                prefix: "v_agt_04_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-AGT-05",
                prefix: "v_agt_05_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-AGT-06",
                prefix: "v_agt_06_",
                crate_dir: "crates/demo",
            },
            super::GateTestSpec {
                id: "V-AGT-10",
                prefix: "v_agt_10_",
                crate_dir: "crates/demo",
            },
        ];
        let mut errs = Vec::new();
        super::check_gate_test_ids_for(&dir, &specs, &mut errs);
        assert_eq!(
            errs.len(),
            specs.len(),
            "expected all specs to fail: {errs:?}"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn hardening_validate_rejects_symlinked_wxs_hooks_and_http_parity()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::symlink;

        let dir = make_temp("srx-val-symlink-reads")?;

        // 1. Symlinked scripts/sharbh.wxs
        let scripts_dir = dir.join("scripts");
        fs::create_dir_all(&scripts_dir)?;
        let real_wxs = dir.join("real.wxs");
        fs::write(&real_wxs, "<Wix></Wix>\n")?;
        symlink(&real_wxs, scripts_dir.join("sharbh.wxs"))?;
        let mut wxs_errs = Vec::new();
        super::check_wxs_manifest(&dir, &mut wxs_errs);
        assert!(
            wxs_errs.iter().any(|e| e.contains("scripts/sharbh.wxs")),
            "expected symlinked WiX manifest rejection, got: {wxs_errs:?}"
        );

        // 2. Symlinked .githooks/pre-commit
        let hooks_dir = dir.join(".githooks");
        fs::create_dir_all(&hooks_dir)?;
        let real_hook = dir.join("real-hook");
        fs::write(&real_hook, "#!/bin/sh\nexec cargo xtask hook pre-commit\n")?;
        symlink(&real_hook, hooks_dir.join("pre-commit"))?;
        let mut hook_errs = Vec::new();
        super::check_git_hooks(&dir, &mut hook_errs);
        assert!(
            hook_errs.iter().any(|e| e.contains(".githooks/pre-commit")),
            "expected symlinked Git hook rejection, got: {hook_errs:?}"
        );

        // 3. Symlinked shulni/crates/sn-site/src/http.rs
        let canon_http = dir.join("tools/srx-site/src/http.rs");
        fs::create_dir_all(canon_http.parent().ok_or("missing canon parent")?)?;
        fs::write(&canon_http, "pub fn ok() {}\n")?;
        let shulni_dir = dir.join("shulni");
        fs::create_dir_all(&shulni_dir)?;
        fs::write(shulni_dir.join("Cargo.toml"), "[package]\nname = \"sn\"\n")?;
        let dst_http = dir.join("shulni/crates/sn-site/src/http.rs");
        fs::create_dir_all(dst_http.parent().ok_or("missing dst parent")?)?;
        symlink(&canon_http, &dst_http)?;
        let mut http_errs = Vec::new();
        super::check_trinity_http_parity(&dir, &mut http_errs);
        assert!(
            http_errs
                .iter()
                .any(|e| e.contains("shulni/crates/sn-site/src/http.rs")),
            "expected symlinked http.rs parity rejection, got: {http_errs:?}"
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn validate_room_a_root_hygiene_rejects_rival_dir() -> Result<(), Box<dyn std::error::Error>> {
        let dir = make_temp("srx-val-room-a-root")?;
        let mut clean_errs = Vec::new();
        super::check_no_room_a_checkout_in_root(&dir, &mut clean_errs);
        assert!(clean_errs.is_empty(), "expected clean root: {clean_errs:?}");

        fs::create_dir_all(dir.join("orca"))?;
        let mut dirty_errs = Vec::new();
        super::check_no_room_a_checkout_in_root(&dir, &mut dirty_errs);
        assert!(
            dirty_errs
                .iter()
                .any(|e| e.contains("'orca/'") && e.contains("SRX_ROOM_A_DIR")),
            "expected Room A root-hygiene violation, got: {dirty_errs:?}"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}

#[cfg(test)]
mod ffi_leaf_unsafe_boundary_tests {
    use super::check_ffi_leaf_unsafe_boundary;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_ffi_dir(label: &str) -> Result<PathBuf, std::io::Error> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "srx-xtask-ffi-leaf-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src"))?;
        Ok(dir)
    }

    #[test]
    fn clean_ffi_leaf_passes_and_violations_fail() -> Result<(), Box<dyn std::error::Error>> {
        let dir = temp_ffi_dir("clean")?;
        fs::write(
            dir.join("src/lib.rs"),
            "#![deny(unsafe_code)]\npub mod ffi;\n#[repr(C)]\npub struct ViewportV1 { pub rows: u32, pub cols: u32 }\n",
        )?;
        fs::write(
            dir.join("src/ffi.rs"),
            "#[unsafe(no_mangle)]\npub extern \"C\" fn srx_editor_abi_version() -> u32 { 1 }\n",
        )?;
        let mut errs = Vec::new();
        check_ffi_leaf_unsafe_boundary(&dir, "srx-editor-ffi", &mut errs);
        assert!(errs.is_empty(), "expected clean ffi leaf, got: {errs:?}");
        let _ = fs::remove_dir_all(&dir);

        let bad_unsafe = temp_ffi_dir("bad-unsafe")?;
        fs::write(
            bad_unsafe.join("src/lib.rs"),
            "#![deny(unsafe_code)]\npub mod bridge;\n",
        )?;
        fs::write(
            bad_unsafe.join("src/bridge.rs"),
            "pub fn f() { unsafe { } }\n",
        )?;
        let mut uerrs = Vec::new();
        check_ffi_leaf_unsafe_boundary(&bad_unsafe, "srx-editor-ffi", &mut uerrs);
        assert!(
            uerrs.iter().any(|e| e.contains("bridge.rs")),
            "expected unsafe outside ffi.rs error, got: {uerrs:?}"
        );
        let _ = fs::remove_dir_all(&bad_unsafe);

        let bad_attr = temp_ffi_dir("bad-attr")?;
        fs::write(bad_attr.join("src/lib.rs"), "pub fn ok() {}\n")?;
        let mut aerrs = Vec::new();
        check_ffi_leaf_unsafe_boundary(&bad_attr, "srx-editor-ffi", &mut aerrs);
        assert!(
            aerrs.iter().any(|e| e.contains("#![deny(unsafe_code)]")),
            "expected missing deny attr error, got: {aerrs:?}"
        );
        let _ = fs::remove_dir_all(&bad_attr);

        let bad_repr = temp_ffi_dir("bad-repr")?;
        fs::write(
            bad_repr.join("src/lib.rs"),
            "#![deny(unsafe_code)]\n#[repr(C)]\npub struct BadDto { pub len: usize, pub off: isize }\n",
        )?;
        let mut rerrs = Vec::new();
        check_ffi_leaf_unsafe_boundary(&bad_repr, "srx-editor-ffi", &mut rerrs);
        assert!(
            rerrs.iter().any(|e| e.contains("usize")),
            "expected usize error, got: {rerrs:?}"
        );
        assert!(
            rerrs.iter().any(|e| e.contains("isize")),
            "expected isize error, got: {rerrs:?}"
        );
        let _ = fs::remove_dir_all(&bad_repr);
        Ok(())
    }
}
