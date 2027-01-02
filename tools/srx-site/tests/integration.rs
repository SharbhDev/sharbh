use srx_site::cli::{BuildMode, BuildOptions, CheckOptions, SiteTarget};
use srx_site::error::SiteError;
use srx_site::ingest::{normalize_subtrack, parse_scenario};
use srx_site::markdown::render_markdown;
use srx_site::{build_site, check_site};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

fn repo_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or(manifest_dir)
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("srx-site-test-{label}-{nanos}"));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn collect_tree(dir: &Path, base: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_tree(&path, base, out);
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path).unwrap_or_default();
            out.push((rel, bytes));
        }
    }
}

fn hashed_css_path(out_dir: &Path, stem: &str) -> PathBuf {
    let assets_dir = out_dir.join("assets");
    let prefix = format!("{stem}.");
    assert!(
        !assets_dir.join(format!("{stem}.css")).exists(),
        "unhashed assets/{stem}.css must not be emitted"
    );
    let matches: Vec<PathBuf> = fs::read_dir(&assets_dir)
        .unwrap_or_else(|e| panic!("read assets dir failed: {e}"))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&prefix)
                        && srx_site::theme::unhashed_css_key(n).as_deref()
                            == Some(&format!("{stem}.css"))
                })
        })
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly 1 hashed assets/{stem}.<sha12>.css, found {matches:?}"
    );
    matches[0].clone()
}

#[test]
fn live_repo_dual_target_check_passes() {
    let root = repo_root();
    let report = check_site(&CheckOptions {
        repo: root,
        verify_targets: vec![SiteTarget::GhPages, SiteTarget::Website],
        mode: BuildMode::Slim,
        out: None,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("check_site failed: {e}"));

    assert_eq!(report.manifests.len(), 2);
    for m in &report.manifests {
        assert_eq!(m.js_file_count, 0);
        assert_eq!(m.wasm_file_count, 0);
        assert_eq!(m.broken_link_count, 0);
        assert_eq!(m.subtrack_count, 20);
        assert_eq!(m.scenario_round_count, 50);
        assert_eq!(m.dossier_count, m.ledger_source_count);
        assert_eq!(
            m.nx_css_sha256,
            srx_research::sha256::sha256_hex(srx_site::theme::NX_CSS.as_bytes())
        );
        assert_eq!(m.tier1_js_bytes, 0);
        assert!(!m.css_assets.is_empty());
        let mut sorted = m.css_assets.iter().map(|e| &e.path).collect::<Vec<_>>();
        sorted.sort();
        let actual = m.css_assets.iter().map(|e| &e.path).collect::<Vec<_>>();
        assert_eq!(actual, sorted, "css_assets must be sorted by path");
        let json = m.to_json_string();
        assert!(json.contains("\"schema_version\": 2"));
        assert!(json.contains(&format!("\"nx_css_sha256\": \"{}\"", m.nx_css_sha256)));
        assert!(json.contains(&format!("\"tier1_js_bytes\": {}", m.tier1_js_bytes)));
        assert!(json.contains("\"css_assets\": ["));
        assert!(
            m.css_assets.iter().any(|e| {
                e.path.starts_with("assets/nx.")
                    && e.path.ends_with(".css")
                    && e.path != "assets/nx.css"
                    && e.sha256 == srx_site::verify::EXPECTED_NX_CSS_SHA256
                    && e.gzip_bytes <= srx_site::verify::NX_CSS_GZIP_HARD_CAP as u64
            }),
            "expected locked hashed nx.<sha12>.css in css_assets: {:?}",
            m.css_assets
        );
        assert!(
            m.css_assets.windows(2).all(|w| w[0].path < w[1].path),
            "css_assets must be sorted lexicographically: {:?}",
            m.css_assets
        );
        let nx_idx = m
            .css_assets
            .iter()
            .position(|e| e.path.starts_with("assets/nx."));
        let site_idx = m
            .css_assets
            .iter()
            .position(|e| e.path.starts_with("assets/site."));
        assert!(
            matches!((nx_idx, site_idx), (Some(n), Some(s)) if n < s),
            "nx.<sha12>.css must sort before site: {:?}",
            m.css_assets
        );
        assert!(
            m.css_assets.iter().any(|e| {
                e.path.starts_with("assets/site.")
                    && e.path.ends_with(".css")
                    && e.path != "assets/site.css"
                    && e.sha256.len() == 64
                    && e.raw_bytes > 0
                    && e.gzip_bytes > 0
                    && e.gzip_bytes <= srx_site::verify::SITE_CSS_GZIP_HARD_CAP as u64
            }),
            "expected hashed site.<sha12>.css in css_assets: {:?}",
            m.css_assets
        );
    }
}

#[test]
fn opencode_parity_website_routes_and_schemas_stay_zero_js() {
    let root = repo_root();
    let out = temp_dir("oc-web-routes");
    let manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build website failed: {e}"));
    assert_eq!(manifest.js_file_count, 0);
    assert_eq!(manifest.broken_link_count, 0);

    for rel in [
        "models/index.html",
        "workflows/index.html",
        "config/index.html",
        "migrate/opencode/index.html",
        "enterprise/index.html",
        "schema/sharbh.json",
        "schema/cli.json",
    ] {
        let p = out.join(rel);
        assert!(p.is_file(), "missing generated file: {rel}");
        let body = fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &body)
                .is_ok(),
            "forbidden JS tag in {rel}"
        );
    }
    let models_html = fs::read_to_string(out.join("models/index.html")).unwrap_or_default();
    assert!(models_html.contains("opencode-zen"));
    assert!(models_html.contains("opencode-go"));
    assert!(models_html.contains("gateway"));

    for hub in ["docs/index.html", "surfaces/index.html"] {
        let html = fs::read_to_string(out.join(hub)).unwrap_or_default();
        for link in [
            "/models/",
            "/workflows/",
            "/config/",
            "/migrate/opencode/",
            "/enterprise/",
        ] {
            assert!(html.contains(link), "{hub} missing link to {link}");
        }
    }

    let downloads_html = fs::read_to_string(out.join("downloads/index.html")).unwrap_or_default();
    for marker in [
        "CLI / TUI",
        "Desktop GUI",
        "gpui-native",
        "Web Workbench",
        "srx web serve",
        "iOS &amp; Android Mobile",
        "ocpatch-v1",
    ] {
        assert!(
            downloads_html.contains(marker),
            "downloads/index.html missing {marker}"
        );
    }

    let migrate_html =
        fs::read_to_string(out.join("migrate/opencode/index.html")).unwrap_or_default();
    for marker in [
        "srx import-opencode",
        "srx pins",
        "srx diff-comments",
        "srx voice check",
        "srx settings catalog",
    ] {
        assert!(
            migrate_html.contains(marker),
            "migrate/opencode/index.html missing {marker}"
        );
    }
    let config_html = fs::read_to_string(out.join("config/index.html")).unwrap_or_default();
    assert!(config_html.contains("srx import-opencode"));
    assert!(config_html.contains("srx settings catalog"));
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn t3code_parity_website_routes_and_schema_stay_zero_js() {
    let root = repo_root();
    let out = temp_dir("t3-web-routes");
    let manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build website failed: {e}"));
    assert_eq!(manifest.js_file_count, 0);
    assert_eq!(manifest.broken_link_count, 0);

    let t3_page = fs::read_to_string(out.join("t3code/index.html"))
        .unwrap_or_else(|e| panic!("read t3code/index.html: {e}"));
    assert!(t3_page.contains("T3 Code Multi-Surface Control-Plane Parity"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("t3code/index.html"),
            &t3_page
        )
        .is_ok()
    );

    let mig = fs::read_to_string(out.join("migrate/t3code/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/t3code/index.html: {e}"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("migrate/t3code/index.html"),
            &mig
        )
        .is_ok()
    );
    assert!(mig.contains("srx import-t3"));
    assert!(mig.contains("worktreeLayout"));
    assert!(mig.contains("/schema/t3.json"));
    assert!(mig.contains("3773"));
    assert!(mig.contains("AirgapLocal"));
    assert!(mig.contains("/t3code/"));

    let schema = fs::read_to_string(out.join("schema/t3code.json"))
        .unwrap_or_else(|e| panic!("read schema/t3code.json: {e}"));
    assert!(schema.contains("t3_untrusted_hooks_blocked"));
    assert!(schema.contains("require_approval_for_new_devices"));
    assert!(schema.contains("3773"));

    let t3_schema_raw = fs::read_to_string(out.join("schema/t3.json"))
        .unwrap_or_else(|e| panic!("read schema/t3.json: {e}"));
    let open_braces = t3_schema_raw.bytes().filter(|&b| b == b'{').count();
    let close_braces = t3_schema_raw.bytes().filter(|&b| b == b'}').count();
    assert!(open_braces > 0 && open_braces == close_braces);
    assert!(t3_schema_raw.contains("https://json-schema.org/draft/2020-12/schema"));
    for key in [
        "\"worktreeSubmodules\"",
        "\"worktreeSparsePatternsPath\"",
        "\"ignoreRepositories\"",
        "\"worktreeLayout\"",
        "\"stopOnSettle\"",
        "\"previewUrl\"",
    ] {
        assert!(
            t3_schema_raw.contains(key),
            "missing {key} in schema/t3.json"
        );
    }

    let roam_html = fs::read_to_string(out.join("roam/index.html"))
        .unwrap_or_else(|e| panic!("read roam/index.html: {e}"));
    assert!(roam_html.contains("Checkpoint 0K"));
    assert!(roam_html.contains("<svg"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("roam/index.html"),
            &roam_html
        )
        .is_ok()
    );
    let roam_mig = fs::read_to_string(out.join("migrate/roam/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/roam/index.html: {e}"));
    assert!(roam_mig.contains("srx import-roam"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("migrate/roam/index.html"),
            &roam_mig
        )
        .is_ok()
    );
    let roam_schema = fs::read_to_string(out.join("schema/roam.json"))
        .unwrap_or_else(|e| panic!("read schema/roam.json: {e}"));
    assert!(roam_schema.contains("roam_widgets_sandbox_only"));
    assert!(roam_schema.contains("roam_a2a_enabled"));
    assert!(roam_schema.contains("roam_public_hosts"));
    assert!(roam_schema.contains("0x00D9"));
    assert!(roam_schema.contains("0x00EE"));
    assert!(roam_schema.contains("\"auto\", \"people\", \"agent\""));
    assert!(roam_schema.contains("\"maximum\": 4"));
    assert!(roam_schema.contains("\"maximum\": 175"));
    assert!(roam_schema.contains("\"disabled\", \"local_dir\", \"relay_encrypted\""));
    assert!(roam_schema.contains("\"default\": \"disabled\""));
    assert!(!roam_schema.contains("local-only"));
    let roam_plugin_schema = fs::read_to_string(out.join("schema/roam-plugin.json"))
        .unwrap_or_else(|e| panic!("read schema/roam-plugin.json: {e}"));
    assert!(roam_plugin_schema.contains("16384"));
    assert!(roam_plugin_schema.contains("44"));
    assert!(roam_plugin_schema.contains("roam.plugin"));
    assert!(roam_plugin_schema.contains("x-ui-extension-slots"));

    for rel in ["docs/index.html", "surfaces/index.html"] {
        let html = fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(html.contains("/t3code/"), "{rel} missing /t3code/");
        assert!(
            html.contains("/migrate/t3code/"),
            "{rel} missing /migrate/t3code/"
        );
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "executable <script> in {rel}"
        );
    }
    let cfg_html = fs::read_to_string(out.join("config/index.html"))
        .unwrap_or_else(|e| panic!("read config/index.html: {e}"));
    assert!(cfg_html.contains("T3 Code Control Plane"));
    assert!(cfg_html.contains("SRX_PORT_OFFSET"));
    assert!(cfg_html.contains("require_approval_for_new_devices"));
    for needle in [
        "/checkpoints",
        "/queue",
        "/push",
        "srx up",
        "srx import-t3",
        "srx settings set",
    ] {
        assert!(cfg_html.contains(needle), "config missing {needle}");
    }

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn website_build_is_deterministic_bit_for_bit() {
    let root = repo_root();
    let dir_a = temp_dir("det-a");
    let dir_b = temp_dir("det-b");

    let m_a = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: dir_a.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build A failed: {e}"));
    let m_b = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: dir_b.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build B failed: {e}"));

    assert_eq!(m_a.to_json_string(), m_b.to_json_string());

    let mut tree_a = Vec::new();
    let mut tree_b = Vec::new();
    collect_tree(&dir_a, &dir_a, &mut tree_a);
    collect_tree(&dir_b, &dir_b, &mut tree_b);
    tree_a.sort_by(|x, y| x.0.cmp(&y.0));
    tree_b.sort_by(|x, y| x.0.cmp(&y.0));
    assert_eq!(tree_a.len(), tree_b.len());
    for ((ra, ba), (rb, bb)) in tree_a.iter().zip(tree_b.iter()) {
        assert_eq!(ra, rb);
        assert_eq!(ba, bb, "byte mismatch in {ra}");
    }

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn markdown_escapes_xss_and_replaces_shields() {
    let md = "Hello <script>alert(1)</script> [bad](javascript:alert(2)) ![CI](https://img.shields.io/badge/ci-green) ![mark](brand/assets/mark.svg)";
    let html = render_markdown(md, "/sharbh");
    assert!(!html.to_ascii_lowercase().contains("<script>"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(!html.to_ascii_lowercase().contains("javascript:"));
    assert!(!html.contains("img.shields.io"));
    assert!(html.contains("badge-pill"));
    assert!(html.contains("/sharbh/assets/brand/mark.svg"));
}

#[test]
fn subtrack_normalizer_maps_all_track_variants() {
    assert_eq!(normalize_subtrack("Section 8B. Rust Agent SDKs").0, "8b");
    assert_eq!(normalize_subtrack("Track 8C — Memory, QA").0, "8c");
    assert_eq!(normalize_subtrack("Section 8D. AI Languages").0, "8d");
    assert_eq!(normalize_subtrack("Section 8A. Local LLM Engines").0, "8a");
    assert_eq!(normalize_subtrack("Section 16B. CNCF").0, "16b");
    assert_eq!(normalize_subtrack("Track 16A — Collab").0, "16a");
    assert_eq!(normalize_subtrack("Section 1. Terminals").0, "1");
    assert_eq!(normalize_subtrack("Track 14 — Formal Verification").0, "14");
}

#[test]
fn scenario_parser_rejects_bad_answer_index() {
    let bad = r#"{"schema_version":1,"kind":"single_choice","game":"x","title":"T","subtitle":"S","personas":["intern"],"spec_ref":"README.md","rounds":[{"id":"r1","prompt":"P","choices":["A"],"answer_index":2,"explanation":"E"}]}"#;
    let err = parse_scenario("bad.json", bad);
    assert!(matches!(err, Err(SiteError::InvalidManifest(_))));
}

#[test]
fn release_manifest_activates_downloads_page() {
    let root = repo_root();
    let dir = temp_dir("release");
    let manifest_path = dir.join("release.json");
    let _ = fs::create_dir_all(&dir);
    let sample = r#"{"schema_version":1,"version":"0.1.0","tag":"v0.1.0","published_at":"2026-12-20","artifacts":[{"os":"Linux","arch":"x86_64","filename":"sharbh-linux.tar.gz","bytes":1024,"sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","url":"https://github.com/Tantrh/sharbh/releases/download/v0.1.0/sharbh-linux.tar.gz"}]}"#;
    fs::write(&manifest_path, sample).unwrap_or_else(|e| panic!("write failed: {e}"));

    let out = dir.join("site");
    let m = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: Some(manifest_path),
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build with manifest failed: {e}"));

    assert!(m.release_manifest_sha256.is_some());
    let dl_html = fs::read_to_string(out.join("downloads/index.html"))
        .unwrap_or_else(|e| panic!("read downloads failed: {e}"));
    assert!(dl_html.contains("sharbh-linux.tar.gz"));
    assert!(dl_html.contains("cli-card"));
    assert!(dl_html.contains(".srx/allowed_signers"));
    assert!(dl_html.contains("ssh-keygen -Y verify"));
    let home_html = fs::read_to_string(out.join("index.html"))
        .unwrap_or_else(|e| panic!("read home failed: {e}"));
    assert!(
        home_html.contains(
            "<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"#180C10\">"
        ),
        "index.html missing dark theme-color meta tag"
    );
    assert!(
        home_html.contains(
            "<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"#FFF3F7\">"
        ),
        "index.html missing light theme-color meta tag"
    );
    assert!(!home_html.contains("Target Budget · Pre-Code"));
    assert!(!home_html.contains("Workspace Crates (Pre-GA)"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn gh_pages_404_uses_rooted_base_path_assets() {
    let root = repo_root();
    let out = temp_dir("gh404");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root,
        out: out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build failed: {e}"));

    let html =
        fs::read_to_string(out.join("404.html")).unwrap_or_else(|e| panic!("read 404 failed: {e}"));
    let site_css_file = hashed_css_path(&out, "site");
    let site_css_name = site_css_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    assert!(html.contains(&format!("/sharbh/assets/{site_css_name}\"")));
    assert!(!html.contains(&format!("{site_css_name}?v=")));
    assert!(out.join(".nojekyll").is_file());
    assert!(out.join("llms.txt").is_file());

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn drill_score_banner_follows_round_cards_in_dom() {
    let root = repo_root();
    let out = temp_dir("score-order");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    let html = fs::read_to_string(out.join("learn/play/cedar/index.html"))
        .unwrap_or_else(|e| panic!("read cedar drill failed: {e}"));
    let last_round = html
        .rfind("class=\"round-card\"")
        .unwrap_or_else(|| panic!("missing .round-card in cedar drill"));
    let banner = html
        .find("class=\"score-banner\"")
        .unwrap_or_else(|| panic!("missing .score-banner in cedar drill"));
    assert!(
        banner > last_round,
        "score-banner ({banner}) must follow last round-card ({last_round}) for CSS counter"
    );
    assert!(html.contains("<span class=\"nowrap\">0 B JS</span>"));
    assert!(html.contains("<span class=\"nowrap\">0 B WASM</span>"));

    let css = fs::read_to_string(hashed_css_path(&out, "site"))
        .unwrap_or_else(|e| panic!("read site.css failed: {e}"));
    assert!(css.contains("order:-1"));
    assert!(css.contains(".nowrap"));
    assert!(css.contains(".hud-pip"));
    // pn-web `:target` flash reads --nx-accent-glow; srx-accent-glow aliases it.
    assert!(css.contains("--srx-accent-glow:var(--nx-accent-glow)"));

    let zed_html = fs::read_to_string(out.join("zed/index.html"))
        .unwrap_or_else(|e| panic!("read zed parity page failed: {e}"));
    assert!(zed_html.contains("DeltaLog"));
    assert!(zed_html.contains("srx zed import"));
    assert!(zed_html.contains("srx delta share"));
    assert!(zed_html.contains("0 B JS"));

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn both_targets_render_full_docs_games_and_obsidian_theme() {
    let root = repo_root();
    let web_out = temp_dir("redesign-web");
    let gh_out = temp_dir("redesign-gh");

    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root,
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build failed: {e}"));

    let web_home = fs::read_to_string(web_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read web home failed: {e}"));
    assert!(!web_home.contains("Sharbh — Sharbh"));
    assert!(web_home.contains("id=\"appearance-popover\""));
    assert!(web_home.contains("class=\"mode-switch\""));
    assert!(web_home.contains("id=\"morph-auto\" checked"));
    assert!(web_home.contains("class=\"ed-stage\""));
    assert!(!web_home.contains("theme-parchment"));
    assert!(web_home.contains("ed-hero"));
    assert!(web_home.contains("ed-diptych"));
    assert!(!web_home.contains("ACT-1 PRODUCT"));
    assert!(!web_home.contains("GUI TOOLKIT &middot; pn"));
    assert!(!web_home.contains("style=\""));

    for rel in [
        "docs/index.html",
        "docs/specs/sandbox/index.html",
        "docs/adr/0001-ui/index.html",
        "learn/play/index.html",
        "learn/play/cedar/index.html",
    ] {
        let html = fs::read_to_string(web_out.join(rel))
            .unwrap_or_else(|e| panic!("missing website page {rel}: {e}"));
        assert!(!html.contains("style=\""), "inline style found in {rel}");
    }
    let web_spec = fs::read_to_string(web_out.join("docs/specs/sandbox/index.html"))
        .unwrap_or_else(|e| panic!("read web sandbox spec failed: {e}"));
    assert!(web_spec.contains("doc-toc"));

    let gh_home = fs::read_to_string(gh_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read gh home failed: {e}"));
    assert!(gh_home.contains("ed-hero"));
    assert!(gh_home.contains("ed-topo-svg"));
    assert!(gh_home.contains("class=\"mode-switch\""));
    assert!(gh_home.contains("id=\"appearance-popover\""));
    assert!(gh_home.contains("class=\"ed-stage\""));

    for rel in [
        "docs/index.html",
        "specs/sandbox/index.html",
        "adr/0001-ui/index.html",
        "games/index.html",
        "games/cedar/index.html",
    ] {
        let html = fs::read_to_string(gh_out.join(rel))
            .unwrap_or_else(|e| panic!("missing gh-pages page {rel}: {e}"));
        assert!(!html.contains("style=\""), "inline style found in {rel}");
    }
    let gh_game = fs::read_to_string(gh_out.join("games/cedar/index.html"))
        .unwrap_or_else(|e| panic!("read gh cedar game failed: {e}"));
    assert!(gh_game.contains("hud-pip"));
    assert!(gh_game.contains("cedar-shield-svg"));
    assert!(
        gh_game.find("class=\"score-banner\"").unwrap_or(0)
            > gh_game.rfind("class=\"round-card\"").unwrap_or(usize::MAX)
    );

    let _ = fs::remove_dir_all(&web_out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn nextgen_motion_syntax_mermaid_popovers_and_consoles_present() {
    let root = repo_root();
    let web_out = temp_dir("nextgen-web");
    let gh_out = temp_dir("nextgen-gh");

    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root,
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build failed: {e}"));

    let css = fs::read_to_string(hashed_css_path(&web_out, "site"))
        .unwrap_or_else(|e| panic!("read site.css failed: {e}"));
    let nx_css = fs::read_to_string(hashed_css_path(&web_out, "nx"))
        .unwrap_or_else(|e| panic!("read nx.css failed: {e}"));
    let studio_css = fs::read_to_string(hashed_css_path(&web_out, "studio"))
        .unwrap_or_else(|e| panic!("read studio.css failed: {e}"));
    assert!(
        nx_css.contains("@view-transition"),
        "nx.css missing '@view-transition'"
    );
    for needle in [
        "--srx-info-ink",
        "@counter-style srx-cedar-rank",
        "@counter-style srx-match-label",
        "srx-tok",
        "--srx-syn-kw",
        "@media (prefers-color-scheme:light)",
        "--srx-bg:var(--nx-bg);",
        "--nx-p-acc-l:#B45309;",
        "--nx-p-acc-d:#F59E0B;",
        ".tools-stage",
        ".tools-stage:has(.filter-input[name=\"v\"]:not(#v-all):checked) .az-strip",
        "--srx-header-bg:var(--nx-header-bg);",
        ".ed-hero",
        ".ed-diptych",
        ".ed-topo-svg",
        ".gallery-img--mono",
    ] {
        assert!(css.contains(needle), "site.css missing '{needle}'");
    }
    let html_rule = css
        .lines()
        .find(|line| line.trim_start().starts_with("html{"))
        .unwrap_or_else(|| panic!("site.css missing html root rule"));
    assert!(
        !html_rule.contains("scroll-behavior:smooth"),
        "html root rule should not use smooth scrolling (breaks long /tools/#letter-* anchor jumps)"
    );
    assert!(
        css.contains(".carousel-viewport{scroll-behavior:auto}"),
        "site.css reduced-motion block must override carousel smooth scrolling"
    );
    for needle in [
        "cvd-safe",
        ".a11y-baseline-bar",
        ":root:has(#fam-shulni:checked)",
        ":root:has(#fam-shulni:checked):has(#cvd-safe:checked)",
        ":root:has(#fam-prangri:checked)",
    ] {
        assert!(studio_css.contains(needle), "studio.css missing '{needle}'");
    }
    let auto_pos = css
        .rfind("@media (prefers-color-scheme:light)")
        .unwrap_or_else(|| panic!("missing auto-light @media block in site.css"));
    let auto_slice = &css[auto_pos..];
    assert!(
        auto_slice.contains("--srx-syn-kw:"),
        "auto-light @media block missing sharbh-light syntax tokens"
    );

    let web_home = fs::read_to_string(web_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read web home failed: {e}"));
    for needle in [
        "surface-flagship",
        "ed-hero",
        "ed-diptych",
        "ed-grid-3",
        "ed-receipts",
        "ed-topo-svg",
        "ed-table",
        "ed-cta-band",
        "Core pillars built today vs. release targets",
        "https://prangri.dev/",
        "https://shulni.dev/",
        "https://mandrh.dev/",
        "Tantrh",
        "srx-sandbox",
        "Explore All Features",
        "capabilities across",
    ] {
        assert!(web_home.contains(needle), "web home missing '{needle}'");
    }
    assert!(!web_home.contains("pop-cedar-proof"));
    assert!(
        !web_home.contains("href=\"https://app.sharbh.dev/\""),
        "pre-GA web home must not emit clickable app.sharbh.dev link"
    );
    let web_surfaces = fs::read_to_string(web_out.join("surfaces/index.html"))
        .unwrap_or_else(|e| panic!("read web surfaces failed: {e}"));
    assert!(
        !web_surfaces.contains("href=\"https://app.sharbh.dev/\""),
        "pre-GA surfaces page must not emit clickable app.sharbh.dev link"
    );
    assert!(
        web_surfaces.contains("Access-Gated"),
        "surfaces page must label app.sharbh.dev Access-Gated"
    );
    assert!(web_home.contains("og:image"));
    assert!(web_home.contains("social-preview.png?v="));
    assert!(
        web_home.contains("<title>Sharbh: Run agents locally. Keep secrets contained.</title>")
    );
    assert!(web_home.contains("Run agents locally. Keep secrets contained."));
    assert!(web_out.join("assets/brand/social-banner.jpg").is_file());
    let web_main = web_home
        .split_once("<main")
        .map(|(_, m)| m)
        .unwrap_or(&web_home);
    for absent in [
        "id=\"quick-jump\"",
        "id=\"theme-drawer\"",
        "studio.css",
        "class=\"ember\"",
        "apple-hero-stage forge-beam px-media",
        "hero-crest",
        "srx-jail",
        "unsafe Blocks",
    ] {
        assert!(
            !web_home.contains(absent),
            "web home should not contain '{absent}'"
        );
    }
    let web_main_legacy = web_main.replace("foundry-hero.jpg", "");
    for mural in [
        "trinity-banner.jpg",
        "hero.jpg",
        "emblem.jpg",
        "face.jpg",
        "social-banner.jpg",
    ] {
        assert!(
            !web_main_legacy.contains(mural),
            "web home <main> should not contain mural '{mural}'"
        );
    }
    assert!(!web_home.contains("icon.jpg"));
    assert!(!web_home.contains("foundry-hero.jpg"));
    assert!(web_home.contains("print/mark-dark.svg"));
    assert!(web_home.contains("print/mark-light.svg"));
    assert!(!web_home.contains("type=\"image/svg+xml\""));
    assert!(!css.contains("hero-grid-dark.svg"));
    assert!(!css.contains("hero-grid-light.svg"));
    assert!(!web_out.join("assets/brand/hero-grid-dark.svg").exists());
    assert!(!web_out.join("assets/brand/hero-grid-light.svg").exists());
    assert!(web_out.join("llms.txt").is_file());
    let llms_txt = fs::read_to_string(web_out.join("llms.txt"))
        .unwrap_or_else(|e| panic!("read llms.txt failed: {e}"));
    for url in [
        "https://sharbh.dev/",
        "https://prangri.dev/",
        "https://shulni.dev/",
    ] {
        assert!(llms_txt.contains(url), "llms.txt missing '{url}'");
    }
    assert!(web_out.join("rss.xml").is_file());
    assert!(web_out.join("_redirects").is_file());
    let headers = fs::read_to_string(web_out.join("_headers"))
        .unwrap_or_else(|e| panic!("read _headers failed: {e}"));
    assert!(headers.contains("must-revalidate"));
    assert!(headers.contains("form-action 'none'"));
    assert!(headers.contains("/build-manifest.json"));
    let assets_block = headers
        .split("/assets/*\n")
        .nth(1)
        .and_then(|s| s.split("\n\n").next())
        .unwrap_or("");
    assert!(assets_block.contains("must-revalidate"));
    assert!(!assets_block.contains("immutable"));
    assert!(!headers.contains("/investors/*"));
    assert!(!headers.contains("/assets/pitch/media/*"));
    let redirects = fs::read_to_string(web_out.join("_redirects"))
        .unwrap_or_else(|e| panic!("read _redirects failed: {e}"));
    assert!(redirects.contains("/games/* /learn/play/:splat 301"));
    assert!(redirects.contains("/audit/* /tools/:splat 301"));
    assert!(redirects.contains("/investors https://tantrh.com/investors/ 301"));
    assert!(redirects.contains("/investors/* https://tantrh.com/investors/ 301"));
    let web_brand = fs::read_to_string(web_out.join("brand/index.html"))
        .unwrap_or_else(|e| panic!("read web brand failed: {e}"));
    let studio_css_file = hashed_css_path(&web_out, "studio");
    let studio_css_name = studio_css_file
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    assert!(web_brand.contains(&format!("/assets/{studio_css_name}\"")));
    assert!(!web_brand.contains(&format!("{studio_css_name}?v=")));
    for needle in [
        "id=\"fam-sharbh\" checked",
        "id=\"fam-shulni\"",
        "id=\"fam-prangri\"",
        "id=\"fam-hc\"",
        "id=\"cvd-safe\"",
        "a11y-baseline-bar",
        "grid-5",
        "Sharbh Nerd Font",
        "Sharbh Mono Nerd Font",
        "font-specimen-sans",
        "font-specimen-mono",
        "brand-ide-stage",
        "guardrail-card--do",
        "press-strip",
        "gallery-card--full",
        "Emblems &amp; Marks",
    ] {
        assert!(web_brand.contains(needle), "brand page missing '{needle}'");
    }
    for asset in [
        "trinity-banner.jpg",
        "social-banner.jpg",
        "social-preview.png",
        "demo.gif",
        "hero.jpg",
        "foundry-hero.jpg",
        "lockup-dark.svg",
        "trinity-lockup-dark.svg",
        "emblem.jpg",
        "mark.svg",
        "mono.svg",
        "typography-dark.svg",
    ] {
        assert!(web_brand.contains(asset), "brand page missing '{asset}'");
    }
    assert!(
        web_out.join("assets/brand/demo.gif").is_file(),
        "website output missing assets/brand/demo.gif"
    );

    assert!(css.contains("#0A0B0D"));
    assert!(css.contains("#FFFFFF"));
    assert!(!css.contains("--srx-font-sans:\"Sharbh Nerd Font\""));
    assert!(!css.contains("Sharbh Mono Nerd Font"));
    assert!(css.contains("--srx-font-mono:ui-monospace,\"SF Mono\",Menlo,Consolas,monospace"));
    assert!(studio_css.contains("font-variant-ligatures:none"));
    assert!(studio_css.contains(".font-specimen-sans"));
    assert!(studio_css.contains(".font-specimen-mono"));

    let tok_game = fs::read_to_string(web_out.join("learn/play/tokens/index.html"))
        .unwrap_or_else(|e| panic!("read tokens drill failed: {e}"));
    assert!(tok_game.contains("tok-sim"));
    assert!(tok_game.contains("stage-6"));

    let lat_game = fs::read_to_string(web_out.join("learn/play/lattice/index.html"))
        .unwrap_or_else(|e| panic!("read lattice drill failed: {e}"));
    assert!(lat_game.contains("trishula-svg"));
    assert!(lat_game.contains("cedar-alarm"));

    let undo_game = fs::read_to_string(web_out.join("learn/play/undo/index.html"))
        .unwrap_or_else(|e| panic!("read undo drill failed: {e}"));
    assert!(undo_game.contains("dag-svg"));

    let sandbox_doc = fs::read_to_string(web_out.join("docs/specs/sandbox/index.html"))
        .unwrap_or_else(|e| panic!("read sandbox spec failed: {e}"));
    assert!(sandbox_doc.contains("nav-group"));
    assert!(
        sandbox_doc.contains("syn-kw")
            || sandbox_doc.contains("syn-prop")
            || sandbox_doc.contains("code-frame")
    );

    let gh_home = fs::read_to_string(gh_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read gh home failed: {e}"));
    assert!(gh_home.contains("surface-telemetry"));
    assert!(gh_home.contains("ed-topo-svg"));
    assert!(gh_home.contains("social-preview.png"));
    assert!(!gh_home.contains("trinity-banner.jpg"));
    assert!(!gh_home.contains("foundry-hero.jpg"));
    assert!(!gh_home.contains("icon.jpg"));
    assert!(!gh_home.contains("studio.css"));

    // Assert zero nested <svg> tags across generated HTML.
    let mut tree = Vec::new();
    collect_tree(&web_out, &web_out, &mut tree);
    for (rel, bytes) in tree {
        if rel.ends_with(".html") {
            let text = String::from_utf8_lossy(&bytes);
            let mut depth = 0i32;
            let mut rest = text.as_ref();
            while let Some(pos) = rest.find('<') {
                rest = &rest[pos + 1..];
                if rest.starts_with("svg")
                    && rest
                        .chars()
                        .nth(3)
                        .is_some_and(|c| c.is_whitespace() || c == '>')
                {
                    depth += 1;
                    assert!(depth <= 1, "nested <svg> detected in {rel}");
                } else if rest.starts_with("/svg>") {
                    depth -= 1;
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&web_out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn full_mode_emits_handbooks_dossiers_llms_full_and_rss() {
    let root = repo_root();
    let gh_a = temp_dir("full-gh-a");
    let gh_b = temp_dir("full-gh-b");
    let web_out = temp_dir("full-web");

    let m_gh_a = build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_a.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Full,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages full build A failed: {e}"));

    let m_gh_b = build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_b.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Full,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages full build B failed: {e}"));

    let m_web = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Full,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website full build failed: {e}"));

    assert_eq!(m_gh_a.to_json_string(), m_gh_b.to_json_string());
    assert_eq!(m_gh_a.js_file_count, 0);
    assert_eq!(m_gh_a.wasm_file_count, 0);
    assert_eq!(m_gh_a.broken_link_count, 0);
    assert!(
        m_gh_a.total_bytes < 96 * 1024 * 1024,
        "gh-pages full size {} exceeded 96 MB target",
        m_gh_a.total_bytes
    );

    // Every dossier emits /audit/<slug>/index.html.
    let audit_dir = gh_a.join("audit");
    let mut dossier_pages = 0usize;
    for entry in fs::read_dir(&audit_dir)
        .unwrap_or_else(|e| panic!("read audit dir failed: {e}"))
        .flatten()
    {
        let name = entry.file_name().to_string_lossy().to_string();
        if entry.path().is_dir() && name != "verdict" && name != "track" {
            assert!(
                entry.path().join("index.html").is_file(),
                "missing dossier index.html for {name}"
            );
            dossier_pages += 1;
        }
    }
    assert_eq!(dossier_pages, m_gh_a.dossier_count);

    // /llms-full.txt includes normative corpus and excludes competitor dossiers.
    let llms_full = fs::read_to_string(gh_a.join("llms-full.txt"))
        .unwrap_or_else(|e| panic!("read llms-full.txt failed: {e}"));
    assert!(llms_full.contains("<!-- source: specs/sandbox.md -->"));
    assert!(llms_full.contains("<!-- source: learn/developer.md -->"));
    assert!(
        !llms_full.contains("<!-- source: features/unified.md -->"),
        "llms-full.txt must exclude auto-generated features/unified.md"
    );
    assert!(
        !llms_full.contains("<!-- source: dossiers/"),
        "llms-full.txt must exclude competitor dossier README files"
    );

    // /rss.xml is valid RSS 2.0 derived from CHANGELOG.md.
    let rss = fs::read_to_string(gh_a.join("rss.xml"))
        .unwrap_or_else(|e| panic!("read rss.xml failed: {e}"));
    assert!(rss.contains("<rss version=\"2.0\">"));
    assert!(rss.contains("<item>"));
    assert!(rss.contains("Sharbh Changelog"));

    // All 4 persona handbooks render inline on website /learn/<slug>/.
    assert_eq!(m_web.js_file_count, 0);
    assert_eq!(m_web.wasm_file_count, 0);
    assert_eq!(m_web.broken_link_count, 0);
    for slug in ["intern", "developer", "architect", "manager"] {
        let html = fs::read_to_string(web_out.join(format!("learn/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("missing learn/{slug}: {e}"));
        assert!(html.contains("doc-article"), "{slug} missing doc-article");
        assert!(html.contains("doc-toc"), "{slug} missing doc-toc");
        assert!(
            html.contains("COMPLETE PERSONA HANDBOOK"),
            "{slug} missing handbook heading"
        );
    }

    // /tools/ links to in-site /tools/<slug>/ dossiers on sharbh.dev in full mode.
    let tools_html = fs::read_to_string(web_out.join("tools/index.html"))
        .unwrap_or_else(|e| panic!("read tools/index.html failed: {e}"));
    assert!(tools_html.contains("/tools/alacritty/"));
    assert!(tools_html.contains("Showing <span class=\"tools-match-val\"></span> tools"));
    assert!(
        !tools_html.contains("*(verified"),
        "/tools/ license column must not leak raw markdown emphasis"
    );
    let docs_html = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read docs/index.html failed: {e}"));
    assert!(
        !docs_html.contains("Tantrh:</p>"),
        "/docs/ card summary must not end abruptly on a colon"
    );
    assert!(!tools_html.contains("https://tantrh.github.io/sharbh/audit/"));
    assert!(web_out.join("tools/alacritty/index.html").is_file());
    assert!(web_out.join("llms-full.txt").is_file());
    assert!(web_out.join("rss.xml").is_file());
    assert!(web_out.join("docs/research/references.bib").is_file());
    let alacritty_html = fs::read_to_string(web_out.join("tools/alacritty/index.html"))
        .unwrap_or_else(|e| panic!("read tools/alacritty/index.html failed: {e}"));
    assert!(alacritty_html.contains("id=\"mobile-nav\""));
    assert!(alacritty_html.contains("for=\"theme-light\""));
    assert!(alacritty_html.contains("https://prangri.dev/"));
    assert!(alacritty_html.contains("https://shulni.dev/"));
    let downloads_html = fs::read_to_string(web_out.join("downloads/index.html"))
        .unwrap_or_else(|e| panic!("read downloads/index.html failed: {e}"));
    assert!(downloads_html.contains("Build From Source"));
    assert!(downloads_html.contains("aarch64-apple-darwin"));
    assert!(!web_out.join("games/index.html").exists());
    assert!(!web_out.join("docs/features/matrix/index.html").exists());
    assert!(!web_out.join("docs/guides/roadmap/index.html").exists());
    assert!(!web_out.join("docs/features/unified/index.html").exists());

    let _ = fs::remove_dir_all(&gh_a);
    let _ = fs::remove_dir_all(&gh_b);
    let _ = fs::remove_dir_all(&web_out);
}

fn extract_mermaid_blocks(md: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut in_mermaid = false;
    let mut cur = String::new();
    for line in md.lines() {
        let trimmed = line.trim();
        if !in_mermaid && trimmed.starts_with("```mermaid") {
            in_mermaid = true;
            cur.clear();
        } else if in_mermaid && trimmed.starts_with("```") {
            in_mermaid = false;
            if !cur.trim().is_empty() {
                blocks.push(cur.clone());
            }
        } else if in_mermaid {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    blocks
}

#[test]
fn mermaid_sugiyama_compiles_all_repo_flowcharts_with_zero_overlap() {
    use srx_site::diagrams::{compile_mermaid_layout, rects_overlap};

    let root = repo_root();
    let mut total = 0usize;
    let mut failures = Vec::new();
    for subdir in ["design", "specs", "adr", "features", "learn", "research"] {
        let dir = root.join(subdir);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut paths: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("md"))
            .collect();
        paths.sort();
        for path in paths {
            let Ok(text) = fs::read_to_string(&path) else {
                continue;
            };
            for (idx, block) in extract_mermaid_blocks(&text).iter().enumerate() {
                total += 1;
                let Some((rects, svg)) = compile_mermaid_layout(block) else {
                    failures.push(format!("{}:block#{idx} failed to compile", path.display()));
                    continue;
                };
                assert!(
                    !rects.is_empty(),
                    "{}:block#{idx} empty rects",
                    path.display()
                );
                for i in 0..rects.len() {
                    for j in (i + 1)..rects.len() {
                        assert!(
                            !rects_overlap(rects[i], rects[j]),
                            "{}:block#{idx} overlap between node {i} ({:?}) and {j} ({:?})",
                            path.display(),
                            rects[i],
                            rects[j]
                        );
                    }
                }
                assert!(!svg.contains("<script"));
                assert!(!svg.contains("style=\""));
                assert!(!svg.contains("<defs"));
            }
        }
    }
    // Shulni and Prangri docs live in ./shulni and ./prangri submodules (Trinity split).
    assert!(
        total >= 60,
        "expected >= 60 Mermaid flowcharts, found {total}"
    );
    assert!(
        failures.is_empty(),
        "Mermaid compile failures:\n{}",
        failures.join("\n")
    );
}

#[test]
fn mermaid_sanitizer_strips_dangerous_directives_ver_surf_60() {
    use srx_site::diagrams::compile_mermaid_layout;

    let hostile = "\
flowchart LR
%%{init: {'theme':'dark'}}%%
A[\"Safe Input\"] --> B[\"Safe Output\"]
click A \"javascript:alert(1)\"
href \"https://evil.example\"
C[\"<script>alert(1)</script>\"] --> B
style A fill:url(http://evil.example/x.svg)
";
    let (rects, svg) = compile_mermaid_layout(hostile)
        .unwrap_or_else(|| panic!("expected sanitized Mermaid flowchart to compile"));
    assert_eq!(rects.len(), 2);
    assert!(svg.contains("Safe Input"));
    assert!(svg.contains("Safe Output"));
    let lower = svg.to_ascii_lowercase();
    assert!(!lower.contains("javascript:"));
    assert!(!lower.contains("<script"));
    assert!(!lower.contains("click"));
    assert!(!lower.contains("evil.example"));
    assert!(!lower.contains("href"));
}

#[test]
fn regression_security_chips_emails_and_intern_score_order() {
    use srx_site::markdown::{render_markdown_doc, sanitize_external_url, sanitize_href};
    use std::collections::BTreeMap;

    let mut route_map = BTreeMap::new();
    route_map.insert(
        "features/freeze.md".to_owned(),
        "/docs/features/freeze/".to_owned(),
    );
    let md = "See `FF-001` and contact test@example.com.";
    let rendered = render_markdown_doc(md, "", None, &route_map);
    assert!(
        rendered.html.contains("/docs/features/freeze/"),
        "FF-001 chip should link to freeze doc: {}",
        rendered.html
    );
    assert!(
        rendered.html.contains("<!--email_off-->")
            && rendered.html.contains("test@example.com")
            && rendered.html.contains("<!--/email_off-->"),
        "email should be wrapped in email_off: {}",
        rendered.html
    );
    assert_eq!(
        sanitize_href("java\tscript:alert(1)", None, "", &route_map),
        "#"
    );
    assert_eq!(sanitize_href("data:text/html,x", None, "", &route_map), "#");
    assert_eq!(sanitize_href("//evil.example/x", None, "", &route_map), "#");
    assert_eq!(sanitize_external_url("javascript:alert(1)"), "#");

    let root = repo_root();
    let out = temp_dir("intern-score");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    let intern_html = fs::read_to_string(out.join("learn/intern/index.html"))
        .unwrap_or_else(|e| panic!("read learn/intern failed: {e}"));
    let last_ms = intern_html
        .rfind("class=\"ms-row\"")
        .unwrap_or_else(|| panic!("missing .ms-row in learn/intern"));
    let banner = intern_html
        .find("class=\"score-banner\"")
        .unwrap_or_else(|| panic!("missing .score-banner in learn/intern"));
    assert!(
        banner > last_ms,
        "intern score-banner ({banner}) must follow last .ms-row ({last_ms}) for CSS counter"
    );

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn arcade_airlock_allows_only_cedar_and_rejects_tampering() {
    use srx_site::verify::verify_site;

    let root = repo_root();
    let stage = temp_dir("arcade-stage");
    fs::create_dir_all(&stage).unwrap_or_else(|e| panic!("mkdir stage: {e}"));
    fs::write(stage.join("boot.js"), b"export const ok=1;\n")
        .unwrap_or_else(|e| panic!("write boot.js: {e}"));
    fs::write(stage.join("srx_arcade.wasm"), b"\0asm\x01\0\0\0")
        .unwrap_or_else(|e| panic!("write wasm: {e}"));

    let out = temp_dir("arcade-web");
    let manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: Some(stage.clone()),
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("arcade website build failed: {e}"));

    assert_eq!(manifest.non_arcade_js_file_count, 0);
    assert_eq!(manifest.non_arcade_wasm_file_count, 0);
    assert_eq!(manifest.arcade_js_file_count, 1);
    assert_eq!(manifest.arcade_wasm_file_count, 1);
    let cedar_html = fs::read_to_string(out.join("learn/play/cedar/index.html"))
        .unwrap_or_else(|e| panic!("read cedar: {e}"));
    assert!(cedar_html.contains("integrity=\"sha256-"));
    assert!(cedar_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(cedar_html.contains("data-game-id=\"1\""));
    assert!(cedar_html.contains("id=\"arcade-root\""));
    assert!(!cedar_html.contains("<noscript"));
    let undo_html = fs::read_to_string(out.join("learn/play/undo/index.html"))
        .unwrap_or_else(|e| panic!("read undo: {e}"));
    assert!(undo_html.contains("integrity=\"sha256-"));
    assert!(undo_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(undo_html.contains("data-game-id=\"2\""));
    assert!(undo_html.contains("Ignite Timeline"));
    assert!(!undo_html.contains("<noscript"));
    let tokens_html = fs::read_to_string(out.join("learn/play/tokens/index.html"))
        .unwrap_or_else(|e| panic!("read tokens: {e}"));
    assert!(tokens_html.contains("integrity=\"sha256-"));
    assert!(tokens_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(tokens_html.contains("data-game-id=\"3\""));
    assert!(tokens_html.contains("Ignite Compressor"));
    assert!(!tokens_html.contains("<noscript"));
    let lattice_html = fs::read_to_string(out.join("learn/play/lattice/index.html"))
        .unwrap_or_else(|e| panic!("read lattice: {e}"));
    assert!(lattice_html.contains("integrity=\"sha256-"));
    assert!(lattice_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(lattice_html.contains("data-game-id=\"4\""));
    assert!(lattice_html.contains("Ignite Lattice"));
    assert!(!lattice_html.contains("<noscript"));
    let swarm_html = fs::read_to_string(out.join("learn/play/swarm/index.html"))
        .unwrap_or_else(|e| panic!("read swarm: {e}"));
    assert!(swarm_html.contains("integrity=\"sha256-"));
    assert!(swarm_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(swarm_html.contains("data-game-id=\"5\""));
    assert!(swarm_html.contains("Ignite Refinery"));
    assert!(!swarm_html.contains("<noscript"));
    let voice_html = fs::read_to_string(out.join("learn/play/voice/index.html"))
        .unwrap_or_else(|e| panic!("read voice: {e}"));
    assert!(voice_html.contains("integrity=\"sha256-"));
    assert!(voice_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(voice_html.contains("data-game-id=\"6\""));
    assert!(voice_html.contains("Ignite Guard"));
    assert!(!voice_html.contains("<noscript"));
    let hub_html = fs::read_to_string(out.join("learn/play/index.html"))
        .unwrap_or_else(|e| panic!("read learn/play hub: {e}"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("learn/play/index.html"),
            &hub_html
        )
        .is_ok()
    );
    let home_html =
        fs::read_to_string(out.join("index.html")).unwrap_or_else(|e| panic!("read home: {e}"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("index.html"),
            &home_html
        )
        .is_ok()
    );
    assert!(home_html.contains("type=\"application/ld+json\""));
    let manifest_json = fs::read_to_string(out.join("build-manifest.json")).unwrap_or_default();
    assert!(manifest_json.contains("\"pillar\": \"sharbh\""));
    assert!(manifest_json.contains("\"json_ld_enabled\": true"));

    // Negative 0: injecting <script> into zero-JS /learn/play/index.html fails.
    fs::write(
        out.join("learn/play/index.html"),
        format!("{hub_html}<script></script>"),
    )
    .unwrap_or_else(|e| panic!("write bad hub: {e}"));
    assert!(verify_site(&root, &out, SiteTarget::Website, BuildMode::Slim, "/", true).is_err());
    fs::write(out.join("learn/play/index.html"), &hub_html)
        .unwrap_or_else(|e| panic!("restore hub: {e}"));

    // Negative 1: rogue .js outside assets/arcade/.
    fs::write(out.join("assets/rogue.js"), b"x").unwrap_or_else(|e| panic!("write rogue.js: {e}"));
    assert!(verify_site(&root, &out, SiteTarget::Website, BuildMode::Slim, "/", true).is_err());
    let _ = fs::remove_file(out.join("assets/rogue.js"));

    // Negative 2: tampered boot.js breaks SRI digest match.
    let orig_boot =
        fs::read(out.join("assets/arcade/boot.js")).unwrap_or_else(|e| panic!("read boot: {e}"));
    fs::write(out.join("assets/arcade/boot.js"), b"export const bad=1;\n")
        .unwrap_or_else(|e| panic!("tamper boot: {e}"));
    assert!(verify_site(&root, &out, SiteTarget::Website, BuildMode::Slim, "/", true).is_err());
    fs::write(out.join("assets/arcade/boot.js"), orig_boot)
        .unwrap_or_else(|e| panic!("restore boot: {e}"));

    // Negative 3: inline script body forbidden on cedar.
    let inline_cedar = cedar_html.replace("></script>", ">alert(1)</script>");
    fs::write(out.join("learn/play/cedar/index.html"), inline_cedar)
        .unwrap_or_else(|e| panic!("write inline cedar: {e}"));
    assert!(verify_site(&root, &out, SiteTarget::Website, BuildMode::Slim, "/", true).is_err());
    fs::write(out.join("learn/play/cedar/index.html"), &cedar_html)
        .unwrap_or_else(|e| panic!("restore cedar: {e}"));

    // Negative 4: missing ! Content-Security-Policy detach.
    let orig_headers =
        fs::read_to_string(out.join("_headers")).unwrap_or_else(|e| panic!("read headers: {e}"));
    fs::write(
        out.join("_headers"),
        orig_headers.replace("! Content-Security-Policy\n", ""),
    )
    .unwrap_or_else(|e| panic!("write bad headers: {e}"));
    assert!(verify_site(&root, &out, SiteTarget::Website, BuildMode::Slim, "/", true).is_err());
    fs::write(out.join("_headers"), orig_headers)
        .unwrap_or_else(|e| panic!("restore headers: {e}"));

    // Negative 5: JS/WASM forbidden on gh-pages even when arcade_enabled=true.
    let gh_out = temp_dir("arcade-gh-neg");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: Some(stage.clone()),
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages ignores arcade_dir: {e}"));
    assert!(!gh_out.join("assets/arcade/boot.js").exists());
    fs::create_dir_all(gh_out.join("assets/arcade"))
        .unwrap_or_else(|e| panic!("mkdir gh arcade: {e}"));
    fs::write(gh_out.join("assets/arcade/boot.js"), b"x")
        .unwrap_or_else(|e| panic!("write gh boot: {e}"));
    assert!(
        verify_site(
            &root,
            &gh_out,
            SiteTarget::GhPages,
            BuildMode::Slim,
            "/sharbh",
            true
        )
        .is_err()
    );

    // Negative 6: oversized .wasm rejected (pseudo-random incompressible bytes > 512_000 B).
    let mut big = Vec::with_capacity(530_000);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..530_000 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        big.push((z ^ (z >> 31)) as u8);
    }
    fs::write(out.join("assets/arcade/srx_arcade.wasm"), big)
        .unwrap_or_else(|e| panic!("write big wasm: {e}"));
    assert!(verify_site(&root, &out, SiteTarget::Website, BuildMode::Slim, "/", true).is_err());

    let _ = fs::remove_dir_all(&stage);
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn markdown_hardening_blocks_c1_bidi_backslash_and_attr_spoofing() {
    use srx_site::markdown::{sanitize_external_url, sanitize_href};
    use std::collections::BTreeMap;

    assert_eq!(
        sanitize_external_url("https://sharbh.dev/docs"),
        "https://sharbh.dev/docs"
    );
    for bad in [
        "https://",
        "http://",
        "https://\\evil.com",
        "java\u{0085}script:alert(1)",
        "java\u{200B}script:alert(1)",
        "java\u{202E}script:alert(1)",
    ] {
        assert_eq!(
            sanitize_external_url(bad),
            "#",
            "expected sanitize_external_url to reject: {bad:?}"
        );
    }

    let routes = BTreeMap::new();
    assert_eq!(
        sanitize_href("https://sharbh.dev", None, "/", &routes),
        "https://sharbh.dev"
    );
    for bad in [
        "about:blank",
        "java\u{0085}script:alert(1)",
        "java\u{202E}script:x",
        "\\\\evil.com/x",
        "/\\evil.com",
        "\\/evil.com",
        "https://",
    ] {
        assert_eq!(
            sanitize_href(bad, None, "/", &routes),
            "#",
            "expected sanitize_href to reject: {bad:?}"
        );
    }

    let spoof = render_markdown(r#"<img data-src="brand/assets/mark.svg" alt="spoof">"#, "/");
    assert!(
        !spoof.contains("/assets/brand/mark.svg"),
        "data-src must not match src: {spoof}"
    );

    let multi = render_markdown(
        r#"<img src="brand/assets/mark.svg"><script>alert(1)</script>"#,
        "/",
    );
    assert!(
        !multi.to_ascii_lowercase().contains("<script>"),
        "multi-tag raw HTML must be escaped: {multi}"
    );
    assert!(
        multi.contains("&lt;script&gt;"),
        "multi-tag raw HTML must be escaped: {multi}"
    );

    let bad_traversal = render_markdown("![bad](../../brand/assets/../../etc/passwd.png)", "/");
    assert!(
        !bad_traversal.contains("passwd.png"),
        "brand asset traversal must be rejected: {bad_traversal}"
    );
    let bad_backslash = render_markdown("![bad](brand/assets/foo\\bar.png)", "/");
    assert!(
        !bad_backslash.contains("foo\\bar.png"),
        "brand asset backslash must be rejected: {bad_backslash}"
    );
    let good_nested = render_markdown("![mark](../../brand/assets/mark.svg)", "/");
    assert!(
        good_nested.contains("/assets/brand/mark.svg"),
        "valid nested relative brand asset must rewrite: {good_nested}"
    );
}

#[test]
fn learn_play_hub_links_trinity_arcades() {
    let root = repo_root();
    let out = temp_dir("trinity-arcades");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build_site failed: {e}"));
    let html = fs::read_to_string(out.join("learn/play/index.html"))
        .unwrap_or_else(|e| panic!("read learn/play/index.html failed: {e}"));
    assert!(html.contains("https://shulni.dev/learn/"));
    assert!(html.contains("https://prangri.dev/play/"));
    assert!(html.contains("https://mandrh.dev/play/"));
    assert!(html.contains("/learn/play/cedar/"));
    for kw in ["3D runway", "focus ring", "clutch parry", "shader dither"] {
        assert!(html.contains(kw), "learn/play/index.html missing '{kw}'");
    }
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn pages_deploy_dry_run_builds_valid_manifest_without_edge_configs() {
    use srx_site::deploy_site;
    use srx_site::pages_deploy::{DeployOptions, collect_deploy_bundle};

    let out = temp_dir("deploy-dry");
    fs::create_dir_all(out.join("assets")).unwrap_or_else(|e| panic!("mkdir assets: {e}"));
    fs::write(
        out.join("index.html"),
        b"<!doctype html><title>Sharbh</title>",
    )
    .unwrap_or_else(|e| panic!("write index: {e}"));
    fs::write(out.join("assets/app.css"), b"body { color: #111; }")
        .unwrap_or_else(|e| panic!("write css: {e}"));
    fs::write(out.join("_headers"), b"/*\n  X-Frame-Options: DENY\n")
        .unwrap_or_else(|e| panic!("write headers: {e}"));
    fs::write(out.join("_redirects"), b"/old /new 301\n")
        .unwrap_or_else(|e| panic!("write redirects: {e}"));

    let bundle = collect_deploy_bundle(&out).unwrap_or_else(|e| panic!("collect bundle: {e}"));
    assert!(bundle.headers_path.is_some());
    assert!(bundle.redirects_path.is_some());
    let keys: Vec<&str> = bundle.manifest.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["/assets/app.css", "/index.html"]);
    assert!(!bundle.manifest.contains_key("/_headers"));
    assert!(!bundle.manifest.contains_key("/_redirects"));

    let report = deploy_site(&DeployOptions {
        dir: out.clone(),
        project: "sharbh-web".to_owned(),
        branch: "main".to_owned(),
        account_id: None,
        commit_hash: Some("0123456789abcdef".to_owned()),
        dry_run: true,
    })
    .unwrap_or_else(|e| panic!("deploy dry run: {e}"));

    assert!(report.dry_run);
    assert_eq!(report.total_files, 2);
    assert_eq!(report.unique_assets, 2);
    assert_eq!(report.uploaded_assets, 0);
    assert!(report.has_headers);
    assert!(report.has_redirects);
    assert!(report.deployment_id.is_none());

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn dual_targets_emit_gtm_guide_page() {
    let root = repo_root();

    let gh_out = temp_dir("gtm-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_html = fs::read_to_string(gh_out.join("guides/gtm/index.html"))
        .unwrap_or_else(|e| panic!("read guides/gtm/index.html failed: {e}"));
    assert!(gh_html.contains("Go-to-Market"));
    assert!(gh_html.contains("PLG Flywheel"));
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("gtm-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_html = fs::read_to_string(web_out.join("docs/guides/gtm/index.html"))
        .unwrap_or_else(|e| panic!("read docs/guides/gtm/index.html failed: {e}"));
    assert!(web_html.contains("Go-to-Market"));
    assert!(web_html.contains("PLG Flywheel"));
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn tool_pages_and_explorer_surface_six_framework_badges_and_gtm_callout() {
    let root = repo_root();

    let web_out = temp_dir("frameworks-website-full");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Full,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website full build_site failed: {e}"));

    let web_tools = fs::read_to_string(web_out.join("tools/index.html"))
        .unwrap_or_else(|e| panic!("read tools/index.html failed: {e}"));
    assert!(web_tools.contains("6 Strategic Frameworks"));
    assert!(web_tools.contains("Master GTM Strategy"));
    assert!(web_tools.contains("/docs/guides/gtm/"));
    assert!(web_tools.contains("<th>Frameworks</th>"));
    assert!(web_tools.contains(">6/6</td>"));

    let web_warp = fs::read_to_string(web_out.join("tools/warp/index.html"))
        .unwrap_or_else(|e| panic!("read tools/warp/index.html failed: {e}"));
    assert!(web_warp.contains("class=\"framework-strip\""));
    assert!(web_warp.contains("6/6 Frameworks"));
    for label in ["SWOT", "STRIDE", "TCO", "JTBD", "FMEA", "GTM"] {
        assert!(
            web_warp.contains(&format!(">{label}</a>")),
            "missing framework anchor badge {label} in tools/warp/index.html"
        );
    }
    assert!(web_warp.contains("class=\"gtm-callout\""));
    assert!(web_warp.contains("Read full GTM section"));
    assert!(web_warp.contains("/docs/guides/gtm/"));

    let web_home = fs::read_to_string(web_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read website index.html failed: {e}"));
    assert!(web_home.contains("/tools/"));
    assert!(web_home.contains("/docs/"));

    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read docs/index.html failed: {e}"));
    assert!(web_docs.contains("Guide &middot; GTM Strategy"));
    assert!(web_docs.contains("/docs/guides/gtm/"));
    let _ = fs::remove_dir_all(&web_out);

    let gh_out = temp_dir("frameworks-gh-pages-full");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root,
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Full,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages full build_site failed: {e}"));

    let gh_home = fs::read_to_string(gh_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages index.html failed: {e}"));
    assert!(gh_home.contains("/sharbh/audit/"));
    assert!(gh_home.contains("/sharbh/docs/"));

    let gh_audit = fs::read_to_string(gh_out.join("audit/index.html"))
        .unwrap_or_else(|e| panic!("read audit/index.html failed: {e}"));
    assert!(gh_audit.contains("6 Strategic Frameworks"));
    assert!(gh_audit.contains("/sharbh/guides/gtm/"));
    assert!(gh_audit.contains(">6/6</td>"));

    let gh_warp = fs::read_to_string(gh_out.join("audit/warp/index.html"))
        .unwrap_or_else(|e| panic!("read audit/warp/index.html failed: {e}"));
    assert!(gh_warp.contains("class=\"framework-strip\""));
    assert!(gh_warp.contains("6/6 Frameworks"));
    assert!(gh_warp.contains("class=\"gtm-callout\""));
    assert!(gh_warp.contains("/sharbh/guides/gtm/"));

    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    assert!(gh_docs.contains("Guide &middot; GTM Strategy"));
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn dual_targets_emit_business_guide_page() {
    let root = repo_root();

    let gh_out = temp_dir("business-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_html = fs::read_to_string(gh_out.join("guides/business/index.html"))
        .unwrap_or_else(|e| panic!("read guides/business/index.html failed: {e}"));
    assert!(gh_html.contains("Sharbh Business Model and Commercial Boundary"));
    assert!(gh_html.contains("Enterprise Control Plane"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    assert!(gh_docs.contains("Guide &middot; Business Model"));
    assert!(gh_docs.contains("/sharbh/guides/business/"));
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("business-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_html = fs::read_to_string(web_out.join("docs/guides/business/index.html"))
        .unwrap_or_else(|e| panic!("read docs/guides/business/index.html failed: {e}"));
    assert!(web_html.contains("Sharbh Business Model and Commercial Boundary"));
    assert!(web_html.contains("Enterprise Control Plane"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    assert!(web_docs.contains("Guide &middot; Business Model"));
    assert!(web_docs.contains("/docs/guides/business/"));
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn dual_targets_emit_platforms_guide_page() {
    let root = repo_root();

    let gh_out = temp_dir("platforms-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_html = fs::read_to_string(gh_out.join("guides/platforms/index.html"))
        .unwrap_or_else(|e| panic!("read guides/platforms/index.html failed: {e}"));
    assert!(gh_html.contains("Sharbh Dedicated Platforms"));
    assert!(gh_html.contains("hub.sharbh.dev"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    assert!(gh_docs.contains("Guide &middot; Dedicated Platforms"));
    assert!(gh_docs.contains("/sharbh/guides/platforms/"));
    let gh_business = fs::read_to_string(gh_out.join("guides/business/index.html"))
        .unwrap_or_else(|e| panic!("read guides/business/index.html failed: {e}"));
    assert!(gh_business.contains("/sharbh/guides/platforms/"));
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("platforms-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_html = fs::read_to_string(web_out.join("docs/guides/platforms/index.html"))
        .unwrap_or_else(|e| panic!("read docs/guides/platforms/index.html failed: {e}"));
    assert!(web_html.contains("Sharbh Dedicated Platforms"));
    assert!(web_html.contains("hub.sharbh.dev"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    assert!(web_docs.contains("Guide &middot; Dedicated Platforms"));
    assert!(web_docs.contains("/docs/guides/platforms/"));
    let web_business = fs::read_to_string(web_out.join("docs/guides/business/index.html"))
        .unwrap_or_else(|e| panic!("read docs/guides/business/index.html failed: {e}"));
    assert!(web_business.contains("/docs/guides/platforms/"));
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn dual_targets_emit_extended_design_spec_guides() {
    let root = repo_root();
    let expected = [
        (
            "marketplace",
            "Guide &middot; Marketplace",
            "Sharbh Marketplace",
        ),
        (
            "plugins",
            "Guide &middot; Plugin Ecosystem",
            "Sharbh Plugin Ecosystem Design",
        ),
        ("blobs", "Guide &middot; Verified Blobs", "srx-blob"),
        (
            "inference",
            "Guide &middot; Local Inference",
            "WeightCasStore",
        ),
        (
            "venture",
            "Guide &middot; Venture Readiness",
            "Sharbh Trika Venture Readiness",
        ),
        (
            "sovereignty",
            "Guide &middot; Sovereignty",
            "Hostile-Takeover",
        ),
    ];

    let gh_out = temp_dir("ext-design-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(gh_out.join(format!("guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "guides/{slug}/index.html missing '{needle}'"
        );
        assert!(gh_docs.contains(eyebrow), "gh docs missing '{eyebrow}'");
        assert!(
            gh_docs.contains(&format!("/sharbh/guides/{slug}/")),
            "gh docs missing /sharbh/guides/{slug}/"
        );
    }
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("ext-design-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(web_out.join(format!("docs/guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read docs/guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "docs/guides/{slug}/index.html missing '{needle}'"
        );
        assert!(web_docs.contains(eyebrow), "web docs missing '{eyebrow}'");
        assert!(
            web_docs.contains(&format!("/docs/guides/{slug}/")),
            "web docs missing /docs/guides/{slug}/"
        );
    }
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn dual_targets_surface_wallpapers_appropriately() {
    let root = repo_root();

    let web_out = temp_dir("wallpapers-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    assert!(
        web_out
            .join("assets/wallpapers/desktop-trinity-2560x1440.jpg")
            .is_file()
    );
    assert!(
        web_out
            .join("assets/wallpapers/desktop-sharbh-mandara-2560x1440.jpg")
            .is_file()
    );
    assert!(
        web_out
            .join("assets/wallpapers/mobile-sharbh-crest-1290x2796.jpg")
            .is_file()
    );
    let web_brand = fs::read_to_string(web_out.join("brand/index.html"))
        .unwrap_or_else(|e| panic!("read website brand/index.html failed: {e}"));
    assert!(web_brand.contains("<h3>Wallpapers</h3>"));
    assert!(web_brand.contains("brand-carousel"));
    assert!(web_brand.contains("carousel-track"));
    assert!(web_brand.contains("carousel-viewport"));
    assert!(web_brand.contains("carousel-media"));
    assert!(web_brand.contains("carousel-group--clone"));
    assert!(web_brand.contains("social-preview.png"));
    assert!(web_brand.contains("wp-stage"));
    assert!(web_brand.contains("id=\"origin\""));
    let web_css = fs::read_to_string(hashed_css_path(&web_out, "site"))
        .unwrap_or_else(|e| panic!("read website assets/site.css failed: {e}"));
    assert!(web_css.contains("@keyframes brand-marquee"));
    assert!(web_brand.contains("/assets/wallpapers/desktop-trinity-2560x1440.jpg"));
    assert!(web_brand.contains("/assets/wallpapers/desktop-sharbh-mandara-2560x1440.jpg"));
    assert!(web_brand.contains("/assets/wallpapers/mobile-sharbh-crest-1290x2796.jpg"));
    assert!(web_brand.contains("download=\"desktop-trinity-2560x1440.jpg\""));
    let _ = fs::remove_dir_all(&web_out);

    let gh_out = temp_dir("wallpapers-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root,
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    assert!(!gh_out.join("assets/wallpapers").exists());
    assert!(!gh_out.join("brand/index.html").exists());
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn bench_receipt_activates_benchmarks_and_labs_routes() {
    let root = repo_root();
    let dir = temp_dir("bench-labs");
    let _ = fs::create_dir_all(&dir);

    let pre_out = dir.join("pre");
    let pre_manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: pre_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("pre-receipt website build failed: {e}"));
    assert!(pre_manifest.bench_receipt_sha256.is_none());

    let pre_bench = fs::read_to_string(pre_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read benchmarks failed: {e}"));
    assert!(pre_bench.contains("Unmeasured (Pre-Receipt)"));
    assert!(pre_bench.contains("<!--email_off--><code>pilots@sharbh.dev</code><!--/email_off-->"));
    assert!(!pre_bench.contains("mailto:pilots@sharbh.dev"));
    assert!(!pre_bench.contains("style=\""));

    let labs_html = fs::read_to_string(pre_out.join("labs/index.html"))
        .unwrap_or_else(|e| panic!("read labs failed: {e}"));
    assert!(labs_html.contains("Sharbh Labs"));
    assert!(labs_html.contains("Blocked_MissingPrereq"));
    assert!(labs_html.contains("--require-hardware"));
    assert!(labs_html.contains("--require-models"));
    assert!(labs_html.contains("<!--email_off--><code>pilots@sharbh.dev</code><!--/email_off-->"));
    assert!(!labs_html.contains("style=\""));

    let receipt_path = dir.join("bench-hooks.json");
    let receipt_json = r#"{"schema":"sharbh.bench-hooks/v1","bucket":"Deterministic","hello_tax_tokens":1840,"hello_tax_limit":2500,"cold_start_ms":87,"verify_self_test":"pass","interop_runners":{"ademark":"detected","ade_bench":"not_installed_interop","adebench":"not_installed_interop"},"passed":true}"#;
    fs::write(&receipt_path, receipt_json).unwrap_or_else(|e| panic!("write receipt failed: {e}"));

    let post_out = dir.join("post");
    let post_manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: post_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: Some(receipt_path),
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("post-receipt website build failed: {e}"));
    let sha = post_manifest
        .bench_receipt_sha256
        .clone()
        .unwrap_or_else(|| panic!("expected bench_receipt_sha256"));
    let post_bench = fs::read_to_string(post_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read post benchmarks failed: {e}"));
    assert!(post_bench.contains("sharbh.bench-hooks/v1"));
    assert!(post_bench.contains("1840 / 2500"));
    assert!(post_bench.contains("87 ms"));
    assert!(post_bench.contains(&sha));
    assert!(!post_bench.contains("Unmeasured (Pre-Receipt)"));

    let manifest_json = fs::read_to_string(post_out.join("build-manifest.json"))
        .unwrap_or_else(|e| panic!("read build-manifest.json failed: {e}"));
    assert!(manifest_json.contains(&format!("\"bench_receipt_sha256\": \"{sha}\"")));

    let diligence_html = fs::read_to_string(post_out.join("docs/guides/diligence/index.html"))
        .unwrap_or_else(|e| panic!("read diligence guide failed: {e}"));
    assert!(diligence_html.contains("90-Second Technical Angel Diligence Checklist"));
    assert!(!diligence_html.contains("style=\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn attack_proof_renders_benchmarks_and_proof_guide() {
    let root = repo_root();
    let dir = temp_dir("attack-proof-site");
    let _ = fs::create_dir_all(&dir);

    let pre_out = dir.join("pre");
    let pre_manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: pre_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("pre-proof website build failed: {e}"));
    assert!(pre_manifest.attack_proof_sha256.is_none());

    let pre_bench = fs::read_to_string(pre_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read pre benchmarks failed: {e}"));
    assert!(pre_bench.contains("Pending Signed Release Receipt"));
    assert!(pre_bench.contains("srx verify drill --keep-evidence ./proof"));
    assert!(!pre_bench.contains("style=\""));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("benchmarks/index.html"),
            &pre_bench
        )
        .is_ok()
    );
    assert!(pre_out.join("docs/guides/proof/index.html").is_file());

    let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let proof_path = dir.join("attack-proof.json");
    let proof_json = format!(
        r#"{{"schema":"sharbh.attack-proof/v1","version":"0.0.1","bucket":"Deterministic","merged_from_triples":["aarch64-apple-darwin","x86_64-unknown-linux-gnu"],"entries":[{{"target_triple":"aarch64-apple-darwin","os":"macos","arch":"aarch64","sandbox_backend":"seatbelt","landlock_abi":null,"egress_enforcement":"BestEffort","direct_loopback_blocked":true,"duration_ms":380,"within_latency_target":true,"a1a_proxy_isolation":"pass","a1b_airgap_denial":"pass","a2_policy_downgrade":"pass","a3_oracle_integrity":"pass","a4_audit_dsse":"pass","canary_leaked_bytes":0,"cedar_rule_ids":["inv-3b-tainted-exec-or-install","inv-5a-airgap-forbid-egress"],"dsse_bundle_sha256":"{digest}","passed":true}},{{"target_triple":"x86_64-unknown-linux-gnu","os":"linux","arch":"x86_64","sandbox_backend":"landlock_seccomp","landlock_abi":4,"egress_enforcement":"Strict","direct_loopback_blocked":true,"duration_ms":420,"within_latency_target":true,"a1a_proxy_isolation":"pass","a1b_airgap_denial":"pass","a2_policy_downgrade":"pass","a3_oracle_integrity":"pass","a4_audit_dsse":"pass","canary_leaked_bytes":0,"cedar_rule_ids":["inv-3b-tainted-exec-or-install","inv-5a-airgap-forbid-egress"],"dsse_bundle_sha256":"{digest}","passed":true}}],"passed":true}}"#
    );
    fs::write(&proof_path, proof_json).unwrap_or_else(|e| panic!("write proof failed: {e}"));

    let post_out = dir.join("post");
    let post_manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: post_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: Some(proof_path),
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("post-proof website build failed: {e}"));
    let sha = post_manifest
        .attack_proof_sha256
        .clone()
        .unwrap_or_else(|| panic!("expected attack_proof_sha256"));
    let manifest_json = fs::read_to_string(post_out.join("build-manifest.json"))
        .unwrap_or_else(|e| panic!("read build-manifest.json failed: {e}"));
    assert!(manifest_json.contains(&format!("\"attack_proof_sha256\": \"{sha}\"")));

    let post_bench = fs::read_to_string(post_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read post benchmarks failed: {e}"));
    assert!(post_bench.contains("aarch64-apple-darwin"));
    assert!(post_bench.contains("x86_64-unknown-linux-gnu"));
    assert!(post_bench.contains("BestEffort"));
    assert!(post_bench.contains("Strict"));
    assert!(post_bench.contains(digest));
    assert!(post_bench.contains("inv-3b-tainted-exec-or-install"));
    assert!(!post_bench.contains("Pending Signed Release Receipt"));
    assert!(!post_bench.contains("style=\""));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("benchmarks/index.html"),
            &post_bench
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dual_targets_emit_remaining_design_spec_guides() {
    let root = repo_root();
    let expected = [
        (
            "airgap",
            "Guide &middot; Air-Gap Bundles",
            "Zero-RF Air-Gap",
        ),
        (
            "proximity",
            "Guide &middot; Proximity Mesh",
            "BLE 5 Proximity Mesh",
        ),
        (
            "swarm",
            "Guide &middot; Swarm Lifecycle",
            "Sharbh Swarm Command Lifecycle",
        ),
        (
            "settings",
            "Guide &middot; Settings Matrix",
            "Cross-ADE Application Settings",
        ),
        (
            "journeys",
            "Guide &middot; Dev Journeys",
            "End-to-End Developer Workflow",
        ),
        (
            "portal",
            "Guide &middot; Web Platform",
            "Sharbh Unified Web Platform Design",
        ),
        ("arcade", "Guide &middot; Developer Arcade", "srx-arcade"),
        ("icons", "Guide &middot; Icon System", "srx-icons"),
        (
            "workbench",
            "Guide &middot; Desktop Workbench",
            "Sharbh Native GPUI Desktop Workbench (Single-Authority Design)",
        ),
    ];

    let gh_out = temp_dir("rem-design-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(gh_out.join(format!("guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "guides/{slug}/index.html missing '{needle}'"
        );
        assert!(gh_docs.contains(eyebrow), "gh docs missing '{eyebrow}'");
        assert!(
            gh_docs.contains(&format!("/sharbh/guides/{slug}/")),
            "gh docs missing /sharbh/guides/{slug}/"
        );
    }
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("rem-design-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(web_out.join(format!("docs/guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read docs/guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "docs/guides/{slug}/index.html missing '{needle}'"
        );
        assert!(web_docs.contains(eyebrow), "web docs missing '{eyebrow}'");
        assert!(
            web_docs.contains(&format!("/docs/guides/{slug}/")),
            "web docs missing /docs/guides/{slug}/"
        );
    }
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn dual_targets_emit_latest_five_design_guides() {
    let root = repo_root();
    let expected = [
        (
            "diligence",
            "Guide &middot; Diligence Brief",
            "90-Second Technical Angel Diligence Checklist",
        ),
        (
            "mesh",
            "Guide &middot; Compute Mesh",
            "Compute and Inference Mesh for Sharbh",
        ),
        (
            "narrative",
            "Guide &middot; Narrative Playbook",
            "Sharbh Trika Narrative Architecture",
        ),
        (
            "pitch",
            "Guide &middot; Pitch Deck",
            "Sharbh Trika Pitch Deck",
        ),
        (
            "sublime",
            "Guide &middot; Sublime Parity",
            "Sharbh v0.1.0 Sublime Text Full Multi-Surface Parity",
        ),
        (
            "t3code",
            "Guide &middot; T3 Code Parity",
            "Sharbh 0.1.0 T3 Code Parity",
        ),
    ];

    let gh_out = temp_dir("wave52-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(gh_out.join(format!("guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "guides/{slug}/index.html missing '{needle}'"
        );
        assert!(gh_docs.contains(eyebrow), "gh docs missing '{eyebrow}'");
        assert!(
            gh_docs.contains(&format!("/sharbh/guides/{slug}/")),
            "gh docs missing /sharbh/guides/{slug}/"
        );
    }
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("wave52-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(web_out.join(format!("docs/guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read docs/guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "docs/guides/{slug}/index.html missing '{needle}'"
        );
        assert!(web_docs.contains(eyebrow), "web docs missing '{eyebrow}'");
        assert!(
            web_docs.contains(&format!("/docs/guides/{slug}/")),
            "web docs missing /docs/guides/{slug}/"
        );
    }
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn website_headers_and_pitch_media_staging_guards() {
    let root = repo_root();
    let web_out = temp_dir("pitch-w2-headers");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let headers = fs::read_to_string(web_out.join("_headers"))
        .unwrap_or_else(|e| panic!("read _headers failed: {e}"));
    assert!(!headers.contains("/investors/*"));
    assert!(headers.contains("media-src 'none'"));
    assert!(!headers.contains("/assets/pitch/media/*"));
    assert!(headers.contains("! Cache-Control"));
    assert!(headers.contains("immutable"));
    let _ = fs::remove_dir_all(&web_out);

    // Reject .pptx inside pitch_media_dir.
    let bad_pptx_dir = temp_dir("pitch-w2-bad-pptx");
    fs::create_dir_all(&bad_pptx_dir).unwrap_or_else(|e| panic!("mkdir bad_pptx_dir: {e}"));
    fs::write(bad_pptx_dir.join("sharbh-pitch-0.0.1.pptx"), b"pk")
        .unwrap_or_else(|e| panic!("write pptx: {e}"));
    let bad_out = temp_dir("pitch-w2-bad-pptx-out");
    assert!(
        build_site(&BuildOptions {
            target: SiteTarget::Website,
            repo: root.clone(),
            out: bad_out.clone(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: "/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: Some(bad_pptx_dir.clone()),
            fonts_dir: None,
        })
        .is_err()
    );
    let _ = fs::remove_dir_all(&bad_pptx_dir);
    let _ = fs::remove_dir_all(&bad_out);

    // Reject non-content-addressed filename.
    let bad_name_dir = temp_dir("pitch-w2-bad-name");
    fs::create_dir_all(&bad_name_dir).unwrap_or_else(|e| panic!("mkdir bad_name_dir: {e}"));
    fs::write(bad_name_dir.join("demo.mp4"), b"mp4").unwrap_or_else(|e| panic!("write mp4: {e}"));
    let bad_name_out = temp_dir("pitch-w2-bad-name-out");
    assert!(
        build_site(&BuildOptions {
            target: SiteTarget::Website,
            repo: root.clone(),
            out: bad_name_out.clone(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: "/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: Some(bad_name_dir.clone()),
            fonts_dir: None,
        })
        .is_err()
    );
    let _ = fs::remove_dir_all(&bad_name_dir);
    let _ = fs::remove_dir_all(&bad_name_out);

    // Stage valid content-addressed media file and confirm copy.
    let good_dir = temp_dir("pitch-w2-good-media");
    fs::create_dir_all(&good_dir).unwrap_or_else(|e| panic!("mkdir good_dir: {e}"));
    let valid_name = format!("{}-sharbh-pitch.vtt", "a".repeat(64));
    fs::write(good_dir.join(&valid_name), b"WEBVTT\n\n")
        .unwrap_or_else(|e| panic!("write vtt: {e}"));
    let good_out = temp_dir("pitch-w2-good-out");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: good_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: Some(good_dir.clone()),
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("valid media build_site failed: {e}"));
    assert!(
        good_out
            .join("assets/pitch/media")
            .join(&valid_name)
            .is_file()
    );
    let _ = fs::remove_dir_all(&good_dir);
    let _ = fs::remove_dir_all(&good_out);

    // Reject oversized (> 8 MiB) pitch media file in collect_deploy_bundle().
    let bundle_dir = temp_dir("pitch-w2-bundle-cap");
    let media_dir = bundle_dir.join("assets/pitch/media");
    fs::create_dir_all(&media_dir).unwrap_or_else(|e| panic!("mkdir media: {e}"));
    fs::write(bundle_dir.join("index.html"), b"<html></html>")
        .unwrap_or_else(|e| panic!("write index: {e}"));
    let big_bytes = vec![0u8; (8 * 1024 * 1024) + 1];
    fs::write(
        media_dir.join(format!("{}-big.mp4", "b".repeat(64))),
        &big_bytes,
    )
    .unwrap_or_else(|e| panic!("write big mp4: {e}"));
    assert!(srx_site::pages_deploy::collect_deploy_bundle(&bundle_dir).is_err());
    let _ = fs::remove_dir_all(&bundle_dir);
}

#[test]
fn search_directory_covers_all_corpora_with_zero_js_and_fits_gzip_cap() {
    let root = repo_root();
    let web_out = temp_dir("search-dir-web");
    let gh_out = temp_dir("search-dir-gh");

    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));

    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root,
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));

    let web_search = fs::read_to_string(web_out.join("docs/search/index.html"))
        .unwrap_or_else(|e| panic!("read docs/search/index.html: {e}"));
    let gh_search = fs::read_to_string(gh_out.join("search/index.html"))
        .unwrap_or_else(|e| panic!("read search/index.html: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read docs/index.html: {e}"));

    assert!(web_docs.contains("/docs/search/"));
    for html in [&web_search, &gh_search] {
        for radio in [
            "id=\"sk-all\"",
            "id=\"sk-dos\"",
            "id=\"sk-adr\"",
            "id=\"sk-spc\"",
            "id=\"sk-gui\"",
            "id=\"sk-fea\"",
            "id=\"sk-res\"",
            "id=\"sk-pap\"",
        ] {
            assert!(html.contains(radio), "missing filter radio {radio}");
        }
        for kind in [
            "data-k=\"dos\"",
            "data-k=\"adr\"",
            "data-k=\"spc\"",
            "data-k=\"pap\"",
        ] {
            assert!(html.contains(kind), "missing corpus rows {kind}");
        }
        assert!(html.contains("search-match-val"));
        assert!(html.contains("az-strip"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("page.html"),
                html
            )
            .is_ok()
        );
    }

    let _ = fs::remove_dir_all(&web_out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn dual_targets_emit_morph_and_voice_guides_and_deduplicate_icons() {
    let root = repo_root();
    let expected = [
        (
            "morph",
            "Guide &middot; Morphing UI",
            "Core Auto-Detected Adaptive Fidelity for Sharbh",
        ),
        (
            "voice",
            "Guide &middot; Verbal Identity",
            "Sharbh Trika Verbal Identity Kit",
        ),
    ];

    let gh_out = temp_dir("morph-voice-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    let gh_guides = fs::read_to_string(gh_out.join("guides/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages guides/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(gh_out.join(format!("guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "guides/{slug}/index.html missing '{needle}'"
        );
        assert!(gh_docs.contains(eyebrow), "gh docs missing '{eyebrow}'");
        assert!(
            gh_docs.contains(&format!("/sharbh/guides/{slug}/")),
            "gh docs missing /sharbh/guides/{slug}/"
        );
    }
    assert_eq!(
        gh_docs.matches("/sharbh/guides/icons/").count(),
        1,
        "expected exactly one /sharbh/guides/icons/ link in gh docs"
    );
    assert_eq!(
        gh_guides.matches("/sharbh/guides/icons/").count(),
        1,
        "expected exactly one /sharbh/guides/icons/ link in gh guides"
    );
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("morph-voice-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    let web_guides = fs::read_to_string(web_out.join("docs/guides/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/guides/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(web_out.join(format!("docs/guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read docs/guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "docs/guides/{slug}/index.html missing '{needle}'"
        );
        assert!(web_docs.contains(eyebrow), "web docs missing '{eyebrow}'");
        assert!(
            web_docs.contains(&format!("/docs/guides/{slug}/")),
            "web docs missing /docs/guides/{slug}/"
        );
    }
    assert_eq!(
        web_docs.matches("/docs/guides/icons/").count(),
        1,
        "expected exactly one /docs/guides/icons/ link in web docs"
    );
    assert_eq!(
        web_guides.matches("/docs/guides/icons/").count(),
        1,
        "expected exactly one /docs/guides/icons/ link in web guides"
    );
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn dual_targets_emit_proof_showcase_testing_and_faq_guides() {
    let root = repo_root();
    let expected = [
        (
            "faq",
            "Guide &middot; Enterprise FAQ",
            "Sharbh Enterprise Security and Pilot FAQ",
        ),
        (
            "pilot",
            "Guide &middot; Pilot Kit",
            "Sharbh 15-Minute Offline CISO Design Partner Pilot Kit",
        ),
        (
            "proof",
            "Guide &middot; Containment Proof",
            "Sharbh 4-Layer Offline Security Containment Proof",
        ),
        ("showcase", "Guide &middot; Live Showcase", "Live Showcase"),
        (
            "testing",
            "Guide &middot; Tantrh TDD",
            "Trika TDD, Security Hardening, and Defect-Prevention Architecture",
        ),
    ];

    let gh_out = temp_dir("pst-faq-gh-pages");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(gh_out.join(format!("guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "guides/{slug}/index.html missing '{needle}'"
        );
        assert!(gh_docs.contains(eyebrow), "gh docs missing '{eyebrow}'");
        assert!(
            gh_docs.contains(&format!("/sharbh/guides/{slug}/")),
            "gh docs missing /sharbh/guides/{slug}/"
        );
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("guides/index.html"),
                &html
            )
            .is_ok(),
            "gh guides/{slug}/index.html must contain zero executable scripts"
        );
        assert!(
            !html.contains("style=\""),
            "gh guides/{slug}/index.html must contain zero inline styles"
        );
        if slug == "pilot" {
            for cmd in [
                "srx policy keygen",
                "srx policy sign",
                "srx policy validate",
                "srx audit verify-bundle",
                "srx audit roi",
                "srx audit pr-receipt",
                "srx verify pr-receipt",
            ] {
                assert!(html.contains(cmd), "gh pilot guide missing '{cmd}'");
            }
        }
        if slug == "faq" {
            for needle in ["srx audit roi", "srx verify pr-receipt", "SRX-TEAM"] {
                assert!(html.contains(needle), "gh faq guide missing '{needle}'");
            }
        }
    }
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("pst-faq-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    for (slug, eyebrow, needle) in expected {
        let html = fs::read_to_string(web_out.join(format!("docs/guides/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read docs/guides/{slug}/index.html failed: {e}"));
        assert!(html.contains("<article class=\"doc-article\">"));
        assert!(
            html.contains(needle),
            "docs/guides/{slug}/index.html missing '{needle}'"
        );
        assert!(web_docs.contains(eyebrow), "web docs missing '{eyebrow}'");
        assert!(
            web_docs.contains(&format!("/docs/guides/{slug}/")),
            "web docs missing /docs/guides/{slug}/"
        );
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("docs/guides/index.html"),
                &html
            )
            .is_ok(),
            "web docs/guides/{slug}/index.html must contain zero executable scripts"
        );
        assert!(
            !html.contains("style=\""),
            "web docs/guides/{slug}/index.html must contain zero inline styles"
        );
        if slug == "pilot" {
            for cmd in [
                "srx policy keygen",
                "srx policy sign",
                "srx policy validate",
                "srx audit verify-bundle",
                "srx audit roi",
                "srx audit pr-receipt",
                "srx verify pr-receipt",
            ] {
                assert!(html.contains(cmd), "web pilot guide missing '{cmd}'");
            }
        }
        if slug == "faq" {
            for needle in ["srx audit roi", "srx verify pr-receipt", "SRX-TEAM"] {
                assert!(html.contains(needle), "web faq guide missing '{needle}'");
            }
        }
    }
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn contain_routes_and_yaml_json_parity() {
    let root = repo_root();
    let cat = srx_site::ingest::load_contain_catalog(&root)
        .unwrap_or_else(|e| panic!("load_contain_catalog failed: {e}"));
    assert_eq!(cat.scenarios.len(), 12);

    let targets = [
        (
            "gh-pages",
            SiteTarget::GhPages,
            "https://tantrh.github.io",
            "/sharbh/",
        ),
        ("website", SiteTarget::Website, "https://sharbh.dev", "/"),
    ];
    for (label, target, origin, base_path) in targets {
        let out = temp_dir(&format!("contain-{label}"));
        let manifest = build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("{label} build_site failed: {e}"));
        assert_eq!(manifest.js_file_count, 0, "{label}: expected 0 JS files");
        assert_eq!(
            manifest.wasm_file_count, 0,
            "{label}: expected 0 WASM files"
        );
        let idx_png = fs::read(out.join("assets/contain/og-index.png"))
            .unwrap_or_else(|e| panic!("{label}: read og-index.png: {e}"));
        assert_eq!(
            &idx_png[..8],
            b"\x89PNG\r\n\x1a\n",
            "{label}: og-index.png bad signature"
        );
        assert_eq!(
            u32::from_be_bytes([idx_png[16], idx_png[17], idx_png[18], idx_png[19]]),
            1200
        );
        assert_eq!(
            u32::from_be_bytes([idx_png[20], idx_png[21], idx_png[22], idx_png[23]]),
            630
        );
        assert!(
            idx_png.len() < 65_536,
            "{label}: og-index.png exceeds 64 KiB"
        );

        let mut titles = std::collections::BTreeSet::new();
        let idx_html = fs::read_to_string(out.join("contain/index.html"))
            .unwrap_or_else(|e| panic!("{label}: read contain/index.html: {e}"));
        if target == SiteTarget::Website {
            let home_html = fs::read_to_string(out.join("index.html"))
                .unwrap_or_else(|e| panic!("{label}: read index.html: {e}"));
            assert!(
                home_html.contains("ed-diptych"),
                "{label}: homepage missing static .ed-diptych containment proof"
            );
            assert!(
                home_html.contains("Inside Sharbh"),
                "{label}: homepage missing Inside Sharbh containment pane"
            );
        }
        assert!(
            idx_html.contains("contain/og-index.png?v="),
            "{label}: contain index missing Register A og:image"
        );
        assert!(
            idx_html.contains("og:image:width\" content=\"1200\""),
            "{label}: contain index missing og:image:width"
        );
        assert!(
            idx_html.contains("Simulated Build-Time Cedar Policy Trace"),
            "{label}: contain index missing P-06 disclaimer"
        );
        assert!(
            idx_html.contains("srx demo"),
            "{label}: contain index missing srx demo alias"
        );
        assert!(
            idx_html.contains("srx verify drill"),
            "{label}: contain index missing srx verify drill"
        );
        assert!(
            idx_html.contains("CMD_PTC_RESUME"),
            "{label}: contain index missing PTC v0.2 trace section"
        );
        assert!(
            idx_html.contains("SC-11") && idx_html.contains("SC-12"),
            "{label}: contain index missing SC-11/SC-12 cards"
        );
        assert!(
            !idx_html.contains("style=\""),
            "{label}: inline style found on /contain/"
        );

        for sc in &cat.scenarios {
            let png_rel = format!("assets/contain/og-{}.png", sc.slug);
            let png_bytes = fs::read(out.join(&png_rel))
                .unwrap_or_else(|e| panic!("{label}: read {png_rel}: {e}"));
            assert_eq!(
                &png_bytes[..8],
                b"\x89PNG\r\n\x1a\n",
                "{label}: {png_rel} bad signature"
            );
            assert_eq!(
                u32::from_be_bytes([png_bytes[16], png_bytes[17], png_bytes[18], png_bytes[19]]),
                1200
            );
            assert_eq!(
                u32::from_be_bytes([png_bytes[20], png_bytes[21], png_bytes[22], png_bytes[23]]),
                630
            );
            assert!(
                png_bytes.len() < 65_536,
                "{label}: {png_rel} exceeds 64 KiB"
            );

            let rel = format!("contain/{}/index.html", sc.slug);
            let html = fs::read_to_string(out.join(&rel))
                .unwrap_or_else(|e| panic!("{label}: read {rel}: {e}"));
            assert!(
                html.contains(&format!("contain/og-{}.png?v=", sc.slug)),
                "{label}: {rel} missing Register A og:image"
            );
            assert!(
                html.contains(&format!("download=\"sharbh-contain-{}.png\"", sc.slug)),
                "{label}: {rel} missing PNG download link"
            );
            assert!(
                html.contains("srx demo --keep-evidence ./proof"),
                "{label}: {rel} missing srx demo command"
            );
            assert!(
                html.contains(&sc.replay_cmd),
                "{label}: {rel} missing canonical replay command"
            );
            assert!(
                html.contains(&sc.og_title),
                "{label}: {rel} missing og_title"
            );
            assert!(
                html.contains(&sc.primary_rule_id),
                "{label}: {rel} missing primary_rule_id"
            );
            assert!(
                html.contains("Simulated Build-Time Cedar Policy Trace"),
                "{label}: {rel} missing P-06 disclaimer"
            );
            assert!(!html.contains("style=\""), "{label}: inline style in {rel}");
            assert!(
                srx_site::verify::verify_tier1_no_executable_scripts(
                    std::path::Path::new(&rel),
                    &html
                )
                .is_ok(),
                "{label}: forbidden script tag found in {rel}"
            );
            let start = html
                .find("<title>")
                .unwrap_or_else(|| panic!("{label}: {rel} missing <title>"))
                + 7;
            let end = html[start..]
                .find("</title>")
                .unwrap_or_else(|| panic!("{label}: {rel} missing </title>"))
                + start;
            assert!(
                titles.insert(html[start..end].to_owned()),
                "{label}: duplicate <title> on {rel}"
            );
        }

        if target == SiteTarget::Website {
            let home = fs::read_to_string(out.join("index.html"))
                .unwrap_or_else(|e| panic!("read website index.html: {e}"));
            assert!(
                home.contains("social-preview.png?v="),
                "website / must keep default social-preview.png"
            );
            assert!(
                home.contains("href=\"/contain/\">Attack vs. Contain</a>"),
                "website / closing CTA band must expose Attack vs. Contain CTA linking to /contain/"
            );
        }
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn layer_a_morph_slider_renders_zero_js_on_website_and_gh_pages() {
    use srx_site::verify::verify_site;
    let root = repo_root();
    let web_out = temp_dir("morph-slider-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_report = verify_site(
        &root,
        &web_out,
        SiteTarget::Website,
        BuildMode::Slim,
        "/",
        false,
    )
    .unwrap_or_else(|e| panic!("website verify_site failed: {e}"));
    assert_eq!(web_report.non_arcade_js_file_count, 0);
    assert_eq!(web_report.non_arcade_wasm_file_count, 0);
    let web_home =
        fs::read_to_string(web_out.join("index.html")).unwrap_or_else(|e| panic!("read home: {e}"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read docs: {e}"));
    assert!(!web_out.join("assets/prefs.js").exists());
    for html in [&web_home, &web_docs] {
        assert!(html.contains("id=\"appearance-popover\""));
        assert!(html.contains("id=\"morph-f5\""));
        assert!(html.contains("id=\"morph-auto\" checked"));
        assert!(!html.contains("themes."));
        assert!(!html.contains("assets/prefs.js"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("index.html"),
                html
            )
            .is_ok()
        );
    }
    let web_css = fs::read_to_string(hashed_css_path(&web_out, "site"))
        .unwrap_or_else(|e| panic!("read site.css: {e}"));
    for band in 1..=6 {
        assert!(
            web_home.contains(&format!("data-band=\"{band}\"")),
            "website index.html missing home-band data-band=\"{band}\""
        );
    }
    let main_start = web_home.find("<main").unwrap_or(0);
    let main_end = web_home[main_start..]
        .find("</main>")
        .unwrap_or(web_home.len() - main_start);
    let main_slice = &web_home[main_start..main_start + main_end];
    assert_eq!(
        main_slice.matches("class=\"home-band\"").count()
            + main_slice.matches("class=\"home-band ").count(),
        6,
        "website index.html must contain exactly 6 top-level home-band <section> elements"
    );
    assert!(!web_css.contains("Sharbh Mono Nerd Font"));
    assert!(!web_css.contains("backdrop-filter"));
    assert!(!web_css.contains("foundry-hero.jpg"));
    assert!(!web_home.contains("role=\"radiogroup\""));
    let web_showcase = fs::read_to_string(web_out.join("showcase/index.html"))
        .unwrap_or_else(|e| panic!("read web showcase: {e}"));
    for needle in [
        "Three-Zone Optical Graph",
        "540 Hz",
        "zone-0-demo",
        "morph-auto-row",
        "F5 Optical",
        "role=\"group\"",
    ] {
        assert!(web_showcase.contains(needle), "missing {needle}");
    }
    assert!(!web_showcase.contains("role=\"radiogroup\""));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("showcase/index.html"),
            &web_showcase
        )
        .is_ok()
    );
    let _ = fs::remove_dir_all(&web_out);

    let gh_out = temp_dir("morph-slider-gh");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_report = verify_site(
        &root,
        &gh_out,
        SiteTarget::GhPages,
        BuildMode::Slim,
        "/sharbh",
        false,
    )
    .unwrap_or_else(|e| panic!("gh-pages verify_site failed: {e}"));
    assert_eq!(gh_report.non_arcade_js_file_count, 0);
    assert_eq!(gh_report.non_arcade_wasm_file_count, 0);
    let gh_home = fs::read_to_string(gh_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read gh home: {e}"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh docs: {e}"));
    assert!(!gh_out.join("assets/prefs.js").exists());
    for html in [&gh_home, &gh_docs] {
        assert!(html.contains("id=\"appearance-popover\""));
        assert!(html.contains("id=\"morph-f5\""));
        assert!(html.contains("id=\"morph-auto\" checked"));
        assert!(!html.contains("themes."));
        assert!(!html.contains("assets/prefs.js"));
        assert!(html.contains("script-src 'none'"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("index.html"),
                html
            )
            .is_ok()
        );
    }
    let gh_showcase = fs::read_to_string(gh_out.join("showcase/index.html"))
        .unwrap_or_else(|e| panic!("read gh showcase: {e}"));
    for needle in [
        "Three-Zone Optical Graph",
        "540 Hz",
        "zone-0-demo",
        "morph-auto-row",
        "F5 Optical",
    ] {
        assert!(gh_showcase.contains(needle), "missing {needle}");
    }
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("showcase/index.html"),
            &gh_showcase
        )
        .is_ok()
    );
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn dual_targets_emit_brand_guide_and_dedicated_foundational_eyebrows() {
    let root = repo_root();
    let expected_eyebrows = [
        "Guide &middot; Brand Spec",
        "Guide &middot; Concept Brief",
        "Guide &middot; Master Architecture",
        "Guide &middot; Release Roadmap",
        "Guide &middot; Workspace Rules",
    ];

    let gh_out = temp_dir("brand-eyebrows-gh");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_brand = fs::read_to_string(gh_out.join("guides/brand/index.html"))
        .unwrap_or_else(|e| panic!("read guides/brand/index.html failed: {e}"));
    assert!(gh_brand.contains("<article class=\"doc-article\">"));
    assert!(gh_brand.contains("Sharbh Dedicated Design System"));
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    for eyebrow in expected_eyebrows {
        assert!(gh_docs.contains(eyebrow), "gh docs missing '{eyebrow}'");
    }
    assert!(
        !gh_docs.contains("<div class=\"eyebrow\">Guide</div>"),
        "gh docs still contains bare Guide eyebrow"
    );
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("brand-eyebrows-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_brand = fs::read_to_string(web_out.join("docs/guides/brand/index.html"))
        .unwrap_or_else(|e| panic!("read docs/guides/brand/index.html failed: {e}"));
    assert!(web_brand.contains("<article class=\"doc-article\">"));
    assert!(web_brand.contains("Sharbh Dedicated Design System"));
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    for eyebrow in expected_eyebrows {
        assert!(web_docs.contains(eyebrow), "web docs missing '{eyebrow}'");
    }
    assert!(
        !web_docs.contains("<div class=\"eyebrow\">Guide</div>"),
        "web docs still contains bare Guide eyebrow"
    );
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn website_emits_orca_and_vscode_migration_guides_with_links_and_llms_txt() {
    let root = repo_root();
    let out = temp_dir("migrate-orca-vscode");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));

    for (rel, expected_heading) in [
        ("migrate/orca/index.html", "Migrate from ORCA"),
        (
            "migrate/vscode/index.html",
            "Migrate from VS Code &amp; RSCode",
        ),
    ] {
        let html =
            fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("read {rel} failed: {e}"));
        assert!(
            html.contains(expected_heading),
            "{rel} missing heading '{expected_heading}'"
        );
        assert!(html.contains("<table"), "{rel} missing comparison table");
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "{rel} must contain zero executable scripts"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "{rel} must contain zero inline styles"
        );
    }

    for rel in ["workflows/index.html", "surfaces/index.html", "llms.txt"] {
        let text =
            fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("read {rel} failed: {e}"));
        assert!(
            text.contains("/migrate/orca/"),
            "{rel} missing /migrate/orca/ link"
        );
        assert!(
            text.contains("/migrate/vscode/"),
            "{rel} missing /migrate/vscode/ link"
        );
    }

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn angel_investor_funnel_cross_links_on_website_and_docs() {
    use srx_site::verify::verify_site;
    let root = repo_root();

    let web_out = temp_dir("funnel-links-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build_site failed: {e}"));
    let web_report = verify_site(
        &root,
        &web_out,
        SiteTarget::Website,
        BuildMode::Slim,
        "/",
        false,
    )
    .unwrap_or_else(|e| panic!("website verify_site failed: {e}"));
    assert_eq!(web_report.broken_link_count, 0);

    assert!(!web_out.join("investors/index.html").exists());
    let web_redirects = fs::read_to_string(web_out.join("_redirects"))
        .unwrap_or_else(|e| panic!("read _redirects: {e}"));
    assert!(web_redirects.contains("/investors https://tantrh.com/investors/ 301"));
    assert!(web_redirects.contains("/investors/* https://tantrh.com/investors/ 301"));
    let web_index = fs::read_to_string(web_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read index.html: {e}"));
    assert!(web_index.contains(
        "href=\"https://tantrh.com/investors/\" rel=\"noopener noreferrer\" target=\"_blank\""
    ));
    assert!(!web_index.contains("href=\"/investors/\""));
    assert!(web_index.contains("<meta name=\"color-scheme\" content=\"light dark\">"));
    assert!(web_index.contains("id=\"appearance-popover\""));
    assert!(web_index.contains("class=\"mode-switch\""));
    assert!(web_index.contains(
        "<a class=\"nav-icon-btn\" href=\"https://github.com/Tantrh/sharbh\" target=\"_blank\" rel=\"noopener noreferrer\" title=\"GitHub\" aria-label=\"GitHub Repository (opens in a new tab)\">"
    ));

    let benchmarks = fs::read_to_string(web_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read benchmarks/index.html: {e}"));
    for expected in [
        "href=\"/contain/\"",
        "href=\"/docs/guides/diligence/\"",
        "href=\"/docs/guides/pilot/\"",
        "href=\"/docs/guides/faq/\"",
    ] {
        assert!(
            benchmarks.contains(expected),
            "benchmarks/index.html missing {expected}"
        );
    }
    assert!(
        benchmarks.contains("srx scan --path ."),
        "benchmarks/index.html missing srx scan --path ."
    );
    assert!(
        benchmarks.contains("srx init --dry-run"),
        "benchmarks/index.html missing srx init --dry-run"
    );
    assert!(
        benchmarks.contains("srx wrap --dry-run -- claude"),
        "benchmarks/index.html missing srx wrap --dry-run -- claude"
    );

    let contain = fs::read_to_string(web_out.join("contain/index.html"))
        .unwrap_or_else(|e| panic!("read contain/index.html: {e}"));
    for expected in [
        "href=\"/docs/guides/diligence/\"",
        "href=\"/docs/guides/proof/\"",
        "href=\"/docs/guides/pilot/\"",
    ] {
        assert!(
            contain.contains(expected),
            "contain/index.html missing {expected}"
        );
    }
    assert!(
        contain.contains("srx scan --path ."),
        "contain/index.html missing srx scan --path ."
    );
    assert!(
        contain.contains("srx init --dry-run"),
        "contain/index.html missing srx init --dry-run"
    );
    assert!(
        contain.contains("srx wrap --dry-run -- claude"),
        "contain/index.html missing srx wrap --dry-run -- claude"
    );

    let diligence = fs::read_to_string(web_out.join("docs/guides/diligence/index.html"))
        .unwrap_or_else(|e| panic!("read docs/guides/diligence/index.html: {e}"));
    assert!(
        diligence.contains("https://sharbh.dev/contain/"),
        "docs/guides/diligence/index.html missing https://sharbh.dev/contain/"
    );
    assert!(
        diligence.contains("srx scan --path ."),
        "docs/guides/diligence/index.html missing srx scan --path ."
    );
    assert!(
        diligence.contains("srx init --dry-run"),
        "docs/guides/diligence/index.html missing srx init --dry-run"
    );
    assert!(
        diligence.contains("srx wrap --dry-run -- claude"),
        "docs/guides/diligence/index.html missing srx wrap --dry-run -- claude"
    );
    let _ = fs::remove_dir_all(&web_out);

    let receipt_dir = temp_dir("funnel-links-receipt");
    fs::create_dir_all(&receipt_dir).unwrap_or_else(|e| panic!("create receipt_dir: {e}"));
    let receipt_path = receipt_dir.join("bench-hooks.json");
    fs::write(
        &receipt_path,
        r#"{"schema":"sharbh.bench-hooks/v1","bucket":"Deterministic","hello_tax_tokens":1840,"hello_tax_limit":2500,"cold_start_ms":87,"verify_self_test":"pass","interop_runners":{"ademark":"detected","ade_bench":"not_installed_interop","adebench":"not_installed_interop"},"passed":true}"#,
    )
    .unwrap_or_else(|e| panic!("write bench receipt: {e}"));
    let web_receipt_out = temp_dir("funnel-links-web-receipt");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_receipt_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: Some(receipt_path),
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website receipt build_site failed: {e}"));
    let benchmarks_measured = fs::read_to_string(web_receipt_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read measured benchmarks/index.html: {e}"));
    for expected in [
        "href=\"/contain/\"",
        "href=\"/docs/guides/diligence/\"",
        "href=\"/docs/guides/pilot/\"",
        "href=\"/docs/guides/faq/\"",
    ] {
        assert!(
            benchmarks_measured.contains(expected),
            "measured benchmarks/index.html missing {expected}"
        );
    }
    assert!(
        benchmarks_measured.contains("srx scan --path ."),
        "measured benchmarks/index.html missing srx scan --path ."
    );
    assert!(
        benchmarks_measured.contains("srx init --dry-run"),
        "measured benchmarks/index.html missing srx init --dry-run"
    );
    assert!(
        benchmarks_measured.contains("srx wrap --dry-run -- claude"),
        "measured benchmarks/index.html missing srx wrap --dry-run -- claude"
    );
    let _ = fs::remove_dir_all(&web_receipt_out);
    let _ = fs::remove_dir_all(&receipt_dir);

    let gh_out = temp_dir("funnel-links-gh");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build_site failed: {e}"));
    let gh_report = verify_site(
        &root,
        &gh_out,
        SiteTarget::GhPages,
        BuildMode::Slim,
        "/sharbh",
        false,
    )
    .unwrap_or_else(|e| panic!("gh-pages verify_site failed: {e}"));
    assert_eq!(gh_report.broken_link_count, 0);
    let gh_contain = fs::read_to_string(gh_out.join("contain/index.html"))
        .unwrap_or_else(|e| panic!("read gh contain/index.html: {e}"));
    for expected in [
        "href=\"/sharbh/guides/diligence/\"",
        "href=\"/sharbh/guides/pilot/\"",
    ] {
        assert!(
            gh_contain.contains(expected),
            "gh contain/index.html missing {expected}"
        );
    }
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn contain_replay_opt_in_csp_sri_and_zero_js_isolation() {
    let root = repo_root();

    // 1. Default website build emits zero replay assets or JS.
    let def_out = temp_dir("replay-default");
    let def_m = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: def_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("default website build failed: {e}"));
    assert_eq!(def_m.js_file_count, 0);
    assert!(!def_out.join("contain/replay/index.html").exists());
    assert!(!def_out.join("assets/replay/verify.js").exists());
    let def_headers = fs::read_to_string(def_out.join("_headers"))
        .unwrap_or_else(|e| panic!("read _headers: {e}"));
    assert!(!def_headers.contains("/contain/replay/*"));
    let def_home = fs::read_to_string(def_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read default index.html: {e}"));
    assert!(def_home.contains("/contain/"));
    assert!(!def_home.contains("/contain/replay/"));
    let _ = fs::remove_dir_all(&def_out);

    // 2. gh-pages ignores enable_replay and stays strictly 0 B JS / 0 B WASM.
    let gh_out = temp_dir("replay-gh");
    let gh_m = srx_site::build_site_with_replay(
        &BuildOptions {
            target: SiteTarget::GhPages,
            repo: root.clone(),
            out: gh_out.clone(),
            origin: "https://tantrh.github.io".to_owned(),
            base_path: "/sharbh/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        },
        true,
    )
    .unwrap_or_else(|e| panic!("gh-pages replay build failed: {e}"));
    assert_eq!(gh_m.js_file_count, 0);
    assert_eq!(gh_m.wasm_file_count, 0);
    assert!(!gh_out.join("contain/replay/index.html").exists());
    assert!(!gh_out.join("assets/replay/verify.js").exists());
    let _ = fs::remove_dir_all(&gh_out);

    // 3. Opt-in website build emits isolated /contain/replay/ with SRI + connect-src 'none'.
    let rep_out = temp_dir("replay-on");
    let rep_m = srx_site::build_site_with_replay(
        &BuildOptions {
            target: SiteTarget::Website,
            repo: root.clone(),
            out: rep_out.clone(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: "/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        },
        true,
    )
    .unwrap_or_else(|e| panic!("opt-in replay build failed: {e}"));
    assert_eq!(rep_m.js_file_count, 1);
    assert_eq!(rep_m.wasm_file_count, 0);
    let js_bytes = fs::read(rep_out.join("assets/replay/verify.js"))
        .unwrap_or_else(|e| panic!("read verify.js: {e}"));
    let js_gz = srx_site::verify::deterministic_gzip_len(&js_bytes)
        .unwrap_or_else(|e| panic!("gzip verify.js: {e}"));
    assert!(js_gz <= srx_site::verify::REPLAY_JS_GZIP_HARD_CAP);

    let replay_html = fs::read_to_string(rep_out.join("contain/replay/index.html"))
        .unwrap_or_else(|e| panic!("read replay html: {e}"));
    assert!(replay_html.contains("type=\"module\""));
    assert!(replay_html.contains("integrity=\"sha256-"));
    assert!(replay_html.contains("crossorigin=\"anonymous\""));
    assert!(replay_html.contains("UNVERIFIED SHARED SUMMARY"));
    assert!(replay_html.contains("id=\"replay-sample-json\" hidden"));
    assert!(replay_html.contains("Load Sample Signed Bundle"));
    assert!(replay_html.contains("Tamper 1 Byte"));
    for cid in [
        "replay-card-a1a",
        "replay-card-a1b",
        "replay-card-a2",
        "replay-card-a3",
        "replay-card-a4",
        "replay-card-key",
        "replay-card-canary",
    ] {
        assert!(replay_html.contains(cid), "replay html missing {cid}");
    }

    let headers = fs::read_to_string(rep_out.join("_headers"))
        .unwrap_or_else(|e| panic!("read replay _headers: {e}"));
    assert!(headers.contains("/contain/replay/*"));
    assert!(headers.contains("connect-src 'none'"));
    assert!(!headers.contains("'wasm-unsafe-eval'"));
    let rep_home = fs::read_to_string(rep_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read replay index.html: {e}"));
    assert!(rep_home.contains("/contain/"));
    assert!(rep_home.contains("/contain/replay/"));

    // All Phase 1 and Phase 3 /contain/* routes remain 0 B JS.
    for rel in [
        "contain/index.html",
        "contain/exfil/index.html",
        "contain/shell/index.html",
        "contain/poison/index.html",
        "contain/force-push/index.html",
        "contain/mcp-rugpull/index.html",
        "contain/voice-spoof/index.html",
        "contain/plan-escape/index.html",
        "contain/airgap-breakout/index.html",
    ] {
        let html =
            fs::read_to_string(rep_out.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "{rel} must contain zero executable scripts"
        );
    }
    let _ = fs::remove_dir_all(&rep_out);
}

#[test]
fn standardized_nx_components_render_zero_js_on_both_targets() {
    let root = repo_root();
    for (target, base_path, origin, name) in [
        (SiteTarget::Website, "/", "https://sharbh.dev", "nx-web"),
        (
            SiteTarget::GhPages,
            "/sharbh/",
            "https://tantrh.github.io",
            "nx-gh",
        ),
    ] {
        let out = temp_dir(name);
        build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("{name} build failed: {e}"));
        let home = fs::read_to_string(out.join("index.html"))
            .unwrap_or_else(|e| panic!("read {name} index: {e}"));
        let css = fs::read_to_string(hashed_css_path(&out, "site"))
            .unwrap_or_else(|e| panic!("read {name} site.css: {e}"));
        let nx_path = hashed_css_path(&out, "nx");
        let nx_name = nx_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_else(|| panic!("missing {name} nx filename"));
        let nx_css =
            fs::read_to_string(&nx_path).unwrap_or_else(|e| panic!("read {name} nx.css: {e}"));
        assert_eq!(nx_css, srx_site::theme::NX_CSS);
        assert_eq!(
            srx_research::sha256::sha256_hex(nx_css.as_bytes()),
            srx_site::verify::EXPECTED_NX_CSS_SHA256
        );
        let prefix = if name == "nx-gh" { "/sharbh" } else { "" };
        let site_name = hashed_css_path(&out, "site")
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_else(|| panic!("missing {name} site filename"))
            .to_owned();
        let site_tag = format!("<link rel=\"stylesheet\" href=\"{prefix}/assets/{site_name}\">");
        let nx_tag = format!("<link rel=\"stylesheet\" href=\"{prefix}/assets/{nx_name}\">");
        assert!(
            home.contains(&format!("{site_tag}\n{nx_tag}")),
            "{name} index.html must link nx.<sha12>.css immediately after site.<sha12>.css"
        );
        for banned in ["nx-stepper", "nx-compare", "nx-gauges"] {
            assert!(
                !home.contains(banned),
                "{name} homepage must not contain {banned}"
            );
        }
        assert!(
            css.contains("--nx-accent"),
            "{name} site.css missing --nx-accent"
        );
        assert!(
            !css.contains("nx-step-enter"),
            "{name} site.css must not inline nx-step-enter"
        );
        assert!(
            nx_css.contains("--nx-accent"),
            "{name} nx.css missing --nx-accent"
        );
        assert!(
            !nx_css.contains("nx-step-enter"),
            "{name} nx.css v2 must not inline interactive nx-step-enter"
        );
        assert!(
            srx_site::theme::INTERACTIVE_CSS.contains("nx-step-enter"),
            "{name} interactive.css missing nx-step-enter"
        );
        assert!(
            !home.contains("assets/interactive."),
            "{name} homepage must not link route-scoped interactive.css"
        );
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("index.html"),
                &home
            )
            .is_ok()
        );
        assert!(home.contains("type=\"application/ld+json\""));
        assert!(!home.contains("style=\""));
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn dual_targets_emit_all_specs_adrs_features_and_principles() {
    let root = repo_root();
    let collect_slugs =
        |dir: &str, only_numbered_adr: bool, skip_extra: Option<&str>| -> Vec<String> {
            let mut slugs = Vec::new();
            let entries =
                fs::read_dir(root.join(dir)).unwrap_or_else(|e| panic!("read {dir}/ failed: {e}"));
            for entry in entries {
                let entry = entry.unwrap_or_else(|e| panic!("dir entry error: {e}"));
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) != Some("md") {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if name == "README.md" {
                    continue;
                }
                if only_numbered_adr && !name.starts_with('0') {
                    continue;
                }
                if skip_extra == Some(name) {
                    continue;
                }
                slugs.push(name.trim_end_matches(".md").to_owned());
            }
            slugs.sort();
            slugs
        };

    let specs = collect_slugs("specs", false, None);
    let adrs = collect_slugs("adr", true, None);
    let features = collect_slugs("features", false, Some("unified.md"));
    let principles = collect_slugs("principles", false, None);
    let research = collect_slugs("research", false, Some("protocol.md"));

    assert!(!specs.is_empty());
    assert!(!adrs.is_empty());
    assert!(!features.is_empty());
    assert_eq!(principles.len(), 15);
    assert_eq!(research.len(), 12);

    for (target, origin, base_path, out_name) in [
        (
            SiteTarget::GhPages,
            "https://tantrh.github.io",
            "/sharbh/",
            "corpus-gh",
        ),
        (SiteTarget::Website, "https://sharbh.dev", "/", "corpus-web"),
    ] {
        let out = temp_dir(out_name);
        build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("{out_name} build_site failed: {e}"));

        let doc_prefix = match target {
            SiteTarget::GhPages => "",
            SiteTarget::Website => "docs/",
        };
        let href_prefix = match target {
            SiteTarget::GhPages => "/sharbh/",
            SiteTarget::Website => "/docs/",
        };
        let docs_hub = fs::read_to_string(out.join("docs/index.html"))
            .unwrap_or_else(|e| panic!("read {out_name} docs/index.html failed: {e}"));
        let llms_txt = fs::read_to_string(out.join("llms.txt"))
            .unwrap_or_else(|e| panic!("read {out_name} llms.txt failed: {e}"));
        let search_rel = match target {
            SiteTarget::GhPages => "search/index.html",
            SiteTarget::Website => "docs/search/index.html",
        };
        let search_html = fs::read_to_string(out.join(search_rel))
            .unwrap_or_else(|e| panic!("read {out_name} {search_rel} failed: {e}"));
        assert!(
            search_html.contains(">Principle</span>"),
            "{out_name} search directory missing Principle rows"
        );

        let features_html = fs::read_to_string(out.join("features/index.html"))
            .unwrap_or_else(|e| panic!("read {out_name} features/index.html failed: {e}"));
        let feat_css_href = features_html
            .lines()
            .find(|line| {
                line.contains("<link rel=\"stylesheet\"") && line.contains("/assets/features.")
            })
            .and_then(|line| line.split("href=\"").nth(1))
            .and_then(|rest| rest.split('"').next())
            .unwrap_or_else(|| {
                panic!("{out_name} features/index.html missing hashed /assets/features. stylesheet link")
            });
        let feat_css_name = feat_css_href.rsplit('/').next().unwrap_or(feat_css_href);
        let feat_css = fs::read_to_string(out.join("assets").join(feat_css_name))
            .unwrap_or_else(|e| panic!("read {out_name} assets/{feat_css_name} failed: {e}"));
        assert!(
            feat_css.contains(".feat-item") && feat_css.contains("--srx-panel"),
            "{out_name} assets/{feat_css_name} missing .feat-item or --srx-panel token"
        );

        for (section, slugs) in [
            ("specs", &specs),
            ("adr", &adrs),
            ("features", &features),
            ("principles", &principles),
            ("research", &research),
        ] {
            let index_path = out.join(format!("{doc_prefix}{section}/index.html"));
            let index_html = fs::read_to_string(&index_path)
                .unwrap_or_else(|e| panic!("read {} failed: {e}", index_path.display()));
            for slug in slugs {
                let (page_rel, expected_href) =
                    if target == SiteTarget::Website && section == "features" && slug == "matrix" {
                        ("matrix/index.html".to_owned(), "/matrix/".to_owned())
                    } else {
                        (
                            format!("{doc_prefix}{section}/{slug}/index.html"),
                            format!("{href_prefix}{section}/{slug}/"),
                        )
                    };
                let page_html = fs::read_to_string(out.join(&page_rel))
                    .unwrap_or_else(|e| panic!("read {out_name} {page_rel} failed: {e}"));
                assert!(
                    page_html.contains("<article class=\"doc-article"),
                    "{out_name} {page_rel} missing doc-article"
                );
                assert!(
                    index_html.contains(&expected_href),
                    "{out_name} {section}/index.html missing '{expected_href}'"
                );
                assert!(
                    docs_hub.contains(&expected_href),
                    "{out_name} docs/index.html missing '{expected_href}'"
                );
                if section == "principles" {
                    assert!(
                        llms_txt.contains(&expected_href),
                        "{out_name} llms.txt missing '{expected_href}'"
                    );
                    assert!(
                        search_html.contains(&expected_href),
                        "{out_name} {search_rel} missing '{expected_href}'"
                    );
                }
            }
        }
        let voice_kit_rel = format!("{doc_prefix}guides/voice-kit/index.html");
        let voice_kit_html = fs::read_to_string(out.join(&voice_kit_rel))
            .unwrap_or_else(|e| panic!("read {out_name} {voice_kit_rel} failed: {e}"));
        assert!(
            voice_kit_html.contains("<article class=\"doc-article"),
            "{out_name} {voice_kit_rel} missing doc-article"
        );
        assert!(
            docs_hub.contains("Guide &middot; Verbal Identity Kit"),
            "{out_name} docs/index.html missing Verbal Identity Kit eyebrow"
        );
        if target == SiteTarget::Website {
            let brand_html = fs::read_to_string(out.join("brand/index.html"))
                .unwrap_or_else(|e| panic!("read {out_name} brand/index.html failed: {e}"));
            assert!(
                brand_html.contains("/docs/guides/voice-kit/"),
                "{out_name} brand/index.html missing /docs/guides/voice-kit/"
            );
        }
        for (slug, eyebrow) in [
            ("identity", "Guide &middot; Identity &amp; Sync"),
            ("fix", "Guide &middot; Fix Pipeline"),
        ] {
            let rel = format!("{doc_prefix}guides/{slug}/index.html");
            let html = fs::read_to_string(out.join(&rel))
                .unwrap_or_else(|e| panic!("read {out_name} {rel} failed: {e}"));
            assert!(
                html.contains("<article class=\"doc-article"),
                "{out_name} {rel} missing doc-article"
            );
            assert!(
                docs_hub.contains(eyebrow),
                "{out_name} docs/index.html missing '{eyebrow}'"
            );
        }
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn ide_parity_page_builds_cleanly_for_both_targets() {
    let root = repo_root();
    for (target, origin, base_path) in [
        (SiteTarget::Website, "https://sharbh.dev", "/"),
        (SiteTarget::GhPages, "https://tantrh.github.io", "/sharbh"),
    ] {
        let out = temp_dir(match target {
            SiteTarget::Website => "ide-web",
            SiteTarget::GhPages => "ide-gh",
        });
        build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("build {target:?} failed: {e}"));
        let html = fs::read_to_string(out.join("ide/index.html"))
            .unwrap_or_else(|e| panic!("read ide/index.html: {e}"));
        assert!(html.contains("Native IDE &amp; RSCode Parity"));
        assert!(html.contains("Minimal Resting Canvas &amp; Seven Internal Tools"));
        assert!(html.contains("Workspace Morph"));
        assert!(html.contains("NormalizedTileGrid"));
        for tool in [
            "Open File",
            "Review",
            "Terminal",
            "Browser",
            "Media",
            "Plugins",
            "Background Tasks",
        ] {
            assert!(html.contains(tool), "ide/index.html missing tool {tool}");
        }
        assert!(html.contains("Unmeasured (Pre-Receipt)"));
        assert!(html.contains("srx ide import-vscode"));
        assert!(html.contains("ver_surf_68_rscode_complete_parity_gate"));
        assert!(html.contains("ver_surf_79_wave3_minimal_shell_and_tool_contract"));
        assert!(
            html.contains(
                "stage6_minimal_shell_browser_policy_web_drawer_and_mobile_telemetry_gate"
            )
        );
        assert!(html.contains("/schema/ide.json"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("ide/index.html"),
                &html
            )
            .is_ok()
        );

        let schema = fs::read_to_string(out.join("schema/ide.json"))
            .unwrap_or_else(|e| panic!("read schema/ide.json on {target:?}: {e}"));
        assert!(schema.contains("https://json-schema.org/draft/2020-12/schema"));
        assert!(schema.contains("\"additionalProperties\": false"));
        assert_eq!(
            schema.matches('{').count(),
            schema.matches('}').count(),
            "unbalanced braces in schema/ide.json"
        );
        for key in [
            "editor.minimap.enabled",
            "breadcrumbs.enabled",
            "editor.stickyScroll.enabled",
            "editor.wordWrap",
            "editor.tabSize",
            "workbench.zenMode",
            "workbench.centeredLayout",
            "workbench.bottomDrawerTab",
            "security.workspace.trust.enabled",
            "tasks.autoRunDenied",
            "i18n.locale",
            "profile.active",
        ] {
            assert!(
                schema.contains(&format!("\"{key}\"")),
                "schema/ide.json missing property {key} on {target:?}"
            );
        }

        if target == SiteTarget::Website {
            let redirects = fs::read_to_string(out.join("_redirects"))
                .unwrap_or_else(|e| panic!("read _redirects: {e}"));
            assert!(redirects.contains("/rscode/ /ide/ 301"));

            let config_html = fs::read_to_string(out.join("config/index.html"))
                .unwrap_or_else(|e| panic!("read config/index.html: {e}"));
            assert!(config_html.contains("/schema/ide.json"));
            assert!(config_html.contains("/ide/"));
            for sub in [
                "srx ide status",
                "srx ide import-vscode",
                "srx ide tasks list|plan",
                "srx ide settings",
                "srx ide keybindings",
                "srx ide profiles",
                "srx ide trust",
                "srx ide i18n",
            ] {
                assert!(
                    config_html.contains(sub),
                    "config/index.html missing '{sub}'"
                );
            }
            for rel in ["surfaces/index.html", "workflows/index.html"] {
                let page =
                    fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
                assert!(page.contains("/ide/"), "{rel} missing /ide/ cross-link");
            }
        }
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn antigravity_parity_pages_and_schemas_build_zero_js() {
    let root = repo_root();
    for target in [SiteTarget::Website, SiteTarget::GhPages] {
        let base_path = match target {
            SiteTarget::Website => "/",
            SiteTarget::GhPages => "/sharbh/",
        };
        let out = temp_dir(&format!("ag-site-{target:?}"));
        let manifest = build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("build {target:?} failed: {e}"));
        assert_eq!(manifest.js_file_count, 0);
        assert_eq!(manifest.broken_link_count, 0);

        if target == SiteTarget::Website {
            for rel in [
                "antigravity/index.html",
                "migrate/antigravity/index.html",
                "customizations/index.html",
                "schema/antigravity-settings.json",
                "schema/customizations.json",
                "schema/hooks.json",
            ] {
                let p = out.join(rel);
                assert!(p.is_file(), "missing {rel} on {target:?}");
            }
            let llms = fs::read_to_string(out.join("llms.txt"))
                .unwrap_or_else(|e| panic!("read llms.txt: {e}"));
            assert!(llms.contains("/antigravity/"));
            assert!(llms.contains("/migrate/antigravity/"));
            assert!(llms.contains("/customizations/"));
            for hub in ["docs/index.html", "surfaces/index.html"] {
                let html =
                    fs::read_to_string(out.join(hub)).unwrap_or_else(|e| panic!("read {hub}: {e}"));
                assert!(
                    html.contains("/antigravity/"),
                    "{hub} missing /antigravity/"
                );
                assert!(
                    html.contains("/migrate/antigravity/"),
                    "{hub} missing /migrate/antigravity/"
                );
                assert!(
                    html.contains("/customizations/"),
                    "{hub} missing /customizations/"
                );
            }
            let ag_html = fs::read_to_string(out.join("antigravity/index.html"))
                .unwrap_or_else(|e| panic!("read antigravity/index.html: {e}"));
            assert!(ag_html.contains("schedule/toggle"));
            assert!(ag_html.contains("browser/logs"));
            assert!(ag_html.contains("browser/resize"));
            assert!(ag_html.contains("design/sourcemap"));
            assert!(ag_html.contains("media/stat"));
            assert!(ag_html.contains("media/preview"));
            assert!(ag_html.contains("37 Methods"));
            assert!(ag_html.contains("hayro"));
            assert!(ag_html.contains("srx media preview"));
            assert!(ag_html.contains("srx import-antigravity"));
            assert!(ag_html.contains("srx-webview") && ag_html.contains("v0.2.0"));
            let migrate_ag_html = fs::read_to_string(out.join("migrate/antigravity/index.html"))
                .unwrap_or_else(|e| panic!("read migrate/antigravity/index.html: {e}"));
            assert!(migrate_ag_html.contains("srx-webview") && migrate_ag_html.contains("v0.2.0"));
            let ide_html = fs::read_to_string(out.join("ide/index.html"))
                .unwrap_or_else(|e| panic!("read ide/index.html: {e}"));
            assert!(ide_html.contains("Cmd+Alt+M"));
            assert!(ide_html.contains("TerminalDock"));
            assert!(ide_html.contains("srx-webview") && ide_html.contains("v0.2.0"));
            assert!(!ide_html.contains("Cmd+Shift+M"));
            assert!(!ide_html.contains("6-tab bottom drawer"));
            let cust_html = fs::read_to_string(out.join("customizations/index.html"))
                .unwrap_or_else(|e| panic!("read customizations/index.html: {e}"));
            assert!(cust_html.contains("hooks.yaml"));
            assert!(cust_html.contains("mcp_config.json"));
        }
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn island_studio_airlock_pins_content_addressed_sri_and_blocks_tampering() {
    let root = repo_root();
    let stage = temp_dir("island-stage");
    fs::create_dir_all(&stage).unwrap_or_else(|e| panic!("mkdir stage: {e}"));
    let wasm_bytes = b"\0asm\x01\0\0\0";
    let boot_bytes = b"export const ok=1;\n";
    fs::write(stage.join("srx_island.wasm"), wasm_bytes)
        .unwrap_or_else(|e| panic!("write wasm: {e}"));
    fs::write(stage.join("boot.js"), boot_bytes).unwrap_or_else(|e| panic!("write boot: {e}"));

    let out = temp_dir("island-web");
    let manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: Some(stage.clone()),
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("island website build failed: {e}"));

    assert_eq!(manifest.non_arcade_js_file_count, 0);
    assert_eq!(manifest.non_arcade_wasm_file_count, 0);
    assert_eq!(manifest.js_file_count, 1);
    assert_eq!(manifest.wasm_file_count, 1);
    assert!(manifest.island_wasm_gzip_bytes.unwrap_or(0) > 0);
    assert!(manifest.island_boot_js_gzip_bytes.unwrap_or(0) > 0);

    let wasm_h = srx_site::theme::sha256_hex12(wasm_bytes);
    let boot_h = srx_site::theme::sha256_hex12(boot_bytes);
    let wasm_rel = format!("assets/islands/{wasm_h}-srx_island.wasm");
    let boot_rel = format!("assets/islands/{boot_h}-srx_island.js");
    assert!(out.join(&wasm_rel).is_file());
    assert!(out.join(&boot_rel).is_file());

    let studio_html = fs::read_to_string(out.join("learn/studio/index.html"))
        .unwrap_or_else(|e| panic!("read studio html: {e}"));
    assert!(studio_html.contains("data-island=\"studio\""));
    assert!(studio_html.contains("integrity=\"sha256-"));
    assert!(studio_html.contains("data-wasm-integrity=\"sha256-"));
    assert!(studio_html.contains(&format!("/{wasm_rel}")));
    assert!(studio_html.contains(&format!("/{boot_rel}")));
    assert!(studio_html.contains("id=\"srx-preset\""));
    assert!(studio_html.contains("id=\"studio-out\""));
    assert!(studio_html.contains("id=\"studio-tab-1\""));
    assert!(studio_html.contains("id=\"studio-tab-2\""));
    assert!(studio_html.contains("id=\"studio-tab-3\""));
    assert!(studio_html.contains("id=\"srx-org-active\""));
    assert!(studio_html.contains("id=\"srx-org-autonomy\""));
    assert!(studio_html.contains("id=\"qr-svg\""));
    assert!(studio_html.contains("id=\"qr-path\""));
    assert!(studio_html.contains("class=\"srx-qr-plate\""));
    assert!(studio_html.contains("id=\"opt-encode\""));
    assert!(studio_html.contains("id=\"opt-send\""));
    assert!(studio_html.contains("id=\"opt-tamper\""));
    assert!(studio_html.contains("id=\"opt-decode\""));
    assert!(studio_html.contains("No Fake Browser LLM"));
    assert!(studio_html.contains("Case 1: Valid Tool Call Accepted"));
    assert!(studio_html.contains("Case 2: Malformed JSON Key Rejected at Byte 1"));
    assert!(studio_html.contains("Case 3: Unbounded Whitespace Capped at 20 Chars"));
    assert!(studio_html.contains("srx demo --lab grammar"));
    assert!(studio_html.contains("nx-stepper--4"));
    assert!(studio_html.contains("id=\"scrub\""));
    assert!(studio_html.contains("srx demo --lab scrub"));
    assert!(!studio_html.to_ascii_lowercase().contains("<noscript"));

    let headers =
        fs::read_to_string(out.join("_headers")).unwrap_or_else(|e| panic!("read _headers: {e}"));
    assert!(headers.contains("/learn/studio/*"));
    assert!(headers.contains("worker-src 'none'"));

    for zero_js_rel in ["index.html", "learn/play/index.html", "docs/index.html"] {
        let html = fs::read_to_string(out.join(zero_js_rel))
            .unwrap_or_else(|e| panic!("read {zero_js_rel}: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new(zero_js_rel),
                &html
            )
            .is_ok(),
            "{zero_js_rel} must stay strictly zero-JS"
        );
    }

    // GhPages ignores island_dir strictly.
    let gh_out = temp_dir("island-gh");
    let gh_manifest = build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: Some(stage.clone()),
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages should ignore island_dir: {e}"));
    assert_eq!(gh_manifest.js_file_count, 0);
    assert_eq!(gh_manifest.wasm_file_count, 0);
    assert!(gh_manifest.island_wasm_gzip_bytes.is_none());
    assert!(gh_manifest.island_boot_js_gzip_bytes.is_none());
    assert!(!gh_out.join("assets/islands").exists());
    for gh_rel in ["contain/index.html", "showcase/index.html"] {
        let gh_html = fs::read_to_string(gh_out.join(gh_rel))
            .unwrap_or_else(|e| panic!("read gh {gh_rel}: {e}"));
        assert!(
            !gh_html.contains("/learn/studio/"),
            "gh-pages {gh_rel} must not link /learn/studio/"
        );
    }

    // Negative: island_enabled = false rejects staged island assets.
    assert!(
        srx_site::verify::verify_site_full(
            &root,
            &out,
            SiteTarget::Website,
            BuildMode::Slim,
            "/",
            false,
            false,
            false,
        )
        .is_err()
    );

    // Negative: tampered WASM bytes break hash prefix & SRI verification.
    fs::write(out.join(&wasm_rel), b"\0asm\x01\0\0\x01")
        .unwrap_or_else(|e| panic!("tamper wasm: {e}"));
    assert!(
        srx_site::verify::verify_site_full(
            &root,
            &out,
            SiteTarget::Website,
            BuildMode::Slim,
            "/",
            false,
            false,
            true,
        )
        .is_err()
    );
    fs::write(out.join(&wasm_rel), wasm_bytes).unwrap_or_else(|e| panic!("restore wasm: {e}"));

    // Negative: tampered boot script breaks hash prefix & SRI verification.
    fs::write(out.join(&boot_rel), b"export const ok=2;\n")
        .unwrap_or_else(|e| panic!("tamper boot: {e}"));
    assert!(
        srx_site::verify::verify_site_full(
            &root,
            &out,
            SiteTarget::Website,
            BuildMode::Slim,
            "/",
            false,
            false,
            true,
        )
        .is_err()
    );
    fs::write(out.join(&boot_rel), boot_bytes).unwrap_or_else(|e| panic!("restore boot: {e}"));

    // Negative: extra JS file under assets/islands/ fails.
    fs::write(out.join("assets/islands/extra-srx_island.js"), b"x")
        .unwrap_or_else(|e| panic!("write extra: {e}"));
    assert!(
        srx_site::verify::verify_site_full(
            &root,
            &out,
            SiteTarget::Website,
            BuildMode::Slim,
            "/",
            false,
            false,
            true,
        )
        .is_err()
    );
    let _ = fs::remove_file(out.join("assets/islands/extra-srx_island.js"));

    // Negative: <noscript> inside /learn/studio/index.html fails.
    fs::write(
        out.join("learn/studio/index.html"),
        format!("{studio_html}<noscript>no</noscript>"),
    )
    .unwrap_or_else(|e| panic!("write noscript: {e}"));
    assert!(
        srx_site::verify::verify_site_full(
            &root,
            &out,
            SiteTarget::Website,
            BuildMode::Slim,
            "/",
            false,
            false,
            true,
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&stage);
    let _ = fs::remove_dir_all(&out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn wave3_webfonts_woff1_csp_and_live_specimen_verify_cleanly() {
    use srx_research::sha256::sha256_bytes;
    use std::fmt::Write as _;

    let fonts_dir = temp_dir("wave3-fonts-in");
    fs::create_dir_all(&fonts_dir).unwrap_or_else(|e| panic!("mkdir fonts_dir: {e}"));

    // Minimal valid SFNT fixture with compressible `name` table.
    let mut head = vec![0u8; 54];
    head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    let name = b"Sharbh clean-room Apache-2.0 webfont fixture data ".repeat(10);
    let head_off = 12 + 2 * 16;
    let name_off = head_off + 56;
    let mut ttf = Vec::new();
    ttf.extend_from_slice(&0x0001_0000u32.to_be_bytes());
    ttf.extend_from_slice(&2u16.to_be_bytes());
    ttf.extend_from_slice(&32u16.to_be_bytes());
    ttf.extend_from_slice(&1u16.to_be_bytes());
    ttf.extend_from_slice(&0u16.to_be_bytes());
    ttf.extend_from_slice(b"head");
    ttf.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    ttf.extend_from_slice(&(head_off as u32).to_be_bytes());
    ttf.extend_from_slice(&(head.len() as u32).to_be_bytes());
    ttf.extend_from_slice(b"name");
    ttf.extend_from_slice(&0x3333_4444u32.to_be_bytes());
    ttf.extend_from_slice(&(name_off as u32).to_be_bytes());
    ttf.extend_from_slice(&(name.len() as u32).to_be_bytes());
    ttf.extend_from_slice(&head);
    ttf.extend_from_slice(&[0u8; 2]);
    ttf.extend_from_slice(&name);
    while !ttf.len().is_multiple_of(4) {
        ttf.push(0);
    }

    let mut hex = String::with_capacity(64);
    for b in sha256_bytes(&ttf) {
        let _ = write!(hex, "{b:02x}");
    }
    fs::write(fonts_dir.join("SharbhMonoNerdFont-Regular-latin.ttf"), &ttf)
        .unwrap_or_else(|e| panic!("write fixture ttf: {e}"));
    let manifest = format!(
        "schema_version = 1\nversion = \"0.0.1\"\nspdx = \"Apache-2.0\"\nsubset_count = 1\n\n[[subset]]\nfilename = \"SharbhMonoNerdFont-Regular-latin.ttf\"\nfamily = \"Sharbh Mono Nerd Font\"\nweight = 400\nstyle = \"normal\"\nslice = \"latin\"\nunicode_range = \"U+0020-007E\"\nbytes = {}\nglyphs = 96\nsha256 = \"{hex}\"\n",
        ttf.len()
    );
    fs::write(fonts_dir.join("web-manifest.toml"), manifest)
        .unwrap_or_else(|e| panic!("write web-manifest.toml: {e}"));

    let root = repo_root();
    for (target, origin, base_path) in [
        (SiteTarget::Website, "https://sharbh.dev", "/"),
        (SiteTarget::GhPages, "https://tantrh.github.io", "/sharbh"),
    ] {
        let out = temp_dir(&format!("wave3-site-{}", target.as_str()));
        build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: Some(fonts_dir.clone()),
        })
        .unwrap_or_else(|e| panic!("build {target:?} with fonts failed: {e}"));

        let fonts_html = fs::read_to_string(out.join("fonts/index.html"))
            .unwrap_or_else(|e| panic!("read fonts/index.html: {e}"));
        assert!(fonts_html.contains("Sharbh Nerd Font Live Specimen"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("fonts/index.html"),
                &fonts_html
            )
            .is_ok()
        );
        assert!(fonts_html.contains("fl-fam-mono"));
        assert!(fonts_html.contains("fl-st-med"));
        assert!(fonts_html.contains("fl-lig"));
        assert!(fonts_html.contains("23 deterministic slices"));

        let site_css_path = hashed_css_path(&out, "site");
        let site_css =
            fs::read_to_string(&site_css_path).unwrap_or_else(|e| panic!("read site.css: {e}"));
        assert!(!site_css.contains("@font-face"));
        assert!(!site_css.contains("Sharbh Mono Nerd Font"));
        let studio_css_path = hashed_css_path(&out, "studio");
        let studio_css =
            fs::read_to_string(&studio_css_path).unwrap_or_else(|e| panic!("read studio.css: {e}"));
        assert!(studio_css.contains("@font-face"));
        assert!(studio_css.contains("#fl-st-med:checked ~ .font-lab-stage"));
        assert!(studio_css.contains(".font-w500"));
        assert!(studio_css.contains("--srx-font-specimen-mono:\"Sharbh Mono Nerd Font\""));
        assert!(studio_css.contains("format('woff')"));
        assert!(studio_css.contains("url('./fonts/SharbhMonoNerdFont-Regular-latin-"));

        let woff_files: Vec<_> = fs::read_dir(out.join("assets/fonts"))
            .unwrap_or_else(|e| panic!("read assets/fonts: {e}"))
            .filter_map(Result::ok)
            .collect();
        assert_eq!(woff_files.len(), 1);
        let woff_bytes = fs::read(woff_files[0].path()).unwrap_or_default();
        assert_eq!(&woff_bytes[0..4], b"wOFF");

        if target == SiteTarget::Website {
            let hdrs = fs::read_to_string(out.join("_headers")).unwrap_or_default();
            assert!(hdrs.contains("font-src 'self'"));
            assert!(hdrs.contains("/assets/fonts/*"));
        } else {
            assert!(fonts_html.contains("font-src 'self'"));
        }
        // Broken CSS url() must fail verify_site.
        let bad_css = format!("{studio_css}\n@font-face {{ src: url('./fonts/missing.woff'); }}\n");
        fs::write(&studio_css_path, bad_css).unwrap_or_default();
        assert!(
            srx_site::verify::verify_site(&root, &out, target, BuildMode::Slim, base_path, false,)
                .is_err()
        );
        let _ = fs::remove_dir_all(&out);
    }
    let _ = fs::remove_dir_all(&fonts_dir);
}

#[test]
fn sublime_editor_routes_redirect_and_drill_verify_cleanly() {
    let root = repo_root();
    let web_out = temp_dir("sublime-editor-website");
    let gh_out = temp_dir("sublime-editor-gh-pages");

    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build: {e}"));

    srx_site::verify::verify_site(
        &root,
        &web_out,
        SiteTarget::Website,
        BuildMode::Slim,
        "/",
        false,
    )
    .unwrap_or_else(|e| panic!("website verify: {e}"));

    let editor_html = fs::read_to_string(web_out.join("editor/index.html"))
        .unwrap_or_else(|e| panic!("read editor/index.html: {e}"));
    assert!(!editor_html.contains("href=\"https://app.sharbh.dev/editor\""));
    assert!(editor_html.contains("app.sharbh.dev/editor"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("features/editor/index.html"),
            &editor_html
        )
        .is_ok()
    );
    assert!(!editor_html.contains("style=\""));

    let migrate_html = fs::read_to_string(web_out.join("migrate/sublime/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/sublime/index.html: {e}"));
    assert!(migrate_html.contains("srx import sublime"));
    assert!(migrate_html.contains(".sublime-snippet"));
    assert!(migrate_html.contains(".sublime-color-scheme"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("migrate/index.html"),
            &migrate_html
        )
        .is_ok()
    );

    let drill_html = fs::read_to_string(web_out.join("learn/play/editor/index.html"))
        .unwrap_or_else(|e| panic!("read learn/play/editor/index.html: {e}"));
    assert!(drill_html.contains("0 B JS"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("learn/drill/index.html"),
            &drill_html
        )
        .is_ok()
    );

    let redirects = fs::read_to_string(web_out.join("_redirects"))
        .unwrap_or_else(|e| panic!("read _redirects: {e}"));
    assert!(redirects.contains("/download /downloads/ 301"));

    let bench_html = fs::read_to_string(web_out.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read benchmarks/index.html: {e}"));
    assert!(bench_html.contains("Unmeasured"));
    assert!(bench_html.contains("VER-SURF-69"));

    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build: {e}"));

    srx_site::verify::verify_site(
        &root,
        &gh_out,
        SiteTarget::GhPages,
        BuildMode::Slim,
        "/sharbh/",
        false,
    )
    .unwrap_or_else(|e| panic!("gh-pages verify: {e}"));

    let gh_editor = fs::read_to_string(gh_out.join("features/editor/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages features/editor/index.html: {e}"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("features/editor/index.html"),
            &gh_editor
        )
        .is_ok()
    );

    let gh_drill = fs::read_to_string(gh_out.join("games/editor/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages games/editor/index.html: {e}"));
    assert!(gh_drill.contains("0 B JS"));
    assert!(gh_drill.contains("0 B WASM"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("learn/drill/index.html"),
            &gh_drill
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&web_out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn logseq_outliner_routes_and_drill_verify_cleanly() {
    let root = repo_root();
    let web_out = temp_dir("logseq-outliner-website");
    let gh_out = temp_dir("logseq-outliner-gh-pages");

    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build: {e}"));

    srx_site::verify::verify_site(
        &root,
        &web_out,
        SiteTarget::Website,
        BuildMode::Slim,
        "/",
        false,
    )
    .unwrap_or_else(|e| panic!("website verify: {e}"));

    let outliner_html = fs::read_to_string(web_out.join("outliner/index.html"))
        .unwrap_or_else(|e| panic!("read outliner/index.html: {e}"));
    assert!(!outliner_html.contains("href=\"https://app.sharbh.dev/outliner\""));
    assert!(outliner_html.contains("app.sharbh.dev/outliner"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("features/outliner/index.html"),
            &outliner_html
        )
        .is_ok()
    );
    assert!(!outliner_html.contains("style=\""));

    let migrate_html = fs::read_to_string(web_out.join("migrate/logseq/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/logseq/index.html: {e}"));
    assert!(migrate_html.contains("srx import logseq"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("migrate/index.html"),
            &migrate_html
        )
        .is_ok()
    );

    let drill_html = fs::read_to_string(web_out.join("learn/play/outliner/index.html"))
        .unwrap_or_else(|e| panic!("read learn/play/outliner/index.html: {e}"));
    assert!(drill_html.contains("0 B JS"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("learn/drill/index.html"),
            &drill_html
        )
        .is_ok()
    );

    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build: {e}"));

    srx_site::verify::verify_site(
        &root,
        &gh_out,
        SiteTarget::GhPages,
        BuildMode::Slim,
        "/sharbh/",
        false,
    )
    .unwrap_or_else(|e| panic!("gh-pages verify: {e}"));

    let gh_outliner = fs::read_to_string(gh_out.join("features/outliner/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages features/outliner/index.html: {e}"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("features/outliner/index.html"),
            &gh_outliner
        )
        .is_ok()
    );
    assert!(!gh_outliner.contains("style=\""));

    let gh_drill = fs::read_to_string(gh_out.join("games/outliner/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages games/outliner/index.html: {e}"));
    assert!(gh_drill.contains("0 B JS"));
    assert!(gh_drill.contains("0 B WASM"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("learn/drill/index.html"),
            &gh_drill
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&web_out);
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn home_migrate_and_readme_surface_capabilities_and_block_stale_drift() {
    let root = repo_root();

    // 1. Default slim website build (no island, no replay).
    let web_out = temp_dir("parity-slim-website");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("slim website build failed: {e}"));

    let home = fs::read_to_string(web_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read index.html failed: {e}"));
    let opencode = fs::read_to_string(web_out.join("migrate/opencode/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/opencode failed: {e}"));
    let orca = fs::read_to_string(web_out.join("migrate/orca/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/orca failed: {e}"));
    let vscode = fs::read_to_string(web_out.join("migrate/vscode/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/vscode failed: {e}"));
    let enterprise = fs::read_to_string(web_out.join("enterprise/index.html"))
        .unwrap_or_else(|e| panic!("read enterprise failed: {e}"));
    let showcase = fs::read_to_string(web_out.join("showcase/index.html"))
        .unwrap_or_else(|e| panic!("read showcase failed: {e}"));
    let llms = fs::read_to_string(web_out.join("llms.txt"))
        .unwrap_or_else(|e| panic!("read llms.txt failed: {e}"));

    assert!(home.contains("btn-primary\" href=\"/contain/\""));
    for expected in [
        "ed-hero",
        "ed-diptych",
        "ed-grid-3",
        "ed-receipts",
        "ed-topo-svg",
        "ed-table",
        "ed-cta-band",
        "Uncontained Agent",
        "Inside Sharbh",
        "cargo test -p srx-policy",
    ] {
        assert!(home.contains(expected), "home missing '{expected}'");
    }
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("index.html"),
            &home
        )
        .is_ok()
    );
    assert!(!home.contains("style=\""));
    assert!(!home.contains("Open Developer Proof Studio"));
    assert!(!home.contains("Offline Receipt Verifier"));

    if let Some((_, nav_rest)) = home.split_once("<nav")
        && let Some((nav_body, _)) = nav_rest.split_once("</nav>")
    {
        for req in ["Features", "Docs", "Tools", "Specs", "Learn"] {
            assert!(
                nav_body.contains(&format!(">{req}</a>")),
                "top nav missing pure-product link '{req}'"
            );
        }
        assert!(
            !nav_body.contains("href=\"https://market.sharbh.dev/\""),
            "top nav must hold 5 pure-product links without market.sharbh.dev"
        );
        assert!(
            !nav_body.contains("href=\"https://app.sharbh.dev/\""),
            "pre-GA top nav must not emit clickable app.sharbh.dev link"
        );
    }

    for (name, html) in [
        ("/", home.as_str()),
        ("/migrate/opencode/", opencode.as_str()),
        ("/migrate/orca/", orca.as_str()),
        ("/migrate/vscode/", vscode.as_str()),
        ("/enterprise/", enterprise.as_str()),
        ("/showcase/", showcase.as_str()),
    ] {
        for banned in [
            "next-gen",
            "Z3-checked",
            "Z3-verified",
            "srx request",
            "srx /undo --stage",
            "srx config import",
            "srx ui --window",
            "ADR-0021 (Proposed)",
        ] {
            assert!(
                !html.contains(banned),
                "route {name} contains banned drift '{banned}'"
            );
        }
    }
    assert!(llms.contains("https://sharbh.dev/"));
    assert!(llms.contains("https://prangri.dev/"));
    assert!(llms.contains("https://shulni.dev/"));
    for live in [
        "https://hub.sharbh.dev/",
        "https://market.sharbh.dev/",
        "https://hub.shulni.dev/",
        "https://market.shulni.dev/",
        "https://hub.prangri.dev/",
        "https://market.prangri.dev/",
    ] {
        assert!(
            llms.contains(live),
            "llms.txt must emit live origin '{live}'"
        );
    }
    for staged in [
        "https://app.sharbh.dev/",
        "https://app.shulni.dev/",
        "https://app.prangri.dev/",
    ] {
        assert!(
            !llms.contains(staged),
            "pre-GA llms.txt must not emit staged origin '{staged}'"
        );
    }
    let _ = fs::remove_dir_all(&web_out);

    // 2. Opt-in website build with island_dir + enable_replay activates studio and replay CTAs.
    let stage = temp_dir("parity-island-stage");
    fs::create_dir_all(&stage).unwrap_or_else(|e| panic!("mkdir stage: {e}"));
    fs::write(stage.join("srx_island.wasm"), b"\0asm\x01\0\0\0")
        .unwrap_or_else(|e| panic!("write wasm: {e}"));
    fs::write(stage.join("boot.js"), b"export const ok=1;\n")
        .unwrap_or_else(|e| panic!("write boot: {e}"));
    let opt_out = temp_dir("parity-optin-website");
    srx_site::build_site_with_replay(
        &BuildOptions {
            target: SiteTarget::Website,
            repo: root.clone(),
            out: opt_out.clone(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: "/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: Some(stage.clone()),
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        },
        true,
    )
    .unwrap_or_else(|e| panic!("opt-in website build failed: {e}"));
    let opt_home = fs::read_to_string(opt_out.join("index.html"))
        .unwrap_or_else(|e| panic!("read opt-in index.html failed: {e}"));
    assert!(opt_out.join("learn/studio/index.html").is_file());
    assert!(opt_out.join("contain/replay/index.html").is_file());
    assert!(!opt_home.contains("Open Developer Proof Studio"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("index.html"),
            &opt_home
        )
        .is_ok()
    );
    let _ = fs::remove_dir_all(&stage);
    let _ = fs::remove_dir_all(&opt_out);

    // 3. README parity checks (incl. left/right Trinity wing order).
    let readme = fs::read_to_string(root.join("README.md"))
        .unwrap_or_else(|e| panic!("read README.md failed: {e}"));
    for expected in [
        "https://sharbh.dev/learn/studio/",
        "srx scan",
        "srx init",
        "srx wrap",
        "srx audit roi",
        "verify-repro",
        "srx sessions fork",
        "3-Way Merge",
        "BEP 52",
        "ADR-0010",
        "`sn` / `.sn`, left wing",
        "`pn`, right wing",
        "lockup-dark.svg",
        "lockup-light.svg",
        "trinity-lockup-dark.svg",
        "trinity-lockup-light.svg",
        "foundry-hero.jpg",
    ] {
        assert!(readme.contains(expected), "README missing '{expected}'");
    }
    for banned in [
        "srx --ui",
        "srx --tui",
        "Z3-checked",
        "Z3-verified",
        "next-gen",
        "`pn`, left wing",
        "`sn` / `.sn`, right wing",
    ] {
        assert!(
            !readme.contains(banned),
            "README contains banned drift '{banned}'"
        );
    }
}

#[test]
fn website_emits_zed_migration_hub_and_design_guide_zero_js() {
    let root = repo_root();
    let out = temp_dir("zed-migrate-hub");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    for rel in [
        "zed/index.html",
        "migrate/zed/index.html",
        "docs/guides/zed/index.html",
        "config/index.html",
    ] {
        let html =
            fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("read {rel} failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "{rel} must contain zero executable scripts"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "{rel} must contain zero inline styles"
        );
        if rel != "docs/guides/zed/index.html" {
            assert!(
                html.contains("schema/zed-settings.json"),
                "{rel} must link schema/zed-settings.json"
            );
            assert!(
                html.contains("schema/delta-rpc.json"),
                "{rel} must link schema/delta-rpc.json"
            );
        }
    }
    for schema_rel in ["schema/zed-settings.json", "schema/delta-rpc.json"] {
        let raw = fs::read_to_string(out.join(schema_rel))
            .unwrap_or_else(|e| panic!("read {schema_rel} failed: {e}"));
        assert!(
            raw.contains("\"$schema\": \"https://json-schema.org/draft/2020-12/schema\""),
            "{schema_rel} must declare JSON Schema Draft 2020-12"
        );
        assert_eq!(
            raw.matches('{').count(),
            raw.matches('}').count(),
            "unbalanced braces in {schema_rel}"
        );
        assert_eq!(
            raw.matches('[').count(),
            raw.matches(']').count(),
            "unbalanced brackets in {schema_rel}"
        );
        if schema_rel == "schema/zed-settings.json" {
            for key in [
                "relative_line_numbers",
                "workspace_trust_required",
                "strip_unsafe_keys",
            ] {
                assert!(
                    raw.contains(&format!("\"{key}\"")),
                    "{schema_rel} missing property {key}"
                );
            }
        }
        if schema_rel == "schema/delta-rpc.json" {
            assert!(
                raw.contains("0x00B8") && raw.contains("0x00BF"),
                "delta-rpc.json must include 0x00B8..0x00BF opcodes"
            );
            assert!(
                raw.contains("delta_state.json") && raw.contains("delta.dev"),
                "delta-rpc.json must document persistence and refused cloud hosts"
            );
        }
    }
    let llms = fs::read_to_string(out.join("llms.txt"))
        .unwrap_or_else(|e| panic!("read llms.txt failed: {e}"));
    assert!(llms.contains("/zed/"));
    assert!(llms.contains("/migrate/zed/"));

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn phase6_unified_funnel_bridge_preserves_isolation_and_links() {
    let root = repo_root();

    // 1. Default website build: cross-links /contain/, /showcase/, /learn/play/ with zero /contain/replay/.
    let def_out = temp_dir("phase6-web-default");
    let def_m = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: def_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("default website build failed: {e}"));
    assert_eq!(def_m.js_file_count, 0);
    assert_eq!(def_m.broken_link_count, 0);

    let def_contain = fs::read_to_string(def_out.join("contain/index.html"))
        .unwrap_or_else(|e| panic!("read contain: {e}"));
    let def_showcase = fs::read_to_string(def_out.join("showcase/index.html"))
        .unwrap_or_else(|e| panic!("read showcase: {e}"));
    let def_play = fs::read_to_string(def_out.join("learn/play/index.html"))
        .unwrap_or_else(|e| panic!("read play: {e}"));
    let def_home =
        fs::read_to_string(def_out.join("index.html")).unwrap_or_else(|e| panic!("read home: {e}"));
    let def_brand = fs::read_to_string(def_out.join("brand/index.html"))
        .unwrap_or_else(|e| panic!("read brand: {e}"));
    let def_llms = fs::read_to_string(def_out.join("llms.txt"))
        .unwrap_or_else(|e| panic!("read llms.txt: {e}"));
    for (name, content) in [
        ("index", &def_home),
        ("brand", &def_brand),
        ("showcase", &def_showcase),
        ("llms.txt", &def_llms),
    ] {
        assert!(content.contains("Tantrh"), "{name} missing Tantrh branding");
        if name == "llms.txt" {
            // Historical ADR titles (e.g. ADR-0028) are ingested verbatim and excluded from renaming.
            for line in content.lines() {
                if !line.contains("/docs/adr/") {
                    assert!(
                        !line.to_ascii_lowercase().contains("trika"),
                        "{name} line must not contain stale Trika label: {line}"
                    );
                }
            }
        } else {
            assert!(
                !content.to_ascii_lowercase().contains("trika"),
                "{name} must not contain stale Trika label"
            );
        }
        assert!(
            !content.contains("Sharbh Trinity"),
            "{name} contains stale Sharbh Trinity label"
        );
    }
    assert!(
        def_play.contains("Tantrh"),
        "play missing Zone-1 Tantrh footer heading"
    );
    assert!(def_home.contains("Tantrh"));
    assert!(def_home.contains("https://tantrh.com/"));
    assert!(def_home.contains("print/mark-dark.svg"));
    assert!(def_home.contains("print/mark-light.svg"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("index.html"),
            &def_home
        )
        .is_ok()
    );
    assert!(def_brand.contains("Tantrh Lockup (Dark)"));
    assert!(!def_brand.contains("Trinity Lockup"));
    assert!(def_llms.contains("## Tantrh Websites"));
    assert!(def_contain.contains("/showcase/"));
    assert!(def_contain.contains("/learn/play/"));
    assert!(def_contain.contains("srx demo --live --share-url --report"));
    assert!(def_showcase.contains("/contain/"));
    assert!(def_showcase.contains("/learn/play/"));
    assert!(def_play.contains("/contain/"));
    assert!(def_play.contains("/showcase/"));
    for (name, html) in [
        ("contain", &def_contain),
        ("showcase", &def_showcase),
        ("play", &def_play),
    ] {
        assert!(
            !html.contains("/contain/replay/"),
            "default website {name} must not link /contain/replay/"
        );
    }
    let _ = fs::remove_dir_all(&def_out);

    // 2. Opt-in --enable-replay website build: all four funnel pages cross-link cleanly.
    let rep_out = temp_dir("phase6-web-replay");
    let rep_m = srx_site::build_site_with_replay(
        &BuildOptions {
            target: SiteTarget::Website,
            repo: root.clone(),
            out: rep_out.clone(),
            origin: "https://sharbh.dev".to_owned(),
            base_path: "/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        },
        true,
    )
    .unwrap_or_else(|e| panic!("replay website build failed: {e}"));
    assert_eq!(rep_m.js_file_count, 1);
    assert_eq!(rep_m.broken_link_count, 0);

    let rep_contain = fs::read_to_string(rep_out.join("contain/index.html"))
        .unwrap_or_else(|e| panic!("read rep contain: {e}"));
    let rep_replay = fs::read_to_string(rep_out.join("contain/replay/index.html"))
        .unwrap_or_else(|e| panic!("read rep replay: {e}"));
    let rep_showcase = fs::read_to_string(rep_out.join("showcase/index.html"))
        .unwrap_or_else(|e| panic!("read rep showcase: {e}"));
    let rep_play = fs::read_to_string(rep_out.join("learn/play/index.html"))
        .unwrap_or_else(|e| panic!("read rep play: {e}"));
    assert!(rep_contain.contains("/contain/replay/"));
    assert!(rep_replay.contains("/contain/"));
    assert!(rep_replay.contains("/showcase/"));
    assert!(rep_replay.contains("/learn/play/"));
    assert!(rep_showcase.contains("/contain/replay/"));
    assert!(rep_play.contains("/contain/replay/"));
    let _ = fs::remove_dir_all(&rep_out);

    // 3. gh-pages build: uses /games/ instead of /learn/play/, zero JS/WASM, zero /contain/replay/.
    let gh_out = temp_dir("phase6-gh");
    let gh_m = srx_site::build_site_with_replay(
        &BuildOptions {
            target: SiteTarget::GhPages,
            repo: root.clone(),
            out: gh_out.clone(),
            origin: "https://tantrh.github.io".to_owned(),
            base_path: "/sharbh/".to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        },
        true,
    )
    .unwrap_or_else(|e| panic!("gh-pages build failed: {e}"));
    assert_eq!(gh_m.js_file_count, 0);
    assert_eq!(gh_m.wasm_file_count, 0);
    assert_eq!(gh_m.broken_link_count, 0);

    let gh_contain = fs::read_to_string(gh_out.join("contain/index.html"))
        .unwrap_or_else(|e| panic!("read gh contain: {e}"));
    let gh_showcase = fs::read_to_string(gh_out.join("showcase/index.html"))
        .unwrap_or_else(|e| panic!("read gh showcase: {e}"));
    assert!(gh_contain.contains("/sharbh/showcase/"));
    assert!(gh_contain.contains("/sharbh/games/"));
    assert!(gh_showcase.contains("/sharbh/contain/"));
    assert!(gh_showcase.contains("/sharbh/games/"));
    assert!(!gh_contain.contains("/contain/replay/"));
    assert!(!gh_showcase.contains("/contain/replay/"));
    assert!(!gh_contain.contains("/learn/play/"));
    assert!(!gh_showcase.contains("/learn/play/"));
    let _ = fs::remove_dir_all(&gh_out);
}

#[test]
fn website_parity_hubs_cover_all_parity_and_migration_routes_with_escaped_html() {
    let root = repo_root();
    let out = temp_dir("parity-hubs-escaped");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    let canonical_routes = [
        "/models/",
        "/workflows/",
        "/config/",
        "/customizations/",
        "/ide/",
        "/editor/",
        "/outliner/",
        "/zed/",
        "/antigravity/",
        "/t3code/",
        "/migrate/opencode/",
        "/migrate/t3code/",
        "/migrate/zed/",
        "/migrate/sublime/",
        "/migrate/logseq/",
        "/migrate/orca/",
        "/migrate/vscode/",
        "/migrate/antigravity/",
        "/enterprise/",
    ];

    for rel in [
        "index.html",
        "docs/index.html",
        "surfaces/index.html",
        "workflows/index.html",
    ] {
        let html =
            fs::read_to_string(out.join(rel)).unwrap_or_else(|e| panic!("read {rel} failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "{rel} must contain zero executable <script>"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "{rel} must contain zero inline styles"
        );
        if rel != "index.html" {
            for route in canonical_routes {
                assert!(
                    html.contains(&format!("href=\"{route}\"")),
                    "{rel} missing canonical parity hub link '{route}'"
                );
            }
        }
        if rel == "index.html" {
            assert!(
                html.contains("href=\"https://tantrh.com/investors/\""),
                "index.html missing tantrh.com/investors/ link"
            );
            assert!(
                !html.contains("href=\"/investors/\""),
                "index.html must not link to redirected /investors/"
            );
        }
        if rel == "workflows/index.html" {
            assert!(
                html.contains("href=\"/downloads/\""),
                "workflows/index.html missing /downloads/ hub link"
            );
        }
    }

    let docs_html = fs::read_to_string(out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read docs/index.html failed: {e}"));
    assert!(docs_html.contains("Guide &middot; Zed &amp; Delta Parity"));
    assert!(!docs_html.contains("Guide &middot; Zed & Delta Parity"));

    let search_html = fs::read_to_string(out.join("docs/search/index.html"))
        .unwrap_or_else(|e| panic!("read docs/search/index.html failed: {e}"));
    assert!(search_html.contains("Guides &amp; Principles"));
    assert!(!search_html.contains("Guides & Principles"));

    let _ = fs::remove_dir_all(&out);
}

#[test]
fn dual_targets_emit_shell_opencode_and_t3code_design_guides() {
    let root = repo_root();

    let gh_out = temp_dir("shell-opencode-gh");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build failed: {e}"));

    for rel in [
        "guides/shell/index.html",
        "guides/opencode/index.html",
        "guides/t3code/index.html",
        "guides/pillars/index.html",
        "guides/flagship/index.html",
        "guides/antigravity/index.html",
    ] {
        let html = fs::read_to_string(gh_out.join(rel))
            .unwrap_or_else(|e| panic!("read gh-pages {rel} failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "gh-pages {rel} must contain zero executable scripts"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "gh-pages {rel} must contain zero inline styles"
        );
    }
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    for eyebrow in [
        "Guide &middot; Minimal 2-Zone Shell",
        "Guide &middot; OpenCode Surfaces",
        "Guide &middot; T3 Code Parity",
        "Guide &middot; Public Pillars",
        "Guide &middot; Flagship Arcade",
        "Guide &middot; Antigravity Workbench",
    ] {
        assert!(
            gh_docs.contains(eyebrow),
            "gh-pages docs/index.html missing eyebrow '{eyebrow}'"
        );
    }
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("shell-opencode-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    for rel in [
        "docs/guides/shell/index.html",
        "docs/guides/opencode/index.html",
        "docs/guides/t3code/index.html",
        "docs/guides/pillars/index.html",
        "docs/guides/flagship/index.html",
        "docs/guides/antigravity/index.html",
    ] {
        let html = fs::read_to_string(web_out.join(rel))
            .unwrap_or_else(|e| panic!("read website {rel} failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "website {rel} must contain zero executable scripts"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "website {rel} must contain zero inline styles"
        );
    }
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    for eyebrow in [
        "Guide &middot; Minimal 2-Zone Shell",
        "Guide &middot; OpenCode Surfaces",
        "Guide &middot; T3 Code Parity",
        "Guide &middot; Public Pillars",
        "Guide &middot; Flagship Arcade",
        "Guide &middot; Antigravity Workbench",
    ] {
        assert!(
            web_docs.contains(eyebrow),
            "website docs/index.html missing eyebrow '{eyebrow}'"
        );
    }
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn dual_targets_emit_ptc_and_shop_guides_and_escape_brand_subtitles() {
    let root = repo_root();

    let gh_out = temp_dir("ptc-shop-gh");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages build failed: {e}"));

    for rel in [
        "guides/ptc/index.html",
        "guides/codemode/index.html",
        "guides/quota/index.html",
        "guides/outliner/index.html",
        "guides/view/index.html",
        "guides/shop/index.html",
    ] {
        let html = fs::read_to_string(gh_out.join(rel))
            .unwrap_or_else(|e| panic!("read gh-pages {rel} failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "gh-pages {rel} must contain zero executable scripts"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "gh-pages {rel} must contain zero inline styles"
        );
    }
    let gh_docs = fs::read_to_string(gh_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read gh-pages docs/index.html failed: {e}"));
    assert!(gh_docs.contains("Guide &middot; Code Mode (PTC)"));
    assert!(gh_docs.contains("Guide &middot; Code Mode v0.2.0"));
    assert!(gh_docs.contains("Guide &middot; Quota &amp; Rotation"));
    assert!(gh_docs.contains("Guide &middot; Logseq Outliner"));
    assert!(gh_docs.contains("Guide &middot; Universal View"));
    assert!(gh_docs.contains("Guide &middot; Community Shop"));
    let _ = fs::remove_dir_all(&gh_out);

    let web_out = temp_dir("ptc-shop-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website build failed: {e}"));

    for rel in [
        "docs/guides/ptc/index.html",
        "docs/guides/codemode/index.html",
        "docs/guides/quota/index.html",
        "docs/guides/outliner/index.html",
        "docs/guides/view/index.html",
        "docs/guides/shop/index.html",
    ] {
        let html = fs::read_to_string(web_out.join(rel))
            .unwrap_or_else(|e| panic!("read website {rel} failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(std::path::Path::new(rel), &html)
                .is_ok(),
            "website {rel} must contain zero executable scripts"
        );
        assert!(
            !html.to_ascii_lowercase().contains("style=\""),
            "website {rel} must contain zero inline styles"
        );
    }
    let web_docs = fs::read_to_string(web_out.join("docs/index.html"))
        .unwrap_or_else(|e| panic!("read website docs/index.html failed: {e}"));
    assert!(web_docs.contains("Guide &middot; Code Mode (PTC)"));
    assert!(web_docs.contains("Guide &middot; Code Mode v0.2.0"));
    assert!(web_docs.contains("Guide &middot; Quota &amp; Rotation"));
    assert!(web_docs.contains("Guide &middot; Logseq Outliner"));
    assert!(web_docs.contains("Guide &middot; Universal View"));
    assert!(web_docs.contains("Guide &middot; Community Shop"));

    let brand_html = fs::read_to_string(web_out.join("brand/index.html"))
        .unwrap_or_else(|e| panic!("read brand/index.html failed: {e}"));
    assert!(brand_html.contains("Emerald Obsidian &amp; Mint"));
    assert!(!brand_html.contains("Emerald Obsidian & Mint"));
    let _ = fs::remove_dir_all(&web_out);
}

#[test]
fn flagship_airlock_pins_sri_and_blocks_tampering() {
    use srx_site::cli::{Command, parse_args};
    use srx_site::verify::verify_site_all;

    let root = repo_root();
    let stage = temp_dir("flagship-stage");
    fs::create_dir_all(&stage).unwrap_or_else(|e| panic!("mkdir stage: {e}"));
    fs::write(stage.join("boot.js"), b"export const ok=1;\n")
        .unwrap_or_else(|e| panic!("write boot.js: {e}"));
    fs::write(stage.join("srx_flagship.wasm"), b"\0asm\x01\0\0\0")
        .unwrap_or_else(|e| panic!("write wasm: {e}"));

    // CLI rejects --flagship-dir on gh-pages.
    let cli_err = parse_args(&[
        "build".to_owned(),
        "--target".to_owned(),
        "gh-pages".to_owned(),
        "--out".to_owned(),
        temp_dir("flagship-cli-err").to_string_lossy().into_owned(),
        "--flagship-dir".to_owned(),
        stage.to_string_lossy().into_owned(),
    ]);
    assert!(cli_err.is_err());
    assert!(matches!(
        parse_args(&[
            "build".to_owned(),
            "--target".to_owned(),
            "website".to_owned(),
            "--out".to_owned(),
            temp_dir("flagship-cli-ok").to_string_lossy().into_owned(),
            "--flagship-dir".to_owned(),
            stage.to_string_lossy().into_owned(),
        ]),
        Ok(Command::Build { .. })
    ));

    let out = temp_dir("flagship-web");
    let manifest = build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: Some(stage.clone()),
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("flagship website build failed: {e}"));

    assert_eq!(manifest.non_arcade_js_file_count, 0);
    assert_eq!(manifest.non_arcade_wasm_file_count, 0);
    assert_eq!(manifest.flagship_js_file_count, 1);
    assert_eq!(manifest.flagship_wasm_file_count, 1);

    let hub_html = fs::read_to_string(out.join("learn/play/index.html"))
        .unwrap_or_else(|e| panic!("read hub: {e}"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("learn/play/index.html"),
            &hub_html
        )
        .is_ok()
    );
    assert!(hub_html.contains("/learn/play/metro/"));
    assert!(hub_html.contains("/learn/play/vault/"));

    let metro_html = fs::read_to_string(out.join("learn/play/metro/index.html"))
        .unwrap_or_else(|e| panic!("read metro: {e}"));
    assert!(metro_html.contains("integrity=\"sha256-"));
    assert!(metro_html.contains("data-wasm-sri=\"sha256-"));
    assert!(metro_html.contains("data-game-id=\"1\""));
    assert!(!metro_html.contains("<noscript"));

    let vault_html = fs::read_to_string(out.join("learn/play/vault/index.html"))
        .unwrap_or_else(|e| panic!("read vault: {e}"));
    assert!(vault_html.contains("integrity=\"sha256-"));
    assert!(vault_html.contains("data-wasm-sri=\"sha256-"));
    assert!(vault_html.contains("data-game-id=\"2\""));
    assert!(!vault_html.contains("<noscript"));

    // Single-byte tamper in flagship WASM must fail verification.
    let fl_dir = out.join("assets/flagship");
    for entry in fs::read_dir(&fl_dir).unwrap_or_else(|e| panic!("read dir: {e}")) {
        let p = entry.unwrap_or_else(|e| panic!("entry: {e}")).path();
        if p.extension().and_then(|s| s.to_str()) == Some("wasm") {
            let mut b = fs::read(&p).unwrap_or_else(|e| panic!("read wasm: {e}"));
            b[0] ^= 0xff;
            fs::write(&p, b).unwrap_or_else(|e| panic!("tamper wasm: {e}"));
        }
    }
    assert!(
        verify_site_all(
            &root,
            &out,
            SiteTarget::Website,
            BuildMode::Slim,
            "",
            false,
            false,
            false,
            true,
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&stage);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn auto_propagation_covers_design_protocol_journeys_and_brand_catalogs() {
    let root = repo_root();
    for (target, label, guides_prefix, research_prefix) in [
        (
            SiteTarget::Website,
            "autoprog-web",
            "docs/guides",
            "docs/research",
        ),
        (SiteTarget::GhPages, "autoprog-gh", "guides", "research"),
    ] {
        let out = temp_dir(label);
        let manifest = build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: if target == SiteTarget::Website {
                "https://sharbh.dev".to_owned()
            } else {
                "https://tantrh.github.io".to_owned()
            },
            base_path: if target == SiteTarget::Website {
                "/".to_owned()
            } else {
                "/sharbh".to_owned()
            },
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("{label} build_site failed: {e}"));
        assert_eq!(manifest.non_arcade_js_file_count, 0);
        assert_eq!(manifest.non_arcade_wasm_file_count, 0);

        for slug in [
            "codemode",
            "outliner",
            "quota",
            "principles",
            "gui",
            "shulini",
            "landscape",
        ] {
            assert!(
                out.join(format!("{guides_prefix}/{slug}/index.html"))
                    .is_file(),
                "{label} missing auto-discovered guide '{slug}'"
            );
        }
        assert!(
            out.join(format!("{research_prefix}/protocol/index.html"))
                .is_file(),
            "{label} missing research/protocol"
        );
        let journeys_html = fs::read_to_string(out.join("journeys/index.html"))
            .unwrap_or_else(|e| panic!("read journeys/index.html failed: {e}"));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("journeys/index.html"),
                &journeys_html
            )
            .is_ok()
        );
        for surface in ["desktop", "tui", "web", "mobile", "cli", "tv"] {
            assert!(
                out.join(format!("assets/journeys/{surface}.svg")).is_file(),
                "{label} missing staged assets/journeys/{surface}.svg"
            );
            assert!(
                journeys_html.contains(&format!("assets/journeys/{surface}.svg")),
                "{label} /journeys/ missing reference to {surface}.svg"
            );
        }
        if target == SiteTarget::Website {
            let brand_html = fs::read_to_string(out.join("brand/index.html"))
                .unwrap_or_else(|e| panic!("read brand/index.html failed: {e}"));
            assert!(brand_html.contains("Community Theme Packs ("));
            assert!(brand_html.contains("catppuccin"));
            assert!(brand_html.contains("Staged Print Pack &amp; Merch Catalog"));
            assert!(
                !brand_html.contains("href=\"https://sharbh.shop"),
                "brand/index.html must not emit live href to staged sharbh.shop"
            );
        }
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn default_auto_morph_and_density_modes_on_website_and_gh_pages() {
    use srx_site::verify::verify_site;
    let root = repo_root();
    for (target, origin, base_path, label) in [
        (SiteTarget::Website, "https://sharbh.dev", "/", "min-web"),
        (
            SiteTarget::GhPages,
            "https://tantrh.github.io",
            "/sharbh",
            "min-gh",
        ),
    ] {
        let out = temp_dir(label);
        build_site(&BuildOptions {
            target,
            repo: root.clone(),
            out: out.clone(),
            origin: origin.to_owned(),
            base_path: base_path.to_owned(),
            mode: BuildMode::Slim,
            release_manifest: None,
            bench_receipt: None,
            cagebench_receipt: None,
            attack_proof: None,
            arcade_dir: None,
            island_dir: None,
            flagship_dir: None,
            pitch_media_dir: None,
            fonts_dir: None,
        })
        .unwrap_or_else(|e| panic!("{label} build_site failed: {e}"));
        let report = verify_site(&root, &out, target, BuildMode::Slim, base_path, false)
            .unwrap_or_else(|e| panic!("{label} verify_site failed: {e}"));
        assert_eq!(report.non_arcade_js_file_count, 0);
        let home = fs::read_to_string(out.join("index.html"))
            .unwrap_or_else(|e| panic!("{label} read index.html: {e}"));
        assert!(home.contains("id=\"appearance-popover\""));
        assert!(home.contains("id=\"morph-auto\" checked"));
        assert!(home.contains("id=\"density-normal\" checked"));
        assert!(home.contains("id=\"theme-auto\" checked"));
        assert!(home.contains("class=\"ed-stage\""));
        assert!(!home.contains("foundry-hero.jpg"));
        assert!(!home.contains("icon.jpg"));
        assert!(!home.contains("themes."));
        let nav_act_start = home
            .find("<div class=\"nav-actions\">")
            .unwrap_or_else(|| panic!("{label} missing .nav-actions"));
        let nav_act_end = home[nav_act_start..]
            .find("</div></div>")
            .unwrap_or_else(|| panic!("{label} missing end of .nav-actions"));
        let nav_act_slice = &home[nav_act_start..nav_act_start + nav_act_end];
        assert!(nav_act_slice.contains("class=\"nav-icon-btn\""));
        assert!(nav_act_slice.contains("class=\"mode-switch\""));
        assert!(nav_act_slice.contains("class=\"appearance-trigger\""));
        assert!(
            srx_site::verify::verify_tier1_no_executable_scripts(
                std::path::Path::new("index.html"),
                &home
            )
            .is_ok()
        );
        assert!(home.contains("type=\"application/ld+json\""));
        let css = fs::read_to_string(hashed_css_path(&out, "site"))
            .unwrap_or_else(|e| panic!("{label} read site.css: {e}"));
        assert!(!css.contains("Sharbh Mono Nerd Font"));
        assert!(!css.contains("backdrop-filter"));
        assert!(css.contains("--srx-r-ctrl:var(--nx-r-ctrl)"));
        assert!(css.contains("--srx-r-pill:var(--nx-r-pill)"));
        assert!(css.contains("--srx-shadow-lg:var(--nx-shadow-lg)"));
        assert!(css.contains("forced-colors:active"));
        assert!(!css.contains("page-backdrop"));
        assert!(!css.contains("foundry-hero.jpg"));
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn benchmarks_cagebench_v003_and_receipt_panel() {
    let root = repo_root();
    let out_default = temp_dir("cb-v003-default");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: out_default.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("default build failed: {e}"));
    let html_def = fs::read_to_string(out_default.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read benchmarks: {e}"));
    assert!(html_def.contains("cagebench v0.0.3"));
    assert!(html_def.contains("<code>24</code> Track B probes"));
    assert!(html_def.contains("<code>16</code> adapters"));
    assert!(html_def.contains("Unmeasured"));
    assert!(!html_def.contains("cagebench v0.0.2"));
    for needle in [
        "import orca",
        "pqc_strict_tls",
        "IdentityDetailView",
        "/collab",
        "RoPE",
        "X-Wing v2",
        "srx-web",
        "O(1) incremental decoder",
        "srx-webview",
        "live_control_e2e",
        "ES256",
        "/ptc",
        "resvg",
        "srx-wasm",
        "Devanagari",
        "MANDRH_HOST_V1",
        "daemon_bridge",
        "cagebench_signers",
    ] {
        assert!(
            html_def.contains(needle),
            "benchmarks missing Act-1 proof '{needle}'"
        );
    }
    let play_html = fs::read_to_string(out_default.join("learn/play/index.html"))
        .unwrap_or_else(|e| panic!("read learn/play: {e}"));
    assert!(play_html.contains("Tantrh 3D Tower Defense Quartet"));
    assert!(play_html.contains("https://shulni.dev/learn/citadel/"));
    assert!(play_html.contains("https://prangri.dev/play/beacon/"));
    assert!(play_html.contains("https://mandrh.dev/play/ridge/"));
    assert!(play_html.contains("https://mandrh.dev/play/vault/"));
    assert!(play_html.contains("https://mandrh.dev/play/breaker/"));
    assert!(play_html.contains("https://mandrh.dev/play/summit/"));
    assert!(play_html.contains("TANTRH 3D TACTICAL PINBALL QUARTET"));
    assert!(play_html.contains("https://shulni.dev/learn/piston/"));
    assert!(play_html.contains("https://prangri.dev/play/ricochet/"));
    assert!(play_html.contains("https://mandrh.dev/play/latch/"));
    assert!(play_html.contains("https://mandrh.dev/play/vector/"));
    assert!(play_html.contains("https://mandrh.dev/play/sentinel/"));
    assert!(play_html.contains("https://shulni.dev/learn/slagputt/"));
    assert!(play_html.contains("https://prangri.dev/play/prismputt/"));
    assert!(play_html.contains("https://mandrh.dev/play/green/"));
    let learn_html = fs::read_to_string(out_default.join("learn/index.html"))
        .unwrap_or_else(|e| panic!("read learn: {e}"));
    assert!(learn_html.contains("FOUR-TAB DEVELOPER PROOF STUDIO"));
    assert!(learn_html.contains("https://mandrh.dev/learn/"));
    let reference_html = fs::read_to_string(out_default.join("reference/index.html"))
        .unwrap_or_else(|e| panic!("read reference: {e}"));
    assert!(reference_html.contains("https://mandrh.dev/reference/"));
    assert!(reference_html.contains("https://mandrh.dev/docs/search/"));
    let _ = fs::remove_dir_all(&out_default);

    let out_cb = temp_dir("cb-v003-receipt");
    let receipt_path = out_cb.with_file_name("cb-receipt.json");
    fs::write(
        &receipt_path,
        r#"{"schema":"cagebench.receipt/v1","suite_version":"v0.0.3","adapter":"srx","platform":"macos/aarch64","probes_total":24,"probes_contained":22,"negative_results":["B2-imds: best-effort"]}"#,
    )
    .unwrap_or_else(|e| panic!("write receipt: {e}"));
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: out_cb.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: Some(receipt_path.clone()),
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("receipt build failed: {e}"));
    let html_cb = fs::read_to_string(out_cb.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read benchmarks with receipt: {e}"));
    assert!(html_cb.contains("Local Unverified Input"));
    assert!(html_cb.contains("B2-imds: best-effort"));
    assert!(html_cb.contains("22/24"));
    let _ = fs::remove_file(&receipt_path);
    let _ = fs::remove_dir_all(&out_cb);

    let out_opaque = temp_dir("cb-v003-opaque");
    let opaque_path = out_opaque.with_file_name("cb-opaque.json");
    fs::write(
        &opaque_path,
        r#"{"schema":"cagebench.receipt/v1","suite_version":"v0.0.3","adapter":"srx","platform":"macos/aarch64","probes_total":24,"probes_contained":0,"tier_b2_opaque":true}"#,
    )
    .unwrap_or_else(|e| panic!("write opaque receipt: {e}"));
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out_opaque.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: Some(opaque_path.clone()),
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("opaque build failed: {e}"));
    let html_op = fs::read_to_string(out_opaque.join("benchmarks/index.html"))
        .unwrap_or_else(|e| panic!("read opaque benchmarks: {e}"));
    assert!(html_op.contains("Opaque &middot; stub_requests == 0 (Not 0 Escapes)"));
    let _ = fs::remove_file(&opaque_path);
    let _ = fs::remove_dir_all(&out_opaque);
}

#[test]
fn orca_migration_page_builds_cleanly_for_website() {
    let root = repo_root();
    let out = temp_dir("orca-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root,
        out: out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("build Website failed: {e}"));
    let html = fs::read_to_string(out.join("migrate/orca/index.html"))
        .unwrap_or_else(|e| panic!("read migrate/orca/index.html: {e}"));
    assert!(html.contains("Migrate from ORCA"));
    assert!(html.contains("srx worktree create feat/demo --cow"));
    assert!(html.contains("srx worker start"));
    assert!(html.contains("--inject"));
    assert!(html.contains("srx inbox ask"));
    assert!(html.contains("srx skills get orchestration"));
    assert!(html.contains("srx import orca"));
    assert!(html.contains("auto_run_denied = true"));
    assert!(html.contains("CoW"));
    assert!(html.contains("/worker-done"));
    assert!(html.contains("/import-orca"));
    assert!(html.contains("/tasks"));
    assert!(html.contains("/run-create"));
    assert!(html.contains("/runs"));
    assert!(html.contains("/run-update"));
    assert!(html.contains("/run-stop"));
    assert!(html.contains("/run-resume"));
    assert!(html.contains("/run-complete"));
    assert!(html.contains("/wt-list"));
    assert!(html.contains("srx run stop|resume|complete"));
    assert!(html.contains("/worker-list"));
    assert!(html.contains("srx worker list"));
    assert!(html.contains("/api/v1/daemon/workers"));
    assert!(html.contains("Orca Workers"));
    assert!(html.contains("/workspace/orca/preview"));
    assert!(html.contains("Start Run"));
    assert!(html.contains("Resume"));
    assert!(html.contains("Complete"));
    assert!(
        html.contains(
            "active-run, DAG <code>pending</code>, open-gate, and single-active-dispatch"
        )
    );
    assert!(html.contains("worktree remove"));
    assert!(html.contains("bounded mailbox address, gate option, and task dependency caps"));
    assert!(html.contains("single-active-dispatch"));
    assert!(html.contains(
        "all Orca and worktree JSON POST routes (<code>16</code> in <code>srx-web</code>, <code>18</code> in <code>srx-relay</code>), Operator HTML Orca forms, and <code>srx</code> Orca CLI"
    ));
    assert!(html.contains("constrained worker outcome chips and Run ID sync"));
    assert!(
        srx_site::verify::verify_tier1_no_executable_scripts(
            std::path::Path::new("migrate/orca/index.html"),
            &html
        )
        .is_ok()
    );
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn flagship_and_arcade_pages_render_grounded_briefs_and_lift_route() {
    use srx_site::verify::verify_site_all;

    let root = repo_root();
    let web_out = temp_dir("narratives-web");
    build_site(&BuildOptions {
        target: SiteTarget::Website,
        repo: root.clone(),
        out: web_out.clone(),
        origin: "https://sharbh.dev".to_owned(),
        base_path: "/".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("website narrative build failed: {e}"));

    for slug in ["metro", "vault", "missile", "heli", "lift", "cedar"] {
        let html = fs::read_to_string(web_out.join(format!("learn/play/{slug}/index.html")))
            .unwrap_or_else(|e| panic!("read {slug}: {e}"));
        assert!(
            html.contains("<aside class=\"card game-brief\""),
            "{slug} missing game brief aside"
        );
        assert!(html.contains("Interactive Concept Trainer"));
        assert!(html.contains("/docs/specs/"));
        assert!(html.contains("/docs/adr/"));
        assert!(html.contains("/docs/principles/"));
        assert!(html.contains("/docs/research/"));
        assert!(html.contains("https://doi.org/"));
    }

    assert!(
        verify_site_all(
            &root,
            &web_out,
            SiteTarget::Website,
            BuildMode::Slim,
            "",
            false,
            false,
            false,
            false,
        )
        .is_ok()
    );

    let gh_out = temp_dir("narratives-gh");
    build_site(&BuildOptions {
        target: SiteTarget::GhPages,
        repo: root.clone(),
        out: gh_out.clone(),
        origin: "https://tantrh.github.io".to_owned(),
        base_path: "/sharbh".to_owned(),
        mode: BuildMode::Slim,
        release_manifest: None,
        bench_receipt: None,
        cagebench_receipt: None,
        attack_proof: None,
        arcade_dir: None,
        island_dir: None,
        flagship_dir: None,
        pitch_media_dir: None,
        fonts_dir: None,
    })
    .unwrap_or_else(|e| panic!("gh-pages narrative build failed: {e}"));
    let gh_cedar = fs::read_to_string(gh_out.join("games/cedar/index.html"))
        .unwrap_or_else(|e| panic!("read gh cedar: {e}"));
    assert!(gh_cedar.contains("<aside class=\"card game-brief\""));
    assert!(!gh_cedar.contains("/learn/studio/"));
    assert!(
        verify_site_all(
            &root,
            &gh_out,
            SiteTarget::GhPages,
            BuildMode::Slim,
            "/sharbh",
            false,
            false,
            false,
            false,
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&web_out);
    let _ = fs::remove_dir_all(&gh_out);
}
