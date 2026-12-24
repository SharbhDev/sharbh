#![forbid(unsafe_code)]
#![forbid(rust_2018_idioms)]

use srx_dossier::discover::{parse_sources_md, validate_alias_relative_link, validate_topic_slug};
use srx_dossier::json::{JsonValue, MAX_JSON_DEPTH};
use srx_dossier::refresh::{
    validate_github_endpoint, validate_github_repo_slug, validate_http_header_value,
};
use std::path::Path;

#[test]
fn json_parser_enforces_depth_control_chars_and_finite_numbers() {
    let deep = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 16),
        "]".repeat(MAX_JSON_DEPTH + 16)
    );
    assert!(JsonValue::parse(&deep).is_err());

    assert!(JsonValue::parse("\"a\nb\"").is_err());
    assert!(JsonValue::parse("1e9999").is_err());

    let ok = JsonValue::parse(r#"{"pos":42,"neg":-5}"#)
        .unwrap_or_else(|e| panic!("valid JSON failed: {e}"));
    assert_eq!(ok.get_u64("pos"), Some(42));
    assert_eq!(ok.get_u64("neg"), None);
}

#[test]
fn refresh_validators_block_flag_injection_traversal_and_crlf() {
    assert!(validate_github_repo_slug("SharbhDev/sharbh").is_ok());
    for bad in [
        "",
        "no-slash",
        "-owner/repo",
        "owner/-repo",
        "owner/repo/extra",
        "../etc",
        "owner/re\u{202E}po",
        "owner/repo?x=1",
    ] {
        assert!(
            validate_github_repo_slug(bad).is_err(),
            "repo slug must reject: {bad:?}"
        );
    }

    assert!(validate_github_endpoint("repos/SharbhDev/sharbh").is_ok());
    for bad in [
        "",
        "-K/etc/passwd",
        "/repos/a/b",
        "repos/../secret",
        "repos/a\\b",
        "repos/a#b",
        "repos/a\u{202E}b",
    ] {
        assert!(
            validate_github_endpoint(bad).is_err(),
            "endpoint must reject: {bad:?}"
        );
    }

    assert!(validate_http_header_value("ghp_abc123", "token").is_ok());
    for bad in [
        "",
        "tok\r\nX-Evil: 1",
        "tok\nX-Evil: 1",
        "tok\"bad",
        "tok\\bad",
        "tok\u{202E}x",
    ] {
        assert!(
            validate_http_header_value(bad, "token").is_err(),
            "header value must reject: {bad:?}"
        );
    }
}

#[test]
fn discover_validators_and_sources_md_block_repo_escape() {
    assert!(validate_topic_slug("rust-cli_2").is_ok());
    for bad in ["", "-bad", "a/b", "a..b", "a b", "a\u{202E}b"] {
        assert!(
            validate_topic_slug(bad).is_err(),
            "topic must reject: {bad:?}"
        );
    }

    assert!(validate_alias_relative_link("./cursor/README.md").is_ok());
    assert!(validate_alias_relative_link("../design/README.md").is_ok());
    for bad in [
        "",
        "/etc/passwd",
        "../../../../etc/passwd",
        "a\\b",
        "a\u{202E}b",
    ] {
        assert!(
            validate_alias_relative_link(bad).is_err(),
            "alias link must reject: {bad:?}"
        );
    }

    let md = "\
## Alias Matrix
| Repo | Target |
| :--- | :--- |
| `evil/repo` | [escape](../../../../etc/passwd) |
";
    let parsed = parse_sources_md(Path::new("/tmp"), md)
        .unwrap_or_else(|e| panic!("parse_sources_md failed: {e}"));
    assert_eq!(parsed.broken_links.len(), 1);
    assert!(parsed.broken_links[0].contains("invalid alias target"));
}

#[test]
fn audit_and_cache_reject_symlinks_and_atomic_save_sets_0600() {
    use srx_dossier::model::DossierCache;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-dossier-harden-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dossiers = dir.join("dossiers");
    let real_tool = dossiers.join("real-tool");
    std::fs::create_dir_all(&real_tool).unwrap_or_else(|e| panic!("mkdir: {e}"));
    std::fs::write(real_tool.join("README.md"), "# Real\n")
        .unwrap_or_else(|e| panic!("write readme: {e}"));

    let cache_path = dir.join(".srx/dossier-cache.json");
    let cache = DossierCache::default();
    cache
        .save(&cache_path)
        .unwrap_or_else(|e| panic!("cache save: {e}"));

    #[cfg(unix)]
    {
        use srx_dossier::audit::collect_dossier_paths;
        use std::os::unix::fs::PermissionsExt;
        let meta =
            std::fs::symlink_metadata(&cache_path).unwrap_or_else(|e| panic!("stat cache: {e}"));
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        let sym_dir = dossiers.join("sym-tool");
        std::os::unix::fs::symlink(&real_tool, &sym_dir)
            .unwrap_or_else(|e| panic!("symlink dir: {e}"));
        let sym_readme_dir = dossiers.join("sym-readme");
        std::fs::create_dir_all(&sym_readme_dir).unwrap_or_else(|e| panic!("mkdir sym: {e}"));
        std::os::unix::fs::symlink(
            real_tool.join("README.md"),
            sym_readme_dir.join("README.md"),
        )
        .unwrap_or_else(|e| panic!("symlink readme: {e}"));
        let collected = collect_dossier_paths(&dossiers).unwrap_or_else(|e| panic!("collect: {e}"));
        assert_eq!(collected.len(), 1);
        assert!(collected[0].ends_with("real-tool/README.md"));

        let sym_cache = dir.join("sym-cache.json");
        std::os::unix::fs::symlink(&cache_path, &sym_cache)
            .unwrap_or_else(|e| panic!("symlink cache: {e}"));
        assert!(cache.save(&sym_cache).is_err());
        assert!(DossierCache::load(&sym_cache).repos.is_empty());
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn research_block_sanitizes_untrusted_github_metadata_and_scaffold_and_json_caps() {
    use srx_dossier::json::MAX_JSON_VALUES;
    use srx_dossier::model::ResearchFacts;
    use srx_dossier::scaffold::{ScaffoldOptions, scaffold_dossier};

    let facts = ResearchFacts {
        slug: "demo".to_owned(),
        upstream_url: "https://github.com/org/demo".to_owned(),
        upstream_repo: Some("org/demo".to_owned()),
        spdx_license: Some("MIT\n`<script>`".to_owned()),
        latest_release: Some("v1.0\u{202E}|`evil`".to_owned()),
        default_branch: None,
        latest_commit: None,
        stars: Some(12),
        open_issues: None,
        archived: false,
        pushed_at: Some("2026-12-23T00:00:00Z".to_owned()),
        description: None,
        homepage: None,
        last_verified: "2026-12-23".to_owned(),
        method: "github-api".to_owned(),
        etag: None,
        release_etag: None,
    };
    let block = facts.render_block();
    assert!(!block.contains("<script>"), "got {block}");
    assert!(!block.contains('\u{202E}'), "got {block}");
    assert!(!block.contains("`evil`"), "got {block}");

    let tmp = std::env::temp_dir().join(format!("srx-dossier-scaf-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    for (slug, repo, title) in [
        ("-bad", None, None),
        ("ok-tool", Some("../evil".to_owned()), None),
        ("ok-tool", None, Some("Bad\"Title".to_owned())),
        ("ok-tool", None, Some("Bad\u{202E}Title".to_owned())),
    ] {
        let opts = ScaffoldOptions {
            slug: slug.to_owned(),
            verdict: "Supersede".to_owned(),
            track: "Track 1".to_owned(),
            repo,
            title,
            offline: true,
        };
        assert!(scaffold_dossier(&tmp, &opts).is_err());
    }
    let _ = std::fs::remove_dir_all(&tmp);

    let big_array = format!("[{}]", vec!["0"; MAX_JSON_VALUES + 5].join(","));
    assert!(JsonValue::parse(&big_array).is_err());
}
