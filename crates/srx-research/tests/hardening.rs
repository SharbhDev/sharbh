#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_research::fetch::{
    MAX_FETCH_URL_BYTES, fetch_paper, validate_domain_slug, validate_fetch_url,
};
use srx_research::model::{
    Adjudication, GradeConfidence, Liveness, PaperRecord, SharbhRelation, SourceChannel, TrustTier,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use srx_research::model::CACHE_DIR_REL_PATH;

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-research-harden-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir failed: {e}"));
    dir
}

fn sample_paper(domain: &str, pdf_url: &str) -> PaperRecord {
    PaperRecord {
        canonical_id: "arxiv:2401.00001".to_owned(),
        pinned_id: "2401.00001v1".to_owned(),
        channel: SourceChannel::Arxiv,
        title: "Sample".to_owned(),
        authors: vec!["Author".to_owned()],
        published: "2024-01-01".to_owned(),
        venue: "arXiv".to_owned(),
        peer_reviewed: false,
        primary_category: "cs.CR".to_owned(),
        abs_url: "https://arxiv.org/abs/2401.00001v1".to_owned(),
        pdf_url: Some(pdf_url.to_owned()),
        doi: None,
        code_url: None,
        domain: domain.to_owned(),
        subdomain: "hardening".to_owned(),
        sharbh_components: vec!["srx-research".to_owned()],
        target_artifacts: vec!["specs/verify.md".to_owned()],
        relation: SharbhRelation::Validate,
        trust_tier: TrustTier::T2,
        adjudication: Adjudication::Preprint,
        liveness: Liveness::Active,
        grade_confidence: GradeConfidence::Moderate,
        confidence_domains: vec!["security".to_owned()],
        summary: "Test paper".to_owned(),
        claims: Vec::new(),
        limitations: "None".to_owned(),
        cache_pdf_sha256: None,
        cache_text_sha256: None,
        admitted_on: "2024-01-02".to_owned(),
    }
}

#[test]
fn validate_fetch_url_enforces_https_public_host_and_bounds() {
    assert!(validate_fetch_url("https://arxiv.org/pdf/2401.00001.pdf").is_ok());

    let oversized = format!("https://arxiv.org/{}", "a".repeat(MAX_FETCH_URL_BYTES));
    for bad in [
        "",
        "http://arxiv.org/pdf/2401.00001.pdf",
        "file:///etc/passwd",
        "-K/etc/passwd",
        "https://127.0.0.1/x",
        "https://169.254.169.254/latest",
        "https://10.0.0.1/x",
        "https://100.64.0.1/x",
        "https://[::1]/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://[fc00::1]/x",
        "https://[fe80::1]/x",
        "https://localhost/x",
        "https://foo.local/x",
        "https://user@arxiv.org/x",
        "https://arxiv.org/a\u{202E}pdf",
        "https://arxiv.org/a\u{0085}pdf",
        "https://arxiv.org/a\\b",
        &oversized,
    ] {
        assert!(
            validate_fetch_url(bad).is_err(),
            "expected reject for: {bad}"
        );
    }
}

#[test]
fn validate_domain_slug_enforces_single_segment_lowercase_ascii() {
    assert!(validate_domain_slug("agent-security").is_ok());
    assert!(validate_domain_slug("dom_1").is_ok());
    for bad in ["", "../escape", "a/b", "a\\b", "Agent", "a..b"] {
        assert!(
            validate_domain_slug(bad).is_err(),
            "expected reject for domain: {bad}"
        );
    }
}

#[test]
fn fetch_paper_rejects_bad_domain_ssrf_and_symlink_cache_without_curl() {
    let dir = temp_dir("fetch");
    assert!(
        fetch_paper(
            &dir,
            &sample_paper("../escape", "https://arxiv.org/pdf/2401.00001.pdf")
        )
        .is_err()
    );
    assert!(
        fetch_paper(
            &dir,
            &sample_paper("agent-security", "http://arxiv.org/pdf/2401.00001.pdf")
        )
        .is_err()
    );
    assert!(
        fetch_paper(
            &dir,
            &sample_paper("agent-security", "https://127.0.0.1/evil.pdf")
        )
        .is_err()
    );

    #[cfg(unix)]
    {
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));
        let cache_root = dir.join(CACHE_DIR_REL_PATH);
        std::fs::create_dir_all(cache_root.parent().unwrap_or(&dir))
            .unwrap_or_else(|e| panic!("mkdir .srx: {e}"));
        std::os::unix::fs::symlink(&outside, &cache_root)
            .unwrap_or_else(|e| panic!("symlink cache_root: {e}"));
        assert!(
            fetch_paper(
                &dir,
                &sample_paper("agent-security", "https://arxiv.org/pdf/2401.00001.pdf")
            )
            .is_err()
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn json_rejects_non_finite_and_oversized_and_symlink_jsonl() {
    use srx_research::json::{JsonValue, MAX_JSON_BYTES};

    assert!(JsonValue::parse("1e309").is_err());
    assert!(JsonValue::parse("-1e309").is_err());

    let big = format!("\"{}\"", "a".repeat(MAX_JSON_BYTES + 1));
    assert!(JsonValue::parse(&big).is_err());

    #[cfg(unix)]
    {
        use srx_research::json::{append_jsonl, read_jsonl};
        let dir = temp_dir("jsonl-symlink");
        let outside = dir.join("outside.jsonl");
        std::fs::write(&outside, b"{}\n").unwrap_or_else(|e| panic!("write outside: {e}"));
        let link = dir.join("receipts.jsonl");
        std::os::unix::fs::symlink(&outside, &link)
            .unwrap_or_else(|e| panic!("symlink receipts: {e}"));
        let val = JsonValue::empty_object();
        assert!(append_jsonl(&link, &val).is_err());
        assert!(read_jsonl(&link).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn yaml_bounds_depth_and_fixes_single_quote_comments() {
    use srx_research::yaml::{MAX_YAML_DEPTH, parse_yaml};

    let mut deep = String::new();
    for i in 0..=MAX_YAML_DEPTH + 4 {
        for _ in 0..i {
            deep.push(' ');
        }
        deep.push_str(&format!("k{i}:\n"));
    }
    assert!(parse_yaml(&deep).is_err());

    let parsed = parse_yaml("a: '' # empty\nb: 'it''s' # comment\nc: 'x''' # trailing quote\n")
        .unwrap_or_else(|e| panic!("parse_yaml failed: {e}"));
    assert_eq!(parsed.get_str("a"), Some(""));
    assert_eq!(parsed.get_str("b"), Some("it's"));
    assert_eq!(parsed.get_str("c"), Some("x'"));

    assert!(parse_yaml("bad: 'unterminated\n").is_err());
    assert!(parse_yaml("bad: 'a' trailing\n").is_err());
}

#[test]
fn catalog_and_render_reject_traversal_slug_and_symlink_writes() {
    use srx_research::json::JsonValue;
    use srx_research::model::{CATALOG_SCHEMA, Catalog, DomainSpec};
    use srx_research::render::render_all;

    let mut bad_domain = JsonValue::empty_object();
    bad_domain.set("slug", JsonValue::String("../escape".to_owned()));
    bad_domain.set("title", JsonValue::String("Bad".to_owned()));
    bad_domain.set("scope", JsonValue::String("Bad".to_owned()));
    assert!(DomainSpec::from_json(&bad_domain).is_err());

    let mut paper = sample_paper("agent-security", "https://arxiv.org/pdf/2401.00001.pdf");
    paper.title = "Title {with} braces\nand newline".to_owned();
    let cat = Catalog {
        schema: CATALOG_SCHEMA.to_owned(),
        updated: "2026-01-01".to_owned(),
        domains: vec![DomainSpec {
            slug: "agent-security".to_owned(),
            title: "Agent Security".to_owned(),
            specs: Vec::new(),
            adrs: Vec::new(),
            components: vec!["srx-research".to_owned()],
            scope: "Test".to_owned(),
            axes: Vec::new(),
        }],
        swept: Vec::new(),
        papers: vec![paper],
        rejected: Vec::new(),
    };
    let rendered = render_all(&cat, "0.0.1");
    let bib = rendered
        .files
        .get("research/references.bib")
        .unwrap_or_else(|| panic!("missing references.bib"));
    assert!(bib.contains("\\{with\\}"));
    assert!(bib.contains("braces and newline"));

    #[cfg(unix)]
    {
        use srx_research::render::write_rendered_views;
        let dir = temp_dir("render-symlink");
        let outside = dir.join("outside.md");
        std::fs::write(&outside, b"untouched\n").unwrap_or_else(|e| panic!("write outside: {e}"));
        let research = dir.join("research");
        std::fs::create_dir_all(&research).unwrap_or_else(|e| panic!("mkdir research: {e}"));
        std::os::unix::fs::symlink(&outside, research.join("README.md"))
            .unwrap_or_else(|e| panic!("symlink README: {e}"));
        assert!(write_rendered_views(&dir, &cat, "0.0.1").is_err());
        let after =
            std::fs::read_to_string(&outside).unwrap_or_else(|e| panic!("read outside: {e}"));
        assert_eq!(after, "untouched\n");

        let bad_cat = Catalog {
            domains: vec![DomainSpec {
                slug: "../escape".to_owned(),
                title: "Bad".to_owned(),
                specs: Vec::new(),
                adrs: Vec::new(),
                components: Vec::new(),
                scope: "Bad".to_owned(),
                axes: Vec::new(),
            }],
            ..cat.clone()
        };
        assert!(write_rendered_views(&dir, &bad_cat, "0.0.1").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(unix)]
#[test]
fn check_repo_skips_symlink_dir_loop_in_research() {
    use srx_research::check::check_repo;
    use srx_research::model::{CATALOG_REL_PATH, CATALOG_SCHEMA, Catalog, DomainSpec};
    use srx_research::render::write_rendered_views;

    let dir = temp_dir("research-loop");
    std::fs::write(dir.join("VERSION"), b"0.0.1\n")
        .unwrap_or_else(|e| panic!("write VERSION: {e}"));
    let cat = Catalog {
        schema: CATALOG_SCHEMA.to_owned(),
        updated: "2026-01-01".to_owned(),
        domains: vec![DomainSpec {
            slug: "agent-security".to_owned(),
            title: "Agent Security".to_owned(),
            specs: Vec::new(),
            adrs: Vec::new(),
            components: vec!["srx-research".to_owned()],
            scope: "Test".to_owned(),
            axes: Vec::new(),
        }],
        swept: Vec::new(),
        papers: Vec::new(),
        rejected: Vec::new(),
    };
    cat.save(&dir.join(CATALOG_REL_PATH))
        .unwrap_or_else(|e| panic!("save catalog: {e}"));
    write_rendered_views(&dir, &cat, "0.0.1").unwrap_or_else(|e| panic!("write views: {e}"));
    std::os::unix::fs::symlink(dir.join("research"), dir.join("research/loop"))
        .unwrap_or_else(|e| panic!("symlink loop: {e}"));

    let res = check_repo(&dir, true);
    assert!(
        res.is_ok(),
        "check_repo should not recurse into symlink loop: {res:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn deep_research_ssrf_json_yaml_render_cli_and_fifo_hardening() {
    use srx_research::json::{JsonValue, MAX_JSON_NODES};
    use srx_research::model::{CATALOG_SCHEMA, Catalog, DomainSpec};
    use srx_research::render::render_all;
    use srx_research::yaml::{parse_yaml, to_yaml_pretty};
    use std::process::Command;

    // 1. SSRF URL validation: non-canonical numeric IPv4, reserved IPv4/IPv6, zone ID, bad port, invisible chars.
    for bad in [
        "https://2130706433/x",
        "https://0x7f000001/x",
        "https://0177.0.0.1/x",
        "https://127.1/x",
        "https://0.0.0.0/x",
        "https://198.18.0.1/x",
        "https://240.0.0.1/x",
        "https://[fe80::1%lo0]/x",
        "https://[64:ff9b::127.0.0.1]/x",
        "https://arxiv.org:0/x",
        "https://arxiv.org:abc/x",
        "https://arxiv.org/a\u{200B}b",
        "https://arxiv.org/a\u{E0001}b",
    ] {
        assert!(
            validate_fetch_url(bad).is_err(),
            "expected SSRF/URL rejection for {bad:?}"
        );
    }
    assert!(validate_fetch_url("https://arxiv.org:443/pdf/2401.00001.pdf").is_ok());

    // 2. JSON node cap and float range checks.
    let many_nodes = format!("[{}]", vec!["0"; MAX_JSON_NODES + 1].join(","));
    assert!(JsonValue::parse(&many_nodes).is_err());

    let fobj = JsonValue::parse(r#"{"big_pos":1e30,"big_neg":-1e30,"ok":42.0}"#)
        .unwrap_or_else(|e| panic!("parse float obj: {e}"));
    assert_eq!(fobj.get_i64("big_pos"), None);
    assert_eq!(fobj.get_i64("big_neg"), None);
    assert_eq!(fobj.get_u64("big_pos"), None);
    assert_eq!(fobj.get_u64("big_neg"), None);
    assert_eq!(fobj.get_i64("ok"), Some(42));
    assert_eq!(fobj.get_u64("ok"), Some(42));

    // 3. YAML round-trip for BiDi, C1, soft hyphen, and non-BMP Tag char via UTF-16 surrogate pair.
    let tricky = "a\u{202E}b\u{0085}c\u{00AD}d\u{E0001}e";
    let mut obj = JsonValue::empty_object();
    obj.set("text", JsonValue::String(tricky.to_owned()));
    let yaml = to_yaml_pretty(&obj);
    assert!(!yaml.contains('\u{202E}'));
    assert!(!yaml.contains('\u{0085}'));
    assert!(!yaml.contains('\u{00AD}'));
    assert!(!yaml.contains('\u{E0001}'));
    let reparsed = parse_yaml(&yaml).unwrap_or_else(|e| panic!("reparse yaml: {e}"));
    assert_eq!(reparsed.get_str("text"), Some(tricky));

    // 4. render_all strips ANSI CSI/OSC and invisible format chars across table, Mermaid, and BibTeX.
    let mut paper = sample_paper("agent-security", "https://arxiv.org/pdf/2401.00001.pdf");
    paper.title = "Good\x1b[31m\x1b]0;evil\x07\u{200B}\u{E0001}Title".to_owned();
    let cat = Catalog {
        schema: CATALOG_SCHEMA.to_owned(),
        updated: "2026-12-23".to_owned(),
        domains: vec![DomainSpec {
            slug: "agent-security".to_owned(),
            title: "Agent\x1b[31m\u{200B} Security".to_owned(),
            specs: Vec::new(),
            adrs: Vec::new(),
            components: vec!["srx-research".to_owned()],
            scope: "Test".to_owned(),
            axes: Vec::new(),
        }],
        swept: Vec::new(),
        papers: vec![paper],
        rejected: Vec::new(),
    };
    let rendered = render_all(&cat, "0.0.1");
    let readme = rendered
        .files
        .get("research/README.md")
        .unwrap_or_else(|| panic!("missing README.md"));
    let bib = rendered
        .files
        .get("research/references.bib")
        .unwrap_or_else(|| panic!("missing references.bib"));
    for doc in [readme, bib] {
        assert!(!doc.contains('\x1b'));
        assert!(!doc.contains("31m"));
        assert!(!doc.contains('\u{200B}'));
        assert!(!doc.contains('\u{E0001}'));
    }
    assert!(bib.contains("GoodTitle"));
    assert!(readme.contains("Agent Security"));

    // 5. CLI rejects --version --extra and sanitizes ANSI/ZWSP/Tag from ERROR stderr.
    let bin = env!("CARGO_BIN_EXE_srx-research");
    let ver_extra = Command::new(bin)
        .args(["--version", "--extra"])
        .output()
        .unwrap_or_else(|e| panic!("spawn --version: {e}"));
    assert!(!ver_extra.status.success());

    let dirty_cmd = Command::new(bin)
        .arg("bad\x1b[31m\u{200B}\u{E0001}cmd")
        .output()
        .unwrap_or_else(|e| panic!("spawn dirty cmd: {e}"));
    assert!(!dirty_cmd.status.success());
    let stderr = String::from_utf8_lossy(&dirty_cmd.stderr);
    assert!(!stderr.contains('\x1b'));
    assert!(!stderr.contains("31m"));
    assert!(!stderr.contains('\u{200B}'));
    assert!(!stderr.contains('\u{E0001}'));

    #[cfg(unix)]
    {
        use srx_research::json::{append_jsonl, read_jsonl};

        let dir = temp_dir("fifo-cli");
        let fifo_jsonl = dir.join("receipts.jsonl");
        let st1 = Command::new("mkfifo").arg(&fifo_jsonl).status();
        if let Ok(s) = st1
            && s.success()
        {
            let started = std::time::Instant::now();
            assert!(append_jsonl(&fifo_jsonl, &JsonValue::empty_object()).is_err());
            assert!(read_jsonl(&fifo_jsonl).is_err());
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
        }

        let target = dir.join("real.json");
        std::fs::write(&target, b"{}").unwrap_or_else(|e| panic!("write target: {e}"));
        let sym = dir.join("sym.json");
        std::os::unix::fs::symlink(&target, &sym)
            .unwrap_or_else(|e| panic!("symlink sym.json: {e}"));
        let sym_out = Command::new(bin)
            .args([
                "admit",
                "--repo",
                &dir.to_string_lossy(),
                "--file",
                &sym.to_string_lossy(),
            ])
            .output()
            .unwrap_or_else(|e| panic!("spawn admit sym: {e}"));
        assert!(!sym_out.status.success());

        let fifo_admit = dir.join("admit.json");
        let st2 = Command::new("mkfifo").arg(&fifo_admit).status();
        if let Ok(s) = st2
            && s.success()
        {
            let started = std::time::Instant::now();
            let fifo_out = Command::new(bin)
                .args([
                    "admit",
                    "--repo",
                    &dir.to_string_lossy(),
                    "--file",
                    &fifo_admit.to_string_lossy(),
                ])
                .output()
                .unwrap_or_else(|e| panic!("spawn admit fifo: {e}"));
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            assert!(!fifo_out.status.success());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
