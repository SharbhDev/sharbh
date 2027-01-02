use sha2::{Digest, Sha256};
use srx_lint::{
    DefaultSteLinter, DictSourceOrigin, ExternalDictPolicy, LintError, SteGlossary, SteLinter,
};
use std::collections::BTreeSet;

#[test]
fn v_test_04_detects_all_four_ste_violations_with_exact_offsets()
-> Result<(), Box<dyn std::error::Error>> {
    let linter = DefaultSteLinter::default();
    let prose = "We don't utilize the daemon while compiling this long descriptive sentence that keeps adding extra words until it reaches well beyond the strict twenty-five word limit here.";
    let diags = linter.lint_document(
        "doc.md",
        prose,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;

    let rule_ids: BTreeSet<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
    assert!(
        rule_ids.contains("STE-001"),
        "missing contraction diagnostic"
    );
    assert!(
        rule_ids.contains("STE-002"),
        "missing filler verb diagnostic"
    );
    assert!(
        rule_ids.contains("STE-003"),
        "missing progressive -ing diagnostic"
    );
    assert!(
        rule_ids.contains("STE-004"),
        "missing sentence length diagnostic"
    );

    for d in &diags {
        let slice = &prose[d.start.0 as usize..d.end.0 as usize];
        assert_eq!(slice.trim(), d.excerpt.trim());
    }
    Ok(())
}

#[test]
fn clean_twin_and_code_fences_and_technical_names_pass() -> Result<(), Box<dyn std::error::Error>> {
    let linter = DefaultSteLinter::default();
    let mut glossary = SteGlossary::default();
    glossary.technical_names.insert("Compiling".to_owned());

    let clean =
        "Run the daemon. Compiling finishes fast.\n\n```rust\nlet x = \"don't utilize\";\n```\n";
    let diags =
        linter.lint_document("clean.md", clean, &glossary, &ExternalDictPolicy::default())?;
    assert!(diags.is_empty(), "unexpected diagnostics: {diags:?}");
    Ok(())
}

#[test]
fn v_test_05_rejects_untrusted_origin_dict_path() {
    let linter = DefaultSteLinter::default();
    let policy = ExternalDictPolicy {
        dict_path: Some("/tmp/evil.dict".into()),
        expected_sha256: None,
        source_origin: DictSourceOrigin::None,
    };
    let err = linter.lint_document("a.md", "Run tests.", &SteGlossary::default(), &policy);
    assert!(matches!(err, Err(LintError::UntrustedDictPath(_))));
}

#[cfg(unix)]
#[test]
fn v_test_06_rejects_symlink_and_digest_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-lint-dict-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let dict_file = dir.join("asd.dict");
    let link_file = dir.join("asd-link.dict");
    std::fs::write(&dict_file, b"sample-user-dict")?;
    std::os::unix::fs::symlink(&dict_file, &link_file)?;

    let linter = DefaultSteLinter::default();
    let sym_err = linter.lint_document(
        "a.md",
        "Run tests.",
        &SteGlossary::default(),
        &ExternalDictPolicy {
            dict_path: Some(link_file),
            expected_sha256: None,
            source_origin: DictSourceOrigin::CliFlag,
        },
    );
    assert!(matches!(sym_err, Err(LintError::UntrustedDictPath(_))));

    let bad_hash_err = linter.lint_document(
        "a.md",
        "Run tests.",
        &SteGlossary::default(),
        &ExternalDictPolicy {
            dict_path: Some(dict_file.clone()),
            expected_sha256: Some([0xAA; 32]),
            source_origin: DictSourceOrigin::CliFlag,
        },
    );
    assert!(matches!(bad_hash_err, Err(LintError::DictDigestMismatch)));

    let mut hasher = Sha256::new();
    hasher.update(b"sample-user-dict");
    let mut ok_hash = [0u8; 32];
    ok_hash.copy_from_slice(&hasher.finalize());
    let ok = linter.lint_document(
        "a.md",
        "Run tests.",
        &SteGlossary::default(),
        &ExternalDictPolicy {
            dict_path: Some(dict_file),
            expected_sha256: Some(ok_hash),
            source_origin: DictSourceOrigin::UserGlobalConfig,
        },
    );
    assert!(ok.is_ok());

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn oversize_external_dictionary_rejected() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("srx-lint-big-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let big = dir.join("oversize.dict");
    let file = std::fs::File::create(&big)?;
    file.set_len(16 * 1024 * 1024 + 1)?;
    drop(file);

    let linter = DefaultSteLinter::default();
    let res = linter.lint_document(
        "a.md",
        "Run tests.",
        &SteGlossary::default(),
        &ExternalDictPolicy {
            dict_path: Some(big),
            expected_sha256: None,
            source_origin: DictSourceOrigin::CliFlag,
        },
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(matches!(res, Err(LintError::UntrustedDictPath(_))));
    Ok(())
}

#[test]
fn markdown_link_targets_are_masked_and_preserve_byte_offsets()
-> Result<(), Box<dyn std::error::Error>> {
    let linter = DefaultSteLinter::default();
    let line = "See [guide](../docs/using-stuff.md#section) and utilize the daemon.";
    let diags = linter.lint_document(
        "doc.md",
        line,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    assert_eq!(diags.len(), 1, "unexpected diagnostics: {diags:?}");
    let d = &diags[0];
    assert_eq!(d.rule_id, "STE-002");
    assert_eq!(d.excerpt, "utilize");
    assert_eq!(&line[d.start.0 as usize..d.end.0 as usize], "utilize");
    Ok(())
}

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-lint-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        panic!("mkdir failed: {e}");
    }
    dir
}

#[test]
fn v_test_04_multibyte_utf8_and_crlf_exact_byte_offsets() -> Result<(), Box<dyn std::error::Error>>
{
    let linter = DefaultSteLinter::default();
    let prose = "Café ☠ 日本語 🚀.\r\nWe don\u{2019}t utilize the daemon.\r\nThe file was written by the worker.\r\nUpdate the daemon queue buffer pool counter now.\r\nThis tool is blazingly fast.\r\n";
    let diags = linter.lint_document(
        "utf8.md",
        prose,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    let rule_ids: BTreeSet<&str> = diags.iter().map(|d| d.rule_id.as_str()).collect();
    for expected in ["STE-001", "STE-002", "STE-006", "STE-007", "STE-008"] {
        assert!(
            rule_ids.contains(expected),
            "missing rule {expected} in {diags:?}"
        );
    }
    for d in &diags {
        let s = d.start.0 as usize;
        let e = d.end.0 as usize;
        assert!(prose.is_char_boundary(s) && prose.is_char_boundary(e));
        assert_eq!(&prose[s..e], d.excerpt);
    }
    Ok(())
}

#[test]
fn v_test_05_repo_config_dict_path_ignored_with_audit_event() {
    use srx_lint::{
        DictAuditCode, DictSourceOrigin, ExternalDictCandidates, resolve_external_dict_policy,
        resolve_policy_with_repo_toml,
    };
    use std::path::PathBuf;

    let repo_toml = "[lint]\nasd_dict_path = \"/tmp/evil.dict\"\n";
    let res = resolve_policy_with_repo_toml(None, None, None, None, repo_toml);
    assert_eq!(res.policy, ExternalDictPolicy::default());
    assert_eq!(res.policy.source_origin, DictSourceOrigin::None);
    assert_eq!(res.audit_events.len(), 1);
    assert_eq!(res.audit_events[0].code, DictAuditCode::UntrustedDictPath);
    assert_eq!(res.audit_events[0].source, "repo_config");
    assert_eq!(
        res.audit_events[0].rejected_path.as_deref(),
        Some("/tmp/evil.dict")
    );

    // Precedence: CliFlag > UserGlobalConfig; repo config still emits audit event.
    let res_cli = resolve_external_dict_policy(&ExternalDictCandidates {
        cli_path: Some(PathBuf::from("/opt/cli.dict")),
        cli_sha256: None,
        user_global_path: Some(PathBuf::from("/opt/user.dict")),
        user_global_sha256: None,
        repo_config_path: Some(PathBuf::from("/tmp/repo.dict")),
        repo_config_sha256: None,
    });
    assert_eq!(res_cli.policy.source_origin, DictSourceOrigin::CliFlag);
    assert_eq!(
        res_cli.policy.dict_path.as_deref(),
        Some(std::path::Path::new("/opt/cli.dict"))
    );
    assert_eq!(res_cli.audit_events.len(), 1);

    // Relative UserGlobalConfig path rejected against CWD shadowing.
    let rel_err = srx_lint::load_external_dict(&ExternalDictPolicy {
        dict_path: Some(PathBuf::from("asd.dict")),
        expected_sha256: None,
        source_origin: DictSourceOrigin::UserGlobalConfig,
    });
    assert!(matches!(rel_err, Err(LintError::UntrustedDictPath(_))));

    // expected_sha256 without dict_path rejected.
    let orphan_sha = srx_lint::load_external_dict(&ExternalDictPolicy {
        dict_path: None,
        expected_sha256: Some([0x11; 32]),
        source_origin: DictSourceOrigin::CliFlag,
    });
    assert!(matches!(orphan_sha, Err(LintError::UntrustedDictPath(_))));
}

#[test]
fn v_test_06_external_dict_rules_and_rejections() -> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("ext-rules");
    let dict_path = dir.join("custom.dict");
    let body = b"# sample user dictionary\nblazingly\n!legacy => modern\n";
    std::fs::write(&dict_path, body)?;

    let mut hasher = Sha256::new();
    hasher.update(body);
    let mut sha = [0u8; 32];
    sha.copy_from_slice(&hasher.finalize());

    let linter = DefaultSteLinter::default();
    let diags = linter.lint_document(
        "a.md",
        "Keep blazingly fast legacy checks.",
        &SteGlossary::default(),
        &ExternalDictPolicy {
            dict_path: Some(dict_path),
            expected_sha256: Some(sha),
            source_origin: DictSourceOrigin::CliFlag,
        },
    )?;
    assert_eq!(diags.len(), 1, "expected only legacy banned: {diags:?}");
    assert_eq!(diags[0].rule_id, "STE-002");
    assert_eq!(diags[0].excerpt, "legacy");
    assert_eq!(diags[0].suggestion.as_deref(), Some("Use 'modern'."));

    // TOML external dict format.
    let toml_path = dir.join("custom.toml");
    let toml_body = "schema_version = 1\nbanned_terms = [\"oldword\"]\n";
    std::fs::write(&toml_path, toml_body)?;
    let diags_toml = linter.lint_document(
        "b.md",
        "Remove oldword now.",
        &SteGlossary::default(),
        &ExternalDictPolicy {
            dict_path: Some(toml_path),
            expected_sha256: None,
            source_origin: DictSourceOrigin::CliFlag,
        },
    )?;
    assert_eq!(diags_toml.len(), 1);
    assert_eq!(diags_toml[0].rule_id, "STE-002");

    // NUL byte rejected.
    let nul_path = dir.join("nul-byte.dict");
    std::fs::write(&nul_path, b"good\0bad\n")?;
    let nul_res = srx_lint::load_external_dict(&ExternalDictPolicy {
        dict_path: Some(nul_path),
        expected_sha256: None,
        source_origin: DictSourceOrigin::CliFlag,
    });
    assert!(matches!(nul_res, Err(LintError::GlossaryParseError(_))));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

struct InertLinter;

impl SteLinter for InertLinter {
    fn lint_document(
        &self,
        _rel_path: &str,
        _content: &str,
        _glossary: &SteGlossary,
        _ext_dict: &ExternalDictPolicy,
    ) -> Result<Vec<srx_lint::SteDiagnostic>, LintError> {
        Ok(Vec::new())
    }
}

#[test]
fn two_halves_self_test_covers_all_eight_rules_and_inert_detector()
-> Result<(), Box<dyn std::error::Error>> {
    let report = srx_lint::run_two_halves_self_test(&DefaultSteLinter::default())?;
    assert!(report.passed, "self-test failed: {report:?}");
    assert!(report.inert_code.is_none());
    assert_eq!(report.rules.len(), 8);
    for rule in &report.rules {
        assert!(rule.passed, "rule {} failed: {rule:?}", rule.rule_id);
        assert!(rule.planted_positive_caught);
        assert!(rule.clean_twin_passed);
        assert!(rule.offsets_exact);
    }

    let inert = srx_lint::run_two_halves_self_test(&InertLinter)?;
    assert!(!inert.passed);
    assert_eq!(
        inert.inert_code.as_deref(),
        Some("STANDALONE_INSTRUMENT_INERT")
    );
    Ok(())
}

#[test]
fn workspace_ste_glossary_multiword_terms_and_precedence() -> Result<(), Box<dyn std::error::Error>>
{
    let glossary_path = std::path::Path::new("../../.srx/ste-glossary.toml");
    let glossary = srx_lint::load_glossary_file(glossary_path)?;
    assert_eq!(glossary.schema_version, 1);

    // Multi-word banned terms trigger STE-002 and glossary preferred_replacements wins.
    let linter = DefaultSteLinter::default();
    let prose = "Ensure the Safety Capsule runs in order to verify DESIGN.md prior to release.";
    let diags = linter.lint_document("doc.md", prose, &glossary, &ExternalDictPolicy::default())?;
    let hits: Vec<(&str, &str, Option<&str>)> = diags
        .iter()
        .map(|d| {
            (
                d.rule_id.as_str(),
                d.excerpt.as_str(),
                d.suggestion.as_deref(),
            )
        })
        .collect();
    assert!(
        hits.contains(&("STE-002", "Ensure", Some("Use 'make sure'."))),
        "missing glossary precedence hit: {hits:?}"
    );
    assert!(
        hits.contains(&("STE-002", "in order to", Some("Use 'to'."))),
        "missing multi-word 'in order to': {hits:?}"
    );
    assert!(
        hits.contains(&("STE-002", "prior to", Some("Use 'before'."))),
        "missing multi-word 'prior to': {hits:?}"
    );

    // Schema version > 1 rejected.
    let bad_schema = srx_lint::parse_glossary_toml("schema_version = 99\n");
    assert!(matches!(bad_schema, Err(LintError::GlossaryParseError(_))));

    // Contraction cannot be suppressed by untrusted repo technical_names.
    let mut poisoned = SteGlossary::default();
    poisoned.technical_names.insert("don't".to_owned());
    let p_diags = linter.lint_document(
        "p.md",
        "We don't skip checks.",
        &poisoned,
        &ExternalDictPolicy::default(),
    )?;
    assert!(p_diags.iter().any(|d| d.rule_id == "STE-001"));
    Ok(())
}

#[test]
fn markdown_masking_preserves_length_and_runs_linearly() -> Result<(), Box<dyn std::error::Error>> {
    let doc = concat!(
        "---\ntitle: don't utilize\n---\n",
        "<!-- don't\nutilize -->\n",
        "````markdown\n```rust\ndon't utilize\n```\n````\n",
        "Header | Col\n--- | ---\ndon't | utilize\n\n",
        "Double tick ``don't ` utilize`` stays masked.\n",
        "Stray tick ` does not hide utilize here.\n",
        "> Quoted don't check.\n",
        "See [wiki](https://en.wikipedia.org/wiki/Rust_(lang)) and bare https://example.com/utilize.\n",
    );
    let masked = srx_lint::mask_markdown_document(doc);
    assert_eq!(masked.len(), doc.len());

    let linter = DefaultSteLinter::default();
    let diags = linter.lint_document(
        "mask.md",
        doc,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    let excerpts: Vec<&str> = diags.iter().map(|d| d.excerpt.as_str()).collect();
    assert!(
        excerpts.contains(&"utilize"),
        "missing unmasked utilize: {excerpts:?}"
    );
    assert!(
        excerpts.contains(&"don't"),
        "missing quoted don't: {excerpts:?}"
    );
    // Exactly two live violations: "utilize" after stray tick and "don't" in blockquote.
    assert_eq!(diags.len(), 2, "unexpected diagnostics: {diags:?}");

    // Adversarial O(N) link-masking DoS input finishes quickly.
    let evil = "](".repeat(20_000);
    let started = std::time::Instant::now();
    let evil_masked = srx_lint::mask_markdown_document(&evil);
    assert_eq!(evil_masked.len(), evil.len());
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "masking took too long: {:?}",
        started.elapsed()
    );
    Ok(())
}

#[test]
fn sarif_2_1_0_export_is_valid_and_deterministic() -> Result<(), Box<dyn std::error::Error>> {
    let linter = DefaultSteLinter::default();
    let prose = "Line one.\nWe don't utilize it.\n";
    let diags = linter.lint_document(
        "guide.md",
        prose,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    let mut sources = std::collections::BTreeMap::new();
    sources.insert("guide.md".to_owned(), prose);
    let s1 = srx_lint::to_sarif_json_with_sources(&diags, &sources)?;
    let s2 = srx_lint::to_sarif_json_with_sources(&diags, &sources)?;
    assert_eq!(s1, s2);
    let val: serde_json::Value = serde_json::from_str(&s1)?;
    assert_eq!(val["version"], "2.1.0");
    assert_eq!(
        val["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .map(Vec::len),
        Some(8)
    );
    assert_eq!(
        val["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        2
    );
    assert!(val["runs"][0]["results"][0]["partialFingerprints"]["srxLint/v1"].is_string());
    Ok(())
}

#[cfg(unix)]
#[test]
fn fifo_and_directory_are_rejected_without_blocking() -> Result<(), Box<dyn std::error::Error>> {
    let dir = unique_temp_dir("fifo");
    let fifo = dir.join("pipe.dict");
    let status = std::process::Command::new("mkfifo").arg(&fifo).status()?;
    assert!(status.success());

    let started = std::time::Instant::now();
    let res = srx_lint::load_external_dict(&ExternalDictPolicy {
        dict_path: Some(fifo),
        expected_sha256: None,
        source_origin: DictSourceOrigin::CliFlag,
    });
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(matches!(res, Err(LintError::UntrustedDictPath(_))));

    let dir_res = srx_lint::load_external_dict(&ExternalDictPolicy {
        dict_path: Some(dir.clone()),
        expected_sha256: None,
        source_origin: DictSourceOrigin::CliFlag,
    });
    assert!(matches!(dir_res, Err(LintError::UntrustedDictPath(_))));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn wave2_security_dos_and_rule_regressions() -> Result<(), Box<dyn std::error::Error>> {
    use srx_lint::{DictAuditCode, parse_lint_dict_config_toml, resolve_policy_with_repo_toml};

    let linter = DefaultSteLinter::default();

    // 1. Abbreviation check finishes quickly on long repeated inputs.
    let abbr_spam = "e.g. ".repeat(5_000);
    let started = std::time::Instant::now();
    let _ = linter.lint_document(
        "abbr.md",
        &abbr_spam,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "abbreviation check took too long: {:?}",
        started.elapsed()
    );

    // 2. HTML comment opener inside inline code does not mask later prose.
    let code_comment = "Use `<!--` to open a comment.\n\nWe don't utilize it.";
    let cc_diags = linter.lint_document(
        "cc.md",
        code_comment,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    let cc_excerpts: BTreeSet<&str> = cc_diags.iter().map(|d| d.excerpt.as_str()).collect();
    assert!(
        cc_excerpts.contains("don't") && cc_excerpts.contains("utilize"),
        "expected unmasked violations after inline code: {cc_diags:?}"
    );

    // 3. Bare URL trims trailing sentence punctuation so sentence boundary stays intact.
    let bare_url = "Visit https://example.com. Next sentence.";
    let masked_url = srx_lint::mask_markdown_document(bare_url);
    assert!(
        masked_url.contains(". Next"),
        "trailing period was masked: {masked_url:?}"
    );

    // 4. Prose starting with `[Note]:` is not masked as a Markdown reference link definition.
    let note_line = "[Note]: We don't utilize it.";
    let note_diags = linter.lint_document(
        "note.md",
        note_line,
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    let note_excerpts: BTreeSet<&str> = note_diags.iter().map(|d| d.excerpt.as_str()).collect();
    assert!(
        note_excerpts.contains("don't") && note_excerpts.contains("utilize"),
        "note line was masked: {note_diags:?}"
    );

    // 5. Repo technical_verbs cannot suppress built-in STE-002 filler verbs.
    let mut tv_poison = SteGlossary::default();
    tv_poison.technical_verbs.insert("utilize".to_owned());
    let tv_diags = linter.lint_document(
        "tv.md",
        "We utilize the daemon.",
        &tv_poison,
        &ExternalDictPolicy::default(),
    )?;
    assert!(
        tv_diags
            .iter()
            .any(|d| d.rule_id == "STE-002" && d.excerpt == "utilize"),
        "technical_verbs suppressed STE-002: {tv_diags:?}"
    );

    // 6. Strict repo config parsing rejects non-table [lint] and non-string asd_dict_sha256.
    assert!(parse_lint_dict_config_toml("lint = \"bad\"\n").is_err());
    assert!(parse_lint_dict_config_toml("[lint]\nasd_dict_sha256 = 123\n").is_err());

    let res_non_table = resolve_policy_with_repo_toml(None, None, None, None, "lint = \"bad\"\n");
    assert!(
        res_non_table
            .audit_events
            .iter()
            .any(|e| e.code == DictAuditCode::UntrustedDictPath),
        "missing audit event for non-table [lint]: {res_non_table:?}"
    );

    let res_empty_path =
        resolve_policy_with_repo_toml(None, None, None, None, "[lint]\nasd_dict_path = \"\"\n");
    assert!(
        res_empty_path
            .audit_events
            .iter()
            .any(|e| e.code == DictAuditCode::UntrustedDictPath),
        "missing audit event for empty asd_dict_path: {res_empty_path:?}"
    );

    let res_non_str =
        resolve_policy_with_repo_toml(None, None, None, None, "[lint]\nasd_dict_path = 42\n");
    assert!(
        res_non_str
            .audit_events
            .iter()
            .any(|e| e.code == DictAuditCode::UntrustedDictPath),
        "missing audit event for non-string asd_dict_path: {res_non_str:?}"
    );

    // 7. "bikeshedding" triggers STE-008 before STE-003.
    let style_diags = linter.lint_document(
        "style.md",
        "Stop bikeshedding now.",
        &SteGlossary::default(),
        &ExternalDictPolicy::default(),
    )?;
    assert!(
        style_diags
            .iter()
            .any(|d| d.rule_id == "STE-008" && d.excerpt == "bikeshedding"),
        "expected STE-008 for bikeshedding: {style_diags:?}"
    );

    // 8. SARIF output declares unicodeCodePoints columnKind.
    let sarif_json = srx_lint::to_sarif_json(&style_diags)?;
    let sarif_val: serde_json::Value = serde_json::from_str(&sarif_json)?;
    assert_eq!(sarif_val["runs"][0]["columnKind"], "unicodeCodePoints");

    Ok(())
}

#[test]
fn hardening_rejects_zero_dict_sha256_and_bidi_glossary_terms()
-> Result<(), Box<dyn std::error::Error>> {
    use srx_lint::{load_external_dict, parse_glossary_toml};
    let dir = std::env::temp_dir().join(format!("srx-lint-hardening-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let dict_path = dir.join("dict.txt");
    std::fs::write(&dict_path, "validterm\n")?;

    // All-zero expected_sha256 fails closed.
    let zero_policy = ExternalDictPolicy {
        dict_path: Some(dict_path),
        expected_sha256: Some([0u8; 32]),
        source_origin: DictSourceOrigin::CliFlag,
    };
    assert!(matches!(
        load_external_dict(&zero_policy),
        Err(LintError::DictDigestMismatch)
    ));

    // BiDi override characters rejected in glossary TOML and line dictionaries.
    let bidi_toml = "schema_version = 1\ntechnical_names = [\"bad\u{202E}term\"]\n";
    assert!(matches!(
        parse_glossary_toml(bidi_toml),
        Err(LintError::GlossaryParseError(_))
    ));
    let bidi_dict = dir.join("bidi.txt");
    std::fs::write(&bidi_dict, "good\u{2066}term\n")?;
    let bidi_policy = ExternalDictPolicy {
        dict_path: Some(bidi_dict),
        expected_sha256: None,
        source_origin: DictSourceOrigin::CliFlag,
    };
    assert!(matches!(
        load_external_dict(&bidi_policy),
        Err(LintError::GlossaryParseError(_))
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn sentence_boundary_after_closing_emphasis_and_quotes() -> Result<(), Box<dyn std::error::Error>> {
    let linter = DefaultSteLinter::default();
    let length_diags = |prose: &str| -> Result<Vec<String>, LintError> {
        let diags = linter.lint_document(
            "len.md",
            prose,
            &SteGlossary::default(),
            &ExternalDictPolicy::default(),
        )?;
        Ok(diags
            .into_iter()
            .filter(|d| d.rule_id == "STE-004" || d.rule_id == "STE-005")
            .map(|d| format!("{} {}", d.rule_id, d.message))
            .collect())
    };
    // 22 words. Each sample has 4 + 22 = 26 words in total.
    let tail = "The daemon reads the file from disk and writes the result to the log \
                when the job stops at the end today.";

    for lead in [
        "**Keep the cache small.**",
        "*Keep the cache small.*",
        "_Keep the cache small._",
        "__Keep the cache small.__",
        "\u{201C}Keep the cache small.\u{201D}",
        "\u{2018}Keep the cache small.\u{2019}",
        "**\u{201C}Keep the cache small!\u{201D}**",
        "**(Keep the cache small?)**",
    ] {
        let prose = format!("{lead} {tail}\n");
        let found = length_diags(&prose)?;
        assert!(
            found.is_empty(),
            "false sentence length for {prose:?}: {found:?}"
        );
    }

    // 18 words. The list item has 4 + 18 = 22 words in total (procedural limit: 20).
    let list_item = "- **Keep the cache small.** The daemon reads the file from disk and \
                     writes the result to the log when the job stops.\n";
    let found = length_diags(list_item)?;
    assert!(
        found.is_empty(),
        "false STE-005 for {list_item:?}: {found:?}"
    );

    // Positive control: a real 30-word sentence inside emphasis still fires.
    let long = "**The daemon reads the file from disk and writes the result to the log \
                when the job stops at the end of the day and then the daemon stops too.** Next.\n";
    let found = length_diags(long)?;
    assert_eq!(
        found,
        vec!["STE-004 Sentence has 30 words (limit: 25).".to_owned()],
        "expected one STE-004 for {long:?}"
    );

    // Abbreviation and decimal control: `_e.g._` and `2.5` do not split the sentence.
    let abbr = "Use a short flag, _e.g._ the fast flag, and set the limit to 2.5 seconds \
                so the daemon reads the file and writes the result to the log today.\n";
    let found = length_diags(abbr)?;
    assert_eq!(
        found,
        vec!["STE-004 Sentence has 29 words (limit: 25).".to_owned()],
        "expected one STE-004 for {abbr:?}"
    );
    Ok(())
}

#[test]
fn sentence_boundary_after_no_before_a_word() -> Result<(), Box<dyn std::error::Error>> {
    let linter = DefaultSteLinter::default();
    let length_diags = |prose: &str| -> Result<Vec<String>, LintError> {
        let diags = linter.lint_document(
            "len.md",
            prose,
            &SteGlossary::default(),
            &ExternalDictPolicy::default(),
        )?;
        Ok(diags
            .into_iter()
            .filter(|d| d.rule_id == "STE-004" || d.rule_id == "STE-005")
            .map(|d| format!("{} {}", d.rule_id, d.message))
            .collect())
    };
    // 22 words.
    let tail = "the daemon reads the file from disk and writes the result to the log \
                when the job stops at the end today.";

    // `no.` before a word ends the sentence: 6 + 22 words are two sentences.
    for lead in ["Set the retry flag to no.", "Set the retry flag to No."] {
        let upper = format!("{}{}", tail[..1].to_ascii_uppercase(), &tail[1..]);
        let prose = format!("{lead} {upper}\n");
        assert_eq!(length_diags(&prose)?, Vec::<String>::new(), "{prose}");
    }

    // `No.` before a digit stays an abbreviation: 5 + 22 words are one sentence.
    let prose = format!("Read entry No. 5 and {tail}\n");
    assert_eq!(
        length_diags(&prose)?,
        vec!["STE-004 Sentence has 27 words (limit: 25).".to_owned()],
        "{prose}"
    );
    Ok(())
}
