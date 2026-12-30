//! Security hardening regression tests for `srx-editor` confined filesystem search reads.

use srx_editor::{FsWorkspaceSource, WorkspaceFileRead, WorkspaceSearchSource};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "srx-editor-harden-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
    dir
}

#[test]
fn fs_workspace_source_rejects_bidi_and_traversal_paths() {
    let root = temp_dir("bidi");
    fs::write(root.join("ok.rs"), b"fn main() {}\n").unwrap_or_else(|e| panic!("write ok.rs: {e}"));

    let src = FsWorkspaceSource::new(&root).unwrap_or_else(|e| panic!("new source: {e}"));
    assert_eq!(
        src.read_file_capped("src/\u{202E}ok.rs", 1024),
        WorkspaceFileRead::NotFoundOrDenied
    );
    assert_eq!(
        src.read_file_capped("../secret", 1024),
        WorkspaceFileRead::NotFoundOrDenied
    );
    assert_eq!(
        src.read_file_capped("/etc/passwd", 1024),
        WorkspaceFileRead::NotFoundOrDenied
    );

    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn fs_workspace_source_blocks_symlink_files_dirs_and_gitignore() {
    use std::os::unix::fs::symlink;

    let base = temp_dir("symlinks");
    let root = base.join("ws");
    let outside = base.join("outside");
    fs::create_dir_all(&root).unwrap_or_else(|e| panic!("mkdir ws: {e}"));
    fs::create_dir_all(&outside).unwrap_or_else(|e| panic!("mkdir outside: {e}"));

    let ok_file = root.join("ok.rs");
    fs::write(&ok_file, b"fn ok() {}\n").unwrap_or_else(|e| panic!("write ok.rs: {e}"));
    let outside_file = outside.join("secret.txt");
    fs::write(&outside_file, b"secret").unwrap_or_else(|e| panic!("write secret.txt: {e}"));
    let outside_ignore = outside.join("ignore");
    fs::write(&outside_ignore, b"*.rs\n").unwrap_or_else(|e| panic!("write ignore: {e}"));

    symlink(&outside_file, root.join("link.txt"))
        .unwrap_or_else(|e| panic!("symlink link.txt: {e}"));
    symlink(&outside, root.join("linkdir")).unwrap_or_else(|e| panic!("symlink linkdir: {e}"));
    symlink(&outside_ignore, root.join(".gitignore"))
        .unwrap_or_else(|e| panic!("symlink .gitignore: {e}"));

    let src = FsWorkspaceSource::new(&root).unwrap_or_else(|e| panic!("new source: {e}"));
    let walk = src
        .walk_candidates(100)
        .unwrap_or_else(|e| panic!("walk_candidates: {e}"));
    assert!(walk.skipped_symlinks >= 2);
    assert!(walk.gitignore_files.is_empty());
    assert!(walk.candidates.iter().any(|c| c.rel_path == "ok.rs"));

    assert_eq!(
        src.read_file_capped("link.txt", 1024),
        WorkspaceFileRead::SkippedSymlink
    );
    assert_eq!(
        src.read_file_capped("linkdir/secret.txt", 1024),
        WorkspaceFileRead::SkippedSymlink
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn notebook_sanitizes_osc_dcs_c1_bidi_mixed_case_schemes_deep_tags_and_gates_kernel_name() {
    use srx_editor::{MAX_OUTPUTS_PER_CELL, NotebookDocument, NotebookError, NotebookTrustGrant};

    let repeated_scripts = "<script></script>".repeat(5_000);
    let evil_output = format!(
        "A\x1b]52;c;c2VjcmV0\x07B\x1bP1$q\x1b\\C\u{009B}31mD\u{009D}osc\u{009C}E\u{202E}F \
         JavaScript:alert(1) DATA:TEXT/HTML,<svg>x</svg> java\u{200B}script:boom \
         <style>body{{color:red}}</style><svg><text>svgtxt</text></svg>{repeated_scripts}Z"
    );
    let mut outputs = vec![serde_json::json!({ "data": { "text/html": [evil_output] } })];
    for i in 0..99 {
        outputs.push(serde_json::json!({ "text": [format!("line-{i}")] }));
    }
    let ipynb = serde_json::json!({
        "nbformat": 4,
        "metadata": { "kernelspec": { "name": "python3" } },
        "cells": [{
            "id": "c\u{202E}1",
            "cell_type": "code",
            "source": ["1+1"],
            "outputs": outputs,
        }]
    })
    .to_string();

    let doc = NotebookDocument::parse_ipynb(&ipynb).unwrap_or_else(|e| panic!("parse ipynb: {e}"));
    assert_eq!(doc.cells[0].id, "c1");
    assert_eq!(doc.cells[0].outputs.len(), MAX_OUTPUTS_PER_CELL);
    let out = &doc.cells[0].outputs[0];
    assert!(out.ansi_stripped);
    assert!(out.html_stripped);
    for forbidden in [
        "c2VjcmV0",
        "osc",
        "\u{202E}",
        "\u{009B}",
        "\x1b",
        "alert(1)",
        "boom",
        "color:red",
        "svgtxt",
        "<script>",
    ] {
        assert!(
            !out.text.contains(forbidden),
            "notebook output leaked {forbidden:?}: {}",
            out.text
        );
    }
    assert!(out.text.contains('A') && out.text.contains('Z'));

    // Invalid kernelspec names fail closed.
    for bad_kernel in ["../evil", "-flag", "py\u{202E}3", "a/b", ""] {
        let bad_nb = serde_json::json!({
            "nbformat": 4,
            "metadata": { "kernelspec": { "name": bad_kernel } },
            "cells": []
        })
        .to_string();
        assert!(
            matches!(
                NotebookDocument::parse_ipynb(&bad_nb),
                Err(NotebookError::InvalidFormat { .. })
            ),
            "expected InvalidFormat for kernelspec {bad_kernel:?}"
        );
    }

    // Control/BiDi in trust grant issuer fails closed; unknown fields rejected by serde.
    let bad_grant = NotebookTrustGrant {
        notebook_blake3: doc.content_blake3,
        granted_by: "op\u{202E}admin".to_owned(),
        issued_at_ns: 1,
        expires_at_ns: 100,
    };
    assert!(matches!(
        doc.authorize_kernel_spawn(Some(&bad_grant), 10),
        Err(NotebookError::InvalidFormat { .. })
    ));

    let zero_digest_grant = NotebookTrustGrant {
        notebook_blake3: [0u8; 32],
        granted_by: "sarvex".to_owned(),
        issued_at_ns: 1,
        expires_at_ns: 100,
    };
    assert!(matches!(
        doc.authorize_kernel_spawn(Some(&zero_digest_grant), 10),
        Err(NotebookError::TrustDigestMismatch)
    ));

    let extra_json = r#"{"notebook_blake3":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"granted_by":"a","issued_at_ns":1,"expires_at_ns":2,"extra":true}"#;
    assert!(serde_json::from_str::<NotebookTrustGrant>(extra_json).is_err());
}

#[test]
fn markdown_handles_deep_repeated_html_tags_zero_width_schemes_and_new_tex_primitives() {
    use srx_editor::{MarkdownError, parse_safe_markdown, sanitize_latex_expr};

    let repeated_svgs = "<svg>evil</svg>".repeat(5_000);
    let md = format!(
        "start {repeated_svgs} <math><mtext>mbody</mtext></math> [x](java\u{200B}script:alert(1)) end"
    );
    let doc = parse_safe_markdown(&md);
    let rendered = format!("{:?}", doc.blocks);
    assert!(rendered.contains("start") && rendered.contains("end"));
    assert!(!rendered.contains("evil"));
    assert!(!rendered.contains("mbody"));
    assert!(!rendered.contains("alert(1)"));

    for bad_tex in [
        "\\url{java\u{200B}script:alert(1)}",
        r"\newread\myin",
        r"\verbatiminput{/etc/passwd}",
        r"\lstinputlisting{/etc/shadow}",
    ] {
        assert!(
            matches!(
                sanitize_latex_expr(bad_tex),
                Err(MarkdownError::BlockedTexCommand { .. } | MarkdownError::BlockedTexUrl)
            ),
            "expected TeX reject for {bad_tex:?}"
        );
    }
}

#[test]
fn tabular_jsonc_test_explorer_and_fs_source_hardening_guards() {
    use srx_editor::{
        JsonEditError, JsonFieldSchema, JsoncDocument, MAX_JSONC_BYTES, TabularDelimiter,
        parse_lcov, parse_tabular_window,
    };

    let csv = "h\n\"\u{FEFF}=CMD|x\"\n\"\u{200B}=1+1\"\n\"\u{00A0}+1\"\n\"\n=1\"\n\"|calc\"\n";
    let win = parse_tabular_window(csv, TabularDelimiter::Csv, 0, 10)
        .unwrap_or_else(|e| panic!("tabular parse: {e}"));
    assert_eq!(win.rows.len(), 5);
    for row in &win.rows {
        assert!(
            row[0].formula_neutralized && row[0].display.starts_with('\''),
            "expected neutralization for {:?}",
            row[0].raw
        );
    }

    let deep = format!("{}{}{}", "[".repeat(70), "0", "]".repeat(70));
    assert!(matches!(
        JsoncDocument::parse(&deep),
        Err(JsonEditError::DepthExceeded)
    ));
    let mut doc =
        JsoncDocument::parse(r#"{"a": 1}"#).unwrap_or_else(|e| panic!("parse jsonc: {e}"));
    let huge_val = format!("\"{}\"", "x".repeat(MAX_JSONC_BYTES + 1));
    assert!(matches!(
        doc.set_path(&["a"], &huge_val, None),
        Err(JsonEditError::TooLarge)
    ));
    assert!(serde_json::from_str::<JsonFieldSchema>(
        r#"{"expected_kind":"String","min_int":null,"max_int":null,"max_str_len":null,"extra":1}"#
    )
    .is_err());

    let lcov = "SF:../../src/a\u{202E}b\u{200B}.rs\nLF:4\nLH:2\nend_of_record\n";
    let parsed = parse_lcov(lcov).unwrap_or_else(|e| panic!("parse lcov: {e}"));
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].file_path, "src/ab.rs");

    assert!(FsWorkspaceSource::new("/tmp/ws\u{202E}dir").is_err());
    assert!(FsWorkspaceSource::new("/tmp/ws\u{200B}dir").is_err());
    let root = temp_dir("rel-bounds");
    let src = FsWorkspaceSource::new(&root).unwrap_or_else(|e| panic!("new source: {e}"));
    let too_long = "a/".repeat(2_100);
    assert_eq!(
        src.read_file_capped(&too_long, 1024),
        WorkspaceFileRead::NotFoundOrDenied
    );
    assert_eq!(
        src.read_file_capped("src/\u{200B}ok.rs", 1024),
        WorkspaceFileRead::NotFoundOrDenied
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn markdown_hardening_blocks_multiline_active_html_entities_and_href_options() {
    use srx_editor::{MarkdownError, parse_safe_markdown, sanitize_latex_expr};

    let multiline = concat!(
        "start\n",
        "<script>\n",
        "# not a heading\n",
        "alert(1)\n",
        "</script >\n",
        "<style>\n",
        "body{color:red}\n",
        "</style>\n",
        "<svg>\n",
        "<text>evil</text>\n",
        "</svg>\n",
        "<math>\n",
        "<mi>hidden</mi>\n",
        "</math>\n",
        "end\n",
    );
    let parsed = parse_safe_markdown(multiline);
    let rendered = format!("{:?}", parsed.blocks);
    assert!(rendered.contains("start"));
    assert!(rendered.contains("end"));
    assert!(!rendered.contains("not a heading"));
    assert!(!rendered.contains("alert(1)"));
    assert!(!rendered.contains("body{color:red}"));
    assert!(!rendered.contains("evil"));
    assert!(!rendered.contains("hidden"));

    let entities = parse_safe_markdown(
        "[a](&#106;avascript:alert(1)) [b](java&#x09;script:alert(2)) metadata:value",
    );
    let ent_rendered = format!("{:?}", entities.blocks);
    assert!(!ent_rendered.contains("alert(1)"));
    assert!(!ent_rendered.contains("alert(2)"));
    assert!(ent_rendered.contains("[blocked-scheme]"));
    assert!(ent_rendered.contains("metadata:value"));

    assert!(matches!(
        sanitize_latex_expr(r"\href[pdfnewwindow=true]{javascript:alert(1)}{click}"),
        Err(MarkdownError::BlockedTexUrl)
    ));
    assert!(matches!(
        sanitize_latex_expr(r"\htmlstyle{color:red}{x}"),
        Err(MarkdownError::BlockedTexCommand { .. })
    ));
}

#[test]
fn jsonc_token_pasting_and_formatter_policy_hardening() {
    use srx_editor::{
        FormatterError, FormatterSandboxPolicy, JsoncDocument, build_formatter_sandbox_plan,
        formatter_for_extension,
    };

    assert!(JsoncDocument::parse(r#"{"a": 1/*c*/2}"#).is_err());

    let base_policy = FormatterSandboxPolicy::default();
    assert!(base_policy.validate().is_ok());

    let mut bad_tier = base_policy;
    bad_tier.sandbox_tier = 1;
    assert!(matches!(
        bad_tier.validate(),
        Err(FormatterError::InvalidSandboxPolicy { .. })
    ));

    let mut bad_net = base_policy;
    bad_net.zero_network = false;
    assert!(matches!(
        bad_net.validate(),
        Err(FormatterError::InvalidSandboxPolicy { .. })
    ));

    let mut bad_ro = base_policy;
    bad_ro.read_only_repo = false;
    assert!(matches!(
        bad_ro.validate(),
        Err(FormatterError::InvalidSandboxPolicy { .. })
    ));

    let mut bad_timeout = base_policy;
    bad_timeout.timeout_ms = 0;
    assert!(matches!(
        bad_timeout.validate(),
        Err(FormatterError::InvalidSandboxPolicy { .. })
    ));

    assert!(formatter_for_extension("rs\u{202E}").is_none());
    assert!(formatter_for_extension("rs ").is_none());

    let err = build_formatter_sandbox_plan("bad\x1b\u{202E}id", 10, false, false);
    if let Err(FormatterError::UnknownPreset { preset_id }) = err {
        assert!(!preset_id.contains('\x1b'));
        assert!(!preset_id.contains('\u{202E}'));
    } else {
        panic!("expected UnknownPreset, got {err:?}");
    }
}

#[test]
fn editor_pass2_invisibles_fs_git_reserved_formatter_and_modeline_hardening() {
    use srx_editor::{
        FormatterSandboxPolicy, formatter_for_extension, parse_modeline, parse_safe_markdown,
    };

    // U+3164 Hangul filler and U+E0001 tag char blocked in FsWorkspaceSource and stripped in Markdown.
    let root = temp_dir("pass2");
    let src = FsWorkspaceSource::new(&root).unwrap_or_else(|e| panic!("new source: {e}"));
    for bad in [
        "src/a\u{3164}b.rs",
        "src/a\u{E0001}b.rs",
        ".git/config",
        "CON",
        "src/nul.txt",
        "src/trail.",
        " src/a.rs",
        "src/a.rs ",
    ] {
        assert_eq!(
            src.read_file_capped(bad, 1024),
            WorkspaceFileRead::NotFoundOrDenied,
            "expected deny for {bad:?}"
        );
    }
    let md_doc = parse_safe_markdown("hello\u{3164}\u{E0001}world");
    let md_rendered = format!("{:?}", md_doc.blocks);
    assert!(!md_rendered.contains('\u{3164}'));
    assert!(!md_rendered.contains('\u{E0001}'));

    // FormatterSandboxPolicy denies unknown JSON fields and formatter_for_extension rejects "..rs"/"".
    assert!(
        serde_json::from_str::<FormatterSandboxPolicy>(
            r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000,"extra":1}"#
        )
        .is_err()
    );
    assert_eq!(formatter_for_extension("rs").map(|p| p.id), Some("rustfmt"));
    assert_eq!(
        formatter_for_extension(".rs").map(|p| p.id),
        Some("rustfmt")
    );
    assert!(formatter_for_extension("..rs").is_none());
    assert!(formatter_for_extension("").is_none());

    // Modeline rejects U+E0001, leading-zero ts=04, and flag-prefixed ft=--exec.
    assert_eq!(
        parse_modeline(&["// vim: set ts=2\u{E0001} et:"], &[]).tab_size,
        None
    );
    assert_eq!(parse_modeline(&["// vim: set ts=04:"], &[]).tab_size, None);
    assert_eq!(
        parse_modeline(&["// vim: set ft=--exec:"], &[]).language,
        None
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn tabular_formatter_and_test_explorer_batch_n_hardening() {
    use srx_editor::{
        FormatterError, FormatterSandboxPolicy, MAX_TABULAR_COLS, MAX_TEST_ID_BYTES,
        TabularDelimiter, TabularError, TestCaseNode, TestCaseStatus, TestExplorerModel,
        build_formatter_sandbox_plan, formatter_for_extension, parse_lcov,
        parse_llvm_json_coverage, parse_tabular_window,
    };

    // Tabular ANSI/C1/OSC/ESC/Tag/filler formula-injection prefixes are neutralized.
    let csv = concat!(
        "h\n",
        "\"\x1b[31m=CMD\"\n",
        "\"\u{009B}31m+1\"\n",
        "\"\x1b]0;title\x07-1\"\n",
        "\"\x1bM@SUM\"\n",
        "\"\u{E0061}=1\"\n",
        "\"\u{3164}=1\"\n",
    );
    let win = parse_tabular_window(csv, TabularDelimiter::Csv, 0, 10)
        .unwrap_or_else(|e| panic!("tabular parse: {e}"));
    assert_eq!(win.rows.len(), 6);
    for row in &win.rows {
        assert!(
            row[0].formula_neutralized && row[0].display.starts_with('\''),
            "expected formula neutralization for {:?}",
            row[0].raw
        );
    }

    // Trailing delimiter at EOF cannot exceed MAX_TABULAR_COLS.
    let trailing_overflow = "a,".repeat(MAX_TABULAR_COLS);
    assert!(matches!(
        parse_tabular_window(&trailing_overflow, TabularDelimiter::Csv, 0, 10),
        Err(TabularError::TooManyColumns)
    ));

    // FormatterSandboxPolicy validates on both construction and serde deserialization.
    assert!(FormatterSandboxPolicy::new(2, true, true, 1024, 1000).is_ok());
    assert!(FormatterSandboxPolicy::new(1, true, true, 1024, 1000).is_err());
    for bad_json in [
        r#"{"sandbox_tier":1,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000}"#,
        r#"{"sandbox_tier":2,"zero_network":false,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000}"#,
        r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":false,"max_stdin_bytes":1024,"timeout_ms":1000}"#,
        r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":0,"timeout_ms":1000}"#,
        r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":0}"#,
        r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":100000}"#,
        r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000,"extra":1}"#,
    ] {
        assert!(
            serde_json::from_str::<FormatterSandboxPolicy>(bad_json).is_err(),
            "expected policy rejection for {bad_json}"
        );
    }
    let valid_json = r#"{"sandbox_tier":2,"zero_network":true,"read_only_repo":true,"max_stdin_bytes":1024,"timeout_ms":1000}"#;
    assert!(serde_json::from_str::<FormatterSandboxPolicy>(valid_json).is_ok());

    let err = build_formatter_sandbox_plan("\x1b[31mbad\x1b[0m\u{E0061}", 10, false, false);
    if let Err(FormatterError::UnknownPreset { preset_id }) = err {
        assert_eq!(preset_id, "bad");
    } else {
        panic!("expected UnknownPreset, got {err:?}");
    }
    for bad_ext in [
        "..rs",
        "rs.",
        "foo.bar.rs",
        ".d.ts",
        "../rs",
        "\x1b[31mrs",
        "rs\u{E0061}",
    ] {
        assert!(
            formatter_for_extension(bad_ext).is_none(),
            "expected extension rejection for {bad_ext:?}"
        );
    }

    // Test Explorer strips ANSI/C1/OSC/Tag/filler and Windows drive prefixes, and skips empty paths.
    let lcov = concat!(
        "SF:../..\nLF:2\nLH:1\nend_of_record\n",
        "SF:C:\nLF:2\nLH:1\nend_of_record\n",
        "SF:\\\\?\\D:\\src\\\x1b[31ma\x1b[0m\u{E0061}\u{3164}.rs\nLF:4\nLH:2\nend_of_record\n",
        "SF:\x1b]0;evil\x07\u{009B}31msrc/b.rs\nLF:2\nLH:2\nend_of_record\n",
    );
    let parsed_lcov = parse_lcov(lcov).unwrap_or_else(|e| panic!("lcov parse: {e}"));
    assert_eq!(parsed_lcov.len(), 2);
    assert_eq!(parsed_lcov[0].file_path, "src/a.rs");
    assert_eq!(parsed_lcov[1].file_path, "src/b.rs");

    let llvm = r#"{"data":[{"files":[
        {"filename":"C:/../..","summary":{"lines":{"count":5,"covered":1}}},
        {"filename":"C:\\src\\lib.rs","summary":{"lines":{"count":10,"covered":8}}}
    ]}]}"#;
    let parsed_llvm = parse_llvm_json_coverage(llvm).unwrap_or_else(|e| panic!("llvm parse: {e}"));
    assert_eq!(parsed_llvm.len(), 1);
    assert_eq!(parsed_llvm[0].file_path, "src/lib.rs");

    let mut explorer = TestExplorerModel::new();
    for bad_id in [
        "".to_owned(),
        "\u{200B}\x1b[31m".to_owned(),
        "x".repeat(MAX_TEST_ID_BYTES + 1),
    ] {
        explorer.upsert_case(TestCaseNode {
            id: bad_id,
            suite: "s".to_owned(),
            name: "n".to_owned(),
            file_path: "src/a.rs".to_owned(),
            line: 1,
            status: TestCaseStatus::Failed,
            duration_ms: 1,
        });
    }
    assert!(explorer.filter(None, "").is_empty());

    explorer.upsert_case(TestCaseNode {
        id: "\x1b[31mcase-1\x1b[0m\u{202E}".to_owned(),
        suite: "suite\x1b]0;x\x07".to_owned(),
        name: "test\u{E0061}1".to_owned(),
        file_path: "C:\\src\\\x1b[32mmain.rs\x1b[0m".to_owned(),
        line: 3,
        status: TestCaseStatus::Failed,
        duration_ms: 5,
    });
    let cases = explorer.filter(Some(TestCaseStatus::Failed), "case-1");
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].id, "case-1");
    assert_eq!(cases[0].suite, "suite");
    assert_eq!(cases[0].name, "test1");
    assert_eq!(cases[0].file_path, "src/main.rs");
}

fn regex_spans(text: &str, pattern: &str) -> Vec<(u64, u64)> {
    let buf = srx_editor::RopeBuffer::from_str(text);
    srx_editor::find_regex_in_buffer(&buf, pattern, true, 100)
        .unwrap_or_else(|e| panic!("find {pattern}: {e}"))
        .iter()
        .map(|m| (m.range.start.0, m.range.end.0))
        .collect()
}

#[test]
fn find_regex_in_buffer_keeps_full_match_that_crosses_window_end() {
    let w = srx_editor::REGEX_WINDOW_OVERLAP_BYTES;
    // The `a` run crosses the first window end at `2 * w`.
    let (run_start, run_end) = (w + w / 2, 2 * w + w / 4);
    let mut text = "b".repeat(4 * w);
    text.replace_range(run_start..run_end, &"a".repeat(run_end - run_start));
    assert_eq!(
        regex_spans(&text, "a+"),
        vec![(run_start as u64, run_end as u64)]
    );
}

#[test]
fn find_regex_in_buffer_returns_no_overlapping_match_at_window_start() {
    let w = srx_editor::REGEX_WINDOW_OVERLAP_BYTES;
    // The `a` run crosses the second window start at `w`.
    let (run_start, run_end) = (w - 1000, w + 1000);
    let mut text = "b".repeat(4 * w);
    text.replace_range(run_start..run_end, &"a".repeat(run_end - run_start));
    assert_eq!(
        regex_spans(&text, "a+"),
        vec![(run_start as u64, run_end as u64)]
    );
}

#[test]
fn find_regex_in_buffer_no_spurious_word_boundary_at_window_start() {
    let w = srx_editor::REGEX_WINDOW_OVERLAP_BYTES;
    // `foo` starts at the second window start `w`, directly after an `x`.
    let mut text = "x".repeat(3 * w);
    text.replace_range(w..w + 3, "foo");
    assert_eq!(regex_spans(&text, r"\bfoo"), Vec::<(u64, u64)>::new());
    assert_eq!(regex_spans(&text, r"(?m)^foo"), Vec::<(u64, u64)>::new());
    assert_eq!(
        regex_spans(&text, "xfoo"),
        vec![(w as u64 - 1, w as u64 + 3)]
    );
}

#[test]
fn find_regex_in_buffer_restarts_window_at_long_match_start() {
    let w = srx_editor::REGEX_WINDOW_OVERLAP_BYTES;
    // The run starts in the first half of window 0 and crosses its end, so the scan restarts.
    let (run_start, run_end) = (w / 2, 2 * w + w / 4);
    let mut text = "b".repeat(4 * w);
    text.replace_range(run_start..run_end, &"a".repeat(run_end - run_start));
    assert_eq!(
        regex_spans(&text, "a+"),
        vec![(run_start as u64, run_end as u64)]
    );
}

#[test]
fn find_regex_in_buffer_end_anchor_restarts_stay_bounded() {
    let w = srx_editor::REGEX_WINDOW_OVERLAP_BYTES;
    // An odd-length end-anchored pattern can match from every other byte of the `a` run.
    let text = "a".repeat(4 * w + 16 * 1024);
    for pattern in ["a(?:aa)*$", r".(?:..)*\z"] {
        let started = std::time::Instant::now();
        let spans = regex_spans(&text, pattern);
        let elapsed = started.elapsed();
        assert_eq!(
            spans.last().map(|s| s.1),
            Some(text.len() as u64),
            "{pattern}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "{pattern} took {elapsed:?}"
        );
    }
}
