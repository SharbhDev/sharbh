#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

use srx_flow::guard::redact_secrets;
use srx_flow::report::{MAX_INPUT_BYTES, scan_secret_residue, sha256_hex};
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(unix)]
use srx_flow::lock::{FlowLock, HOLDER_FILE_NAME, LOCK_FILE_NAME};
#[cfg(unix)]
use srx_flow::report::{file_report, validate_report};

fn unique_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("srx-flow-hard-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    if let Err(e) = fs::create_dir_all(&dir) {
        panic!("create temp dir failed: {e}");
    }
    dir
}

#[test]
fn pure_rust_sha256_matches_fips_180_4_vectors() {
    assert_eq!(
        sha256_hex(b""),
        Ok("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned())
    );
    assert_eq!(
        sha256_hex(b"abc"),
        Ok("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned())
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        Ok("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1".to_owned())
    );
    let one_million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha256_hex(&one_million_a),
        Ok("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0".to_owned())
    );
}

#[test]
fn secret_residue_and_redaction_boundary_and_pqc_coverage() {
    assert!(scan_secret_residue("identifier_ghp_notasecret").is_empty());
    assert!(scan_secret_residue("docs mention ghp_ ").is_empty());
    assert!(!scan_secret_residue("token=ghp_real1234").is_empty());

    for secret in [
        "ASIA1234567890ABCDEF",
        "ghr_token123",
        "xoxa-bot123",
        "xoxs-leg123",
        "sk_live_abc123",
        "rk_live_xyz789",
        "SRX-PQC-SK1:deadbeef",
        "SRX-PQC-WRAP1:cafebabe",
    ] {
        let hits = scan_secret_residue(&format!("key={secret}"));
        assert!(
            !hits.is_empty(),
            "expected scan_secret_residue to flag {secret}"
        );
        let redacted = redact_secrets(&format!("key={secret}"));
        assert!(
            redacted.contains("[REDACTED]"),
            "expected redact_secrets to redact {secret}, got {redacted}"
        );
        assert!(
            !redacted.contains("deadbeef") && !redacted.contains("cafebabe"),
            "PQC secret leaked in {redacted}"
        );
    }
}

#[cfg(unix)]
#[test]
fn offline_report_and_flow_lock_reject_symlinks() {
    let dir = unique_dir("symlink");
    let target_file = dir.join("keep.md");
    if let Err(e) = fs::write(&target_file, b"ORIGINAL") {
        panic!("write target: {e}");
    }
    let valid_bug = r#"{
  "schema": "sharbh.report/v1",
  "title": "Sample bug",
  "surface": "cli",
  "symptom_kind": "wrong-result",
  "os": "macos aarch64",
  "steps": ["Run command"],
  "expected": "Exit 0",
  "actual": "Exit 1"
}"#;
    let validated = match validate_report(&dir, valid_bug) {
        Ok(v) => v,
        Err(e) => panic!("validate_report: {e}"),
    };

    // Symlinked .md offline output path fails closed.
    let link_md = dir.join("out.md");
    if let Err(e) = std::os::unix::fs::symlink(&target_file, &link_md) {
        panic!("symlink md: {e}");
    }
    assert!(
        file_report(
            &dir,
            valid_bug,
            &validated.body_sha256,
            None,
            Some(&link_md)
        )
        .is_err()
    );
    let kept = match fs::read(&target_file) {
        Ok(b) => b,
        Err(e) => panic!("read target: {e}"),
    };
    assert_eq!(kept, b"ORIGINAL");

    // Symlinked offline output directory fails closed.
    let real_dir = dir.join("real-out");
    if let Err(e) = fs::create_dir_all(&real_dir) {
        panic!("mkdir real-out: {e}");
    }
    let link_dir = dir.join("link-out");
    if let Err(e) = std::os::unix::fs::symlink(&real_dir, &link_dir) {
        panic!("symlink dir: {e}");
    }
    assert!(
        file_report(
            &dir,
            valid_bug,
            &validated.body_sha256,
            None,
            Some(&link_dir)
        )
        .is_err()
    );

    // FlowLock rejects symlinked refinery.lock and lock-holder.txt.
    let git_dir_a = dir.join("git-a");
    let flow_dir_a = git_dir_a.join("srx-flow");
    if let Err(e) = fs::create_dir_all(&flow_dir_a) {
        panic!("mkdir flow-a: {e}");
    }
    if let Err(e) = std::os::unix::fs::symlink(&target_file, flow_dir_a.join(LOCK_FILE_NAME)) {
        panic!("symlink lock: {e}");
    }
    assert!(FlowLock::acquire(&git_dir_a).is_err());

    let git_dir_b = dir.join("git-b");
    let flow_dir_b = git_dir_b.join("srx-flow");
    if let Err(e) = fs::create_dir_all(&flow_dir_b) {
        panic!("mkdir flow-b: {e}");
    }
    if let Err(e) = std::os::unix::fs::symlink(&target_file, flow_dir_b.join(HOLDER_FILE_NAME)) {
        panic!("symlink holder: {e}");
    }
    assert!(FlowLock::acquire(&git_dir_b).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_report_validate_rejects_symlink_and_oversized_input() {
    let bin = env!("CARGO_BIN_EXE_srx-flow");
    let dir = unique_dir("cli");

    #[cfg(unix)]
    {
        let real = dir.join("real.json");
        let link = dir.join("link.json");
        if let Err(e) = fs::write(&real, b"{}") {
            panic!("write real: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&real, &link) {
            panic!("symlink json: {e}");
        }
        let out = match Command::new(bin)
            .args(["report", "validate", "--file"])
            .arg(&link)
            .output()
        {
            Ok(o) => o,
            Err(e) => panic!("spawn symlink validate: {e}"),
        };
        assert!(!out.status.success());
    }

    // Oversized file (> MAX_INPUT_BYTES) exits non-zero.
    let big = dir.join("big.json");
    let big_bytes = vec![b' '; MAX_INPUT_BYTES + 16];
    if let Err(e) = fs::write(&big, &big_bytes) {
        panic!("write big: {e}");
    }
    let big_out = match Command::new(bin)
        .args(["report", "validate", "--file"])
        .arg(&big)
        .output()
    {
        Ok(o) => o,
        Err(e) => panic!("spawn big file validate: {e}"),
    };
    assert!(!big_out.status.success());
    assert!(String::from_utf8_lossy(&big_out.stderr).contains("MAX_INPUT_BYTES"));

    // Oversized stdin (> MAX_INPUT_BYTES) exits non-zero.
    let mut child = match Command::new(bin)
        .args(["report", "validate"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("spawn stdin validate: {e}"),
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&big_bytes);
    }
    let stdin_out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("wait stdin validate: {e}"),
    };
    assert!(!stdin_out.status.success());
    assert!(String::from_utf8_lossy(&stdin_out.stderr).contains("MAX_INPUT_BYTES"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn json_issue_worktree_and_doors_hardening_guards() {
    #[cfg(unix)]
    use srx_flow::doors::reject_symlink_or_nonfile;
    use srx_flow::issue::{
        parse_github_remote, resolve_target_repo, validate_gh_assignee, validate_gh_label,
        validate_repo_slug,
    };
    use srx_flow::json::{MAX_JSON_INPUT_BYTES, parse_json};
    use srx_flow::worktree::{validate_git_ref, validate_meta_value, validate_worktree_root};
    use std::path::Path;

    assert!(parse_json("1e9999").is_err());
    let oversized = format!("\"{}\"", "a".repeat(MAX_JSON_INPUT_BYTES + 1));
    assert!(parse_json(&oversized).is_err());
    let obj = parse_json(r#"{"neg":-5,"big":1e40}"#)
        .unwrap_or_else(|e| panic!("valid json parse failed: {e}"));
    assert_eq!(obj.get_u64("neg"), None);
    assert_eq!(obj.get_u64("big"), None);
    assert_eq!(obj.get_i64("big"), None);

    assert!(validate_repo_slug("SharbhDev/sharbh").is_ok());
    assert!(parse_github_remote("https://github.com/SharbhDev/sharbh.git").is_ok());
    assert!(resolve_target_repo(Path::new("."), Some("SharbhDev/sharbh")).is_ok());
    for bad in [
        "-evil/repo",
        "owner/-repo",
        "owner/../x",
        "a/b\u{202E}c",
        "",
    ] {
        assert!(validate_repo_slug(bad).is_err(), "slug reject: {bad:?}");
        assert!(
            resolve_target_repo(Path::new("."), Some(bad)).is_err(),
            "target repo reject: {bad:?}"
        );
    }
    assert!(validate_gh_label("bug").is_ok());
    assert!(validate_gh_label("--flag").is_err());
    assert!(validate_gh_label("bad\u{202E}label").is_err());
    assert!(validate_gh_assignee("@me").is_ok());
    assert!(validate_gh_assignee("--flag").is_err());
    assert!(validate_gh_assignee("bad user").is_err());

    assert!(validate_git_ref("origin/main").is_ok());
    for bad in ["", "--detach", "main:x", "a..b", "a\\b", "HEAD\u{202E}"] {
        assert!(validate_git_ref(bad).is_err(), "git ref reject: {bad:?}");
    }
    assert!(validate_meta_value("session-1", "owner").is_ok());
    assert!(validate_meta_value("owner\nbase_ref=evil", "owner").is_err());
    assert!(validate_meta_value("owner\u{202E}", "owner").is_err());
    assert!(validate_worktree_root(Path::new("/tmp/wt")).is_err());
    assert!(validate_worktree_root(Path::new("/Users/x/\u{202E}wt")).is_err());

    #[cfg(unix)]
    {
        let dir = unique_dir("doors-wt");
        let real_dir = dir.join("real-root");
        let sym_dir = dir.join("sym-root");
        if let Err(e) = fs::create_dir_all(&real_dir) {
            panic!("mkdir real_dir: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&real_dir, &sym_dir) {
            panic!("symlink real_dir: {e}");
        }
        assert!(validate_worktree_root(&sym_dir).is_err());

        let real_file = dir.join("real.md");
        let sym_file = dir.join("sym.md");
        if let Err(e) = fs::write(&real_file, b"ok") {
            panic!("write real_file: {e}");
        }
        if let Err(e) = std::os::unix::fs::symlink(&real_file, &sym_file) {
            panic!("symlink real_file: {e}");
        }
        assert!(reject_symlink_or_nonfile(&real_file).is_ok());
        assert!(reject_symlink_or_nonfile(&dir.join("missing.md")).is_ok());
        assert!(reject_symlink_or_nonfile(&sym_file).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn worktree_meta_read_rejects_symlinks_and_git_ref_blocks_glob_reflog_and_zwsp() {
    use srx_flow::worktree::validate_git_ref;
    #[cfg(unix)]
    use srx_flow::worktree::{META_FILE_NAME, read_meta_field};

    for bad in [
        "HEAD@{0}",
        "refs//heads/main",
        "a*b",
        "a?b",
        "a[0]",
        "main\u{200B}",
    ] {
        assert!(validate_git_ref(bad).is_err(), "git ref reject: {bad:?}");
    }
    assert!(validate_git_ref("refs/heads/main").is_ok());

    #[cfg(unix)]
    {
        let dir = unique_dir("meta-sym");
        let real = dir.join("secret.txt");
        fs::write(&real, b"owner=spoof\n").unwrap_or_else(|e| panic!("write real: {e}"));
        std::os::unix::fs::symlink(&real, dir.join(META_FILE_NAME))
            .unwrap_or_else(|e| panic!("symlink meta: {e}"));
        assert_eq!(read_meta_field(&dir, "owner"), None);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn issue_comment_ci_status_and_guard_redaction_block_bidi_oversized_flags_and_pem() {
    use srx_flow::issue::{CommentMode, MAX_ISSUE_COMMENT_BYTES, ci_status, prepare_comment_body};

    assert!(prepare_comment_body("ok\u{202E}note", CommentMode::Plain).is_err());
    assert!(
        prepare_comment_body(&"x".repeat(MAX_ISSUE_COMMENT_BYTES + 1), CommentMode::Plain).is_err()
    );
    assert!(ci_status(std::path::Path::new("."), Some("SharbhDev/sharbh"), "--all").is_err());

    for tok in [
        "glpat-abcdef123456",
        "npm_abcdef123456",
        "hf_abcdef123456",
        "AIzaSyABCDEF123456",
        "xoxe-abcdef123456",
    ] {
        let out = redact_secrets(&format!("token={tok}"));
        assert!(
            out.contains("[REDACTED]"),
            "expected redaction for {tok}: {out}"
        );
    }
    let pem = "hdr -----BEGIN OPENSSH PRIVATE KEY----- MIIEvgIBADANBgk -----END OPENSSH PRIVATE KEY----- trl";
    let scrubbed = redact_secrets(pem);
    assert!(
        scrubbed.contains("[REDACTED PRIVATE KEY]"),
        "got {scrubbed}"
    );
    assert!(!scrubbed.contains("MIIEvgIBADANBgk"), "got {scrubbed}");
}
