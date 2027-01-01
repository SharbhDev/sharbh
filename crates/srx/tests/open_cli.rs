//! Wave 2 Zed CLI open/diff/wait/add/new/stdin/SSH tests (`FF-165`).

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn srx_bin() -> &'static str {
    env!("CARGO_BIN_EXE_srx")
}

fn temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("srx-open-cli-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn parses_path_line_col_diff_wait_add_new_and_ssh() -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(srx_bin())
        .args([
            "--output-format",
            "json",
            "--wait",
            "--new",
            "--diff",
            "a.rs",
            "b.rs",
            "--diff",
            "c.rs",
            "d.rs",
            "src/main.rs:42:7",
            "ssh://alice@dev.example.com:2222/srv/repo/lib.rs:15:3",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["wait"], true);
    assert_eq!(json["new_window"], true);
    assert_eq!(json["targets"][0]["kind"], "local_file");
    assert_eq!(json["targets"][0]["path"], "src/main.rs");
    assert_eq!(json["targets"][0]["line"], 42);
    assert_eq!(json["targets"][0]["col"], 7);
    assert_eq!(json["targets"][1]["kind"], "ssh_remote");
    assert_eq!(json["targets"][1]["user"], "alice");
    assert_eq!(json["targets"][1]["host"], "dev.example.com");
    assert_eq!(json["targets"][1]["port"], 2222);
    assert_eq!(json["targets"][1]["path"], "/srv/repo/lib.rs");
    assert_eq!(json["targets"][1]["line"], 15);
    assert_eq!(json["targets"][1]["col"], 3);
    assert_eq!(
        json["targets"][1]["ssh_argv"],
        serde_json::json!([
            "-o",
            "BatchMode=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-p",
            "2222",
            "--",
            "alice@dev.example.com"
        ])
    );
    assert_eq!(json["diff_pair"][0]["path"], "a.rs");
    assert_eq!(json["diff_pair"][1]["path"], "b.rs");
    assert_eq!(json["diff_pairs"][0][0]["path"], "a.rs");
    assert_eq!(json["diff_pairs"][1][0]["path"], "c.rs");
    assert_eq!(json["diff_pairs"][1][1]["path"], "d.rs");
    assert_eq!(json["ui_argv"][0], "--window");
    assert_eq!(json["ui_argv"][1], "--workspace");
    assert_eq!(json["ui_argv"][2], "src");

    // Stdin `-` with short `-a` flag, line count, and SHA-256 digest.
    let mut child = Command::new(srx_bin())
        .args(["--output-format", "json", "-a", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"fn main() {}\n")?;
    }
    let stdin_out = child.wait_with_output()?;
    assert!(stdin_out.status.success());
    let sj: serde_json::Value = serde_json::from_slice(&stdin_out.stdout)?;
    assert_eq!(sj["add_to_window"], true);
    assert_eq!(sj["stdin_bytes"], 13);
    assert_eq!(sj["stdin_lines"], 1);
    assert_eq!(sj["stdin_sha256"].as_str().map(str::len), Some(64));
    Ok(())
}

#[test]
fn prefers_existing_literal_path_and_rejects_nul_stdin() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("literal")?;
    #[cfg(not(windows))]
    {
        let colon_file = dir.join("log:12");
        std::fs::write(&colon_file, "literal\n")?;
        let out = Command::new(srx_bin())
            .args(["--output-format", "json"])
            .arg(&colon_file)
            .output()?;
        assert!(
            out.status.success(),
            "stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
        assert_eq!(json["targets"][0]["path"], colon_file.display().to_string());
        assert!(json["targets"][0]["line"].is_null());
    }

    let mut child = Command::new(srx_bin())
        .args(["--output-format", "json", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"bad\0stdin")?;
    }
    let nul_out = child.wait_with_output()?;
    assert_eq!(nul_out.status.code(), Some(2));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn rejects_unsafe_ssh_uris_and_conflicting_flags() -> Result<(), Box<dyn std::error::Error>> {
    for bad in [
        "ssh://-oProxyCommand=id/tmp",
        "ssh://-oProxyCommand=id@dev.example.com/tmp",
        "ssh://user:secret@dev.example.com/repo",
        "ssh://host;id/tmp",
        "ssh://user@host\u{202E}/repo",
        "ssh://user@host\u{200B}/repo",
        "ssh://host:0/repo",
        "ssh://dev.example.com/repo/../../etc/passwd",
        "https://example.com/file.rs",
    ] {
        let out = Command::new(srx_bin()).args([bad]).output()?;
        assert_eq!(out.status.code(), Some(2), "expected exit 2 for `{bad}`");
    }
    let conflict = Command::new(srx_bin())
        .args(["--add", "--new", "a.rs"])
        .output()?;
    assert_eq!(conflict.status.code(), Some(2));

    let dup_stdin = Command::new(srx_bin()).args(["-", "-"]).output()?;
    assert_eq!(dup_stdin.status.code(), Some(2));

    let remote_diff = Command::new(srx_bin())
        .args(["--diff", "ssh://dev.example.com/a.rs", "b.rs"])
        .output()?;
    assert_eq!(remote_diff.status.code(), Some(2));

    // Too many `--diff` pairs (> 16).
    let mut args = Vec::new();
    for i in 0..17 {
        args.push("--diff".to_owned());
        args.push(format!("a{i}.rs"));
        args.push(format!("b{i}.rs"));
    }
    let too_many_diffs = Command::new(srx_bin()).args(&args).output()?;
    assert_eq!(too_many_diffs.status.code(), Some(2));
    Ok(())
}

#[test]
fn preserves_subcommands_with_global_flags_and_rejects_mixed_open_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(srx_bin())
        .args(["--theme", "sharbh-dark", "surface", "--tui", "--json"])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["selected"], "Tui");

    let mixed = Command::new(srx_bin())
        .args(["--wait", "doctor"])
        .output()?;
    assert_eq!(mixed.status.code(), Some(2));
    Ok(())
}

#[test]
fn reads_the_word_after_an_option_as_its_value() -> Result<(), Box<dyn std::error::Error>> {
    // The unknown output format stops `srx` before it starts a daemon.
    for args in [
        ["--mode", "plan", "-p", "make a plan"],
        ["-p", "make a plan", "--mode", "plan"],
        ["-m", "model", "-p", "review"],
        ["-p", "test", "--thinking", "low"],
    ] {
        let out = Command::new(srx_bin())
            .args(args)
            .args(["--output-format", "yaml"])
            .output()?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains("--output-format"), "{args:?}: {stderr}");
    }

    let diff = Command::new(srx_bin())
        .args(["--output-format", "json", "--diff", "model", "test"])
        .output()?;
    let stderr = String::from_utf8_lossy(&diff.stderr);
    assert!(diff.status.success(), "stderr: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&diff.stdout)?;
    assert_eq!(json["diff_pairs"].as_array().map(Vec::len), Some(1));

    // A subcommand name after a file is still an error, and `--` still opens both files.
    for name in ["doctor", "help"] {
        let mixed = Command::new(srx_bin()).args(["a.rs", name]).output()?;
        assert_eq!(mixed.status.code(), Some(2), "a.rs {name}");
    }
    let files = Command::new(srx_bin())
        .args(["--output-format", "json", "--", "a.rs", "doctor"])
        .output()?;
    assert!(files.status.success());
    let json: serde_json::Value = serde_json::from_slice(&files.stdout)?;
    assert_eq!(json["targets"].as_array().map(Vec::len), Some(2));
    Ok(())
}

#[test]
fn parses_valid_srx_ref_targets_and_rejects_hostile_ones() -> Result<(), Box<dyn std::error::Error>>
{
    let diff_hash = "0123456789abcdef".repeat(4);
    let diff_arg = format!("srx-ref://diff/wt-main/src/auth.rs#{diff_hash}");
    let out = Command::new(srx_bin())
        .args([
            "--output-format",
            "json",
            "srx-ref://file/wt-main/src/lib.rs:42:7",
            &diff_arg,
            "srx-ref://delta/op-123",
            "srx-ref://thread/sess-1#3",
            "srx-ref://pty/pty-9",
            "srx-ref://note/journal/2026-12-26#b1",
            "srx-ref://tool/review",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["targets"][0]["kind"], "srx_ref");
    assert_eq!(json["targets"][0]["target"]["ref_kind"], "file");
    assert_eq!(json["targets"][0]["target"]["line"], 42);
    assert_eq!(json["targets"][1]["target"]["ref_kind"], "diff_hunk");
    assert_eq!(json["targets"][2]["target"]["ref_kind"], "delta_op");
    assert_eq!(json["targets"][3]["target"]["ref_kind"], "thread_turn");
    assert_eq!(json["targets"][4]["target"]["ref_kind"], "pty");
    assert_eq!(json["targets"][5]["target"]["ref_kind"], "note");
    assert_eq!(json["targets"][6]["target"]["ref_kind"], "tool");

    for bad in [
        "srx-ref://file/wt-main/../.env",
        "srx-ref://file/wt-main/%2e/.env",
        "srx-ref://thread/s1?relay=https://evil.example",
        "SRX-REF://tool/review",
        "srx-ref://file/wt-main/src/lib.rs:0",
    ] {
        let bad_out = Command::new(srx_bin()).arg(bad).output()?;
        assert!(
            !bad_out.status.success(),
            "expected non-zero exit for hostile URI `{bad}`"
        );
    }
    Ok(())
}

#[test]
fn zed_cli_parity_reuse_and_foreground_on_root_and_edit() -> Result<(), Box<dyn std::error::Error>>
{
    let root_short = Command::new(srx_bin())
        .args([
            "--output-format",
            "json",
            "-r",
            "--foreground",
            "src/lib.rs:10:2",
        ])
        .output()?;
    assert!(
        root_short.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&root_short.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&root_short.stdout)?;
    assert_eq!(json["reuse_window"], true);
    assert_eq!(json["foreground"], true);
    assert_eq!(json["targets"][0]["path"], "src/lib.rs");
    assert_eq!(json["targets"][0]["line"], 10);
    assert_eq!(json["targets"][0]["col"], 2);

    let root_long = Command::new(srx_bin())
        .args(["--output-format", "json", "--reuse", "src/lib.rs"])
        .output()?;
    assert!(
        root_long.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&root_long.stderr)
    );
    let long_json: serde_json::Value = serde_json::from_slice(&root_long.stdout)?;
    assert_eq!(long_json["reuse_window"], true);
    assert_eq!(long_json["foreground"], false);

    let edit_out = Command::new(srx_bin())
        .args([
            "edit",
            "--output-format",
            "json",
            "-r",
            "--foreground",
            "src/lib.rs",
        ])
        .output()?;
    assert!(
        edit_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&edit_out.stderr)
    );
    let edit_json: serde_json::Value = serde_json::from_slice(&edit_out.stdout)?;
    assert_eq!(edit_json["reuse_window"], true);
    assert_eq!(edit_json["foreground"], true);

    let text_out = Command::new(srx_bin())
        .args(["-r", "--foreground", "src/lib.rs"])
        .output()?;
    assert!(text_out.status.success());
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(text.contains("reuse=true"), "stdout: {text}");
    assert!(text.contains("foreground=true"), "stdout: {text}");

    for conflict in [
        &["--reuse", "--add", "a.rs"][..],
        &["--reuse", "--new", "a.rs"][..],
        &["-r", "-a", "a.rs"][..],
        &["-r", "-n", "a.rs"][..],
        &["edit", "--reuse", "--add", "a.rs"][..],
        &["edit", "--reuse", "--new", "a.rs"][..],
    ] {
        let out = Command::new(srx_bin()).args(conflict).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for conflict {conflict:?}"
        );
    }

    for mixed in [&["--reuse", "doctor"][..], &["--foreground", "doctor"][..]] {
        let out = Command::new(srx_bin()).args(mixed).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for mixed subcommand {mixed:?}"
        );
    }
    Ok(())
}

#[test]
fn zed_cli_parity_user_data_dir_alias_routes_state_dir() -> Result<(), Box<dyn std::error::Error>> {
    let dir = temp_dir("user-data-dir")?;
    let dir_str = dir.to_string_lossy().into_owned();

    let root_out = Command::new(srx_bin())
        .args([
            "--output-format",
            "json",
            "--user-data-dir",
            &dir_str,
            "src/main.rs",
        ])
        .output()?;
    assert!(
        root_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&root_out.stderr)
    );
    let root_json: serde_json::Value = serde_json::from_slice(&root_out.stdout)?;
    let root_argv: Vec<&str> = root_json["ui_argv"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    assert!(
        root_argv
            .windows(2)
            .any(|w| w == ["--state-dir", dir_str.as_str()]),
        "root ui_argv missing --state-dir alias: {root_argv:?}"
    );

    let edit_out = Command::new(srx_bin())
        .args([
            "edit",
            "--output-format",
            "json",
            "--user-data-dir",
            &dir_str,
            "src/main.rs",
        ])
        .output()?;
    assert!(
        edit_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&edit_out.stderr)
    );
    let edit_json: serde_json::Value = serde_json::from_slice(&edit_out.stdout)?;
    let edit_argv: Vec<&str> = edit_json["ui_argv"]
        .as_array()
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    assert!(
        edit_argv
            .windows(2)
            .any(|w| w == ["--state-dir", dir_str.as_str()]),
        "edit ui_argv missing --state-dir alias: {edit_argv:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn zed_cli_parity_version_help_and_doctor_mapping() -> Result<(), Box<dyn std::error::Error>> {
    let expected_ver = env!("CARGO_PKG_VERSION");
    for flag in ["-v", "-V", "--version"] {
        let out = Command::new(srx_bin()).arg(flag).output()?;
        assert!(
            out.status.success(),
            "flag `{flag}` stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.starts_with("srx ") && stdout.contains(expected_ver),
            "unexpected version output for `{flag}`: {stdout:?}"
        );
    }

    for args in [&["-h"][..], &["--help"][..], &["edit", "--help"][..]] {
        let out = Command::new(srx_bin()).args(args).output()?;
        assert!(
            out.status.success(),
            "args `{args:?}` stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        for token in [
            "--wait",
            "--add",
            "--new",
            "--reuse",
            "--foreground",
            "--diff",
            "user-data-dir",
        ] {
            assert!(
                stdout.contains(token),
                "help for {args:?} missing `{token}`:\n{stdout}"
            );
        }
    }

    let doc = Command::new(srx_bin())
        .args(["doctor", "--json"])
        .output()?;
    assert!(
        doc.status.success(),
        "doctor stderr: {}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let _parsed: serde_json::Value = serde_json::from_slice(&doc.stdout)?;
    Ok(())
}

#[test]
fn zed_cli_parity_edit_subcommand_maps_short_and_long_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(srx_bin())
        .args([
            "edit",
            "--output-format",
            "json",
            "-w",
            "-n",
            "--diff",
            "a.rs",
            "b.rs",
            "src/main.rs:5:3",
            "ssh://bob@host.example/app/lib.rs:9",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(json["wait"], true);
    assert_eq!(json["new_window"], true);
    assert_eq!(json["diff_pairs"].as_array().map(Vec::len), Some(1));
    assert_eq!(json["targets"][0]["line"], 5);
    assert_eq!(json["targets"][0]["col"], 3);
    assert_eq!(json["targets"][1]["kind"], "ssh_remote");
    assert_eq!(json["targets"][1]["user"], "bob");
    assert_eq!(json["targets"][1]["host"], "host.example");
    assert_eq!(json["targets"][1]["path"], "/app/lib.rs");
    assert_eq!(json["targets"][1]["line"], 9);

    let mut child = Command::new(srx_bin())
        .args(["edit", "--output-format", "json", "-a", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"line1\nline2\n")?;
    }
    let stdin_out = child.wait_with_output()?;
    assert!(stdin_out.status.success());
    let sj: serde_json::Value = serde_json::from_slice(&stdin_out.stdout)?;
    assert_eq!(sj["add_to_window"], true);
    assert_eq!(sj["stdin_bytes"], 12);
    assert_eq!(sj["stdin_lines"], 2);
    assert_eq!(sj["stdin_sha256"].as_str().map(str::len), Some(64));
    Ok(())
}

#[test]
fn zed_cli_parity_refuses_proprietary_and_wrapper_flags() -> Result<(), Box<dyn std::error::Error>>
{
    for refused in [
        &["--dev-server-token", "tok"][..],
        &["--zed", "/usr/bin/zed"][..],
        &["--uninstall"][..],
        &["--system-specs"][..],
    ] {
        let out = Command::new(srx_bin()).args(refused).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for refused flag {refused:?}"
        );
    }
    Ok(())
}

#[cfg(unix)]
mod wait_pipe_e2e {
    use super::srx_bin;
    use srx_proto::{
        CMD_EDITOR_AUDIT_SAVE, CMD_EDITOR_WAIT_EVENT, EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
        EDITOR_EXIT_CLEAN_CLOSE, EDITOR_EXIT_DISCARDED, EditorWaitEventRequest,
        EditorWaitEventResponse, LocalRpcClient, ProtectedSaveAuditRequest,
        ProtectedSaveAuditResponse, SocketPlane, WaitHandleId,
    };
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    struct ChildGuard(Child);

    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn short_temp_dir(tag: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("sew-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    fn find_srxd() -> PathBuf {
        if let Some(dir) = Path::new(srx_bin()).parent() {
            for cand in [
                dir.join("srxd"),
                dir.parent().map(|p| p.join("srxd")).unwrap_or_default(),
            ] {
                if cand.is_file() {
                    return cand;
                }
            }
        }
        panic!("missing sibling srxd binary (run `cargo build -p srxd --bin srxd`)");
    }

    fn wait_for_active_handle(
        sock: &Path,
        timeout: Duration,
    ) -> Result<WaitHandleId, Box<dyn std::error::Error>> {
        let deadline = Instant::now() + timeout;
        let mut client = LocalRpcClient::connect(sock, SocketPlane::Client)?;
        while Instant::now() < deadline {
            let bytes = client.call_raw(
                CMD_EDITOR_WAIT_EVENT,
                serde_json::to_vec(&EditorWaitEventRequest {
                    wait_handle_id: WaitHandleId([0u8; 16]),
                    state: "peek".to_owned(),
                    exit_code: None,
                })?,
            )?;
            let resp: EditorWaitEventResponse = serde_json::from_slice(&bytes)?;
            if resp.active {
                return Ok(resp.wait_handle_id);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Err("timed out waiting for active srxd wait handle".into())
    }

    fn init_git_repo(repo: &Path) -> Result<(), Box<dyn std::error::Error>> {
        for args in [
            vec!["init", "-b", "main"],
            vec!["config", "user.name", "Sharbh Test"],
            vec!["config", "user.email", "test@sharbh.local"],
            vec!["config", "core.hooksPath", "/dev/null"],
        ] {
            let out = Command::new("git").args(args).current_dir(repo).output()?;
            assert!(
                out.status.success(),
                "git failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        Ok(())
    }

    #[test]
    fn git_editor_srx_edit_wait_blocks_until_buffer_closes_and_commits()
    -> Result<(), Box<dyn std::error::Error>> {
        let xdg = short_temp_dir("c")?;
        let state_dir = xdg.join("srx/daemon");
        let repo = short_temp_dir("r")?;
        std::fs::create_dir_all(&state_dir)?;
        init_git_repo(&repo)?;
        std::fs::write(repo.join("hello.txt"), "hello\n")?;
        let add_ok = Command::new("git")
            .args(["add", "hello.txt"])
            .current_dir(&repo)
            .status()?;
        assert!(add_ok.success());

        let _srxd = ChildGuard(
            Command::new(find_srxd())
                .args([
                    "--state-dir",
                    &state_dir.to_string_lossy(),
                    "--workspace",
                    &repo.to_string_lossy(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let sock = state_dir.join("client.sock");
        let sock_deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < sock_deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let git_editor = format!("'{}' edit -w", srx_bin());
        let mut git_child = Command::new("git")
            .args(["-c", "commit.gpgsign=false", "commit"])
            .current_dir(&repo)
            .env("XDG_STATE_HOME", &xdg)
            .env("GIT_EDITOR", &git_editor)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let wait_id = wait_for_active_handle(&sock, Duration::from_secs(10))?;
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            git_child.try_wait()?.is_none(),
            "git commit must stay blocked while srx edit -w waits"
        );

        let mut ctrl = LocalRpcClient::connect(&sock, SocketPlane::Client)?;
        let _ = ctrl.call_raw(
            CMD_EDITOR_WAIT_EVENT,
            serde_json::to_vec(&EditorWaitEventRequest {
                wait_handle_id: wait_id,
                state: "attached".to_owned(),
                exit_code: None,
            })?,
        )?;

        std::fs::write(
            repo.join(".git/COMMIT_EDITMSG"),
            "feat: commit via srx edit -w\n",
        )?;
        let audit_bytes = ctrl.call_raw(
            CMD_EDITOR_AUDIT_SAVE,
            serde_json::to_vec(&ProtectedSaveAuditRequest {
                path: ".git/COMMIT_EDITMSG".to_owned(),
                blake3_hex: "22".repeat(32),
                actor_principal: EDITOR_ACTOR_HUMAN_INTERACTIVE_UI,
                saved_unix_ms: 1_700_000_000_000,
            })?,
        )?;
        let audit_resp: ProtectedSaveAuditResponse = serde_json::from_slice(&audit_bytes)?;
        assert!(audit_resp.recorded);
        assert!(!audit_resp.event_id.is_empty());

        let close_bytes = ctrl.call_raw(
            CMD_EDITOR_WAIT_EVENT,
            serde_json::to_vec(&EditorWaitEventRequest {
                wait_handle_id: wait_id,
                state: "closed".to_owned(),
                exit_code: None,
            })?,
        )?;
        let close_resp: EditorWaitEventResponse = serde_json::from_slice(&close_bytes)?;
        assert_eq!(close_resp.exit_code, Some(EDITOR_EXIT_CLEAN_CLOSE));

        let git_out = git_child.wait_with_output()?;
        assert!(
            git_out.status.success(),
            "git commit failed: {}",
            String::from_utf8_lossy(&git_out.stderr)
        );
        let subj = Command::new("git")
            .args(["log", "-1", "--pretty=%s"])
            .current_dir(&repo)
            .output()?;
        assert_eq!(
            String::from_utf8_lossy(&subj.stdout).trim(),
            "feat: commit via srx edit -w"
        );

        drop(_srxd);
        let _ = std::fs::remove_dir_all(&xdg);
        let _ = std::fs::remove_dir_all(&repo);
        Ok(())
    }

    #[test]
    fn git_editor_srx_edit_wait_discard_aborts_commit() -> Result<(), Box<dyn std::error::Error>> {
        let xdg = short_temp_dir("d")?;
        let state_dir = xdg.join("srx/daemon");
        let repo = short_temp_dir("rd")?;
        std::fs::create_dir_all(&state_dir)?;
        init_git_repo(&repo)?;
        std::fs::write(repo.join("base.txt"), "base\n")?;
        assert!(
            Command::new("git")
                .args(["add", "base.txt"])
                .current_dir(&repo)
                .status()?
                .success()
        );
        assert!(
            Command::new("git")
                .args(["-c", "commit.gpgsign=false", "commit", "-m", "base"])
                .current_dir(&repo)
                .status()?
                .success()
        );
        std::fs::write(repo.join("discard.txt"), "discard\n")?;
        assert!(
            Command::new("git")
                .args(["add", "discard.txt"])
                .current_dir(&repo)
                .status()?
                .success()
        );

        let _srxd = ChildGuard(
            Command::new(find_srxd())
                .args([
                    "--state-dir",
                    &state_dir.to_string_lossy(),
                    "--workspace",
                    &repo.to_string_lossy(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?,
        );
        let sock = state_dir.join("client.sock");
        let sock_deadline = Instant::now() + Duration::from_secs(10);
        while !sock.exists() && Instant::now() < sock_deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(sock.exists(), "srxd client.sock did not appear");

        let git_editor = format!("'{}' edit -w", srx_bin());
        let mut git_child = Command::new("git")
            .args(["-c", "commit.gpgsign=false", "commit"])
            .current_dir(&repo)
            .env("XDG_STATE_HOME", &xdg)
            .env("GIT_EDITOR", &git_editor)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let wait_id = wait_for_active_handle(&sock, Duration::from_secs(10))?;
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            git_child.try_wait()?.is_none(),
            "git commit must stay blocked until discarded"
        );

        let mut ctrl = LocalRpcClient::connect(&sock, SocketPlane::Client)?;
        let disc_bytes = ctrl.call_raw(
            CMD_EDITOR_WAIT_EVENT,
            serde_json::to_vec(&EditorWaitEventRequest {
                wait_handle_id: wait_id,
                state: "discarded".to_owned(),
                exit_code: None,
            })?,
        )?;
        let disc_resp: EditorWaitEventResponse = serde_json::from_slice(&disc_bytes)?;
        assert_eq!(disc_resp.exit_code, Some(EDITOR_EXIT_DISCARDED));

        let git_out = git_child.wait_with_output()?;
        assert!(
            !git_out.status.success(),
            "discarded edit must abort commit"
        );
        let count_out = Command::new("git")
            .args(["rev-list", "--count", "HEAD"])
            .current_dir(&repo)
            .output()?;
        assert_eq!(String::from_utf8_lossy(&count_out.stdout).trim(), "1");

        drop(_srxd);
        let _ = std::fs::remove_dir_all(&xdg);
        let _ = std::fs::remove_dir_all(&repo);
        Ok(())
    }
}
