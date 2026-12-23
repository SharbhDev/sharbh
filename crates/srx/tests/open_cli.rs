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
