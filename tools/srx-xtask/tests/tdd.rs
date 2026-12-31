//! Integration tests for `srx_xtask::tdd`.

use srx_xtask::tdd::{
    EXIT_PASS, EXIT_TDD_DEFECT, EXIT_TRUST_REVIEW, prepare_merge_base_replay_dir, verify_range,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

struct TempRepo(PathBuf);

impl TempRepo {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-xtask-tdd-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("mkdir: {e}"));
        let repo = Self(dir);
        repo.git(&["init", "-b", "main"]);
        repo.git(&["config", "user.name", "Test User"]);
        repo.git(&["config", "user.email", "test@example.com"]);
        repo.git(&["config", "commit.gpgsign", "false"]);
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&self.0)
            .args(args)
            .output()
            .unwrap_or_else(|e| panic!("git {:?}: {e}", args));
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap_or_else(|e| panic!("mkdir parent: {e}"));
        }
        fs::write(&p, content).unwrap_or_else(|e| panic!("write {rel}: {e}"));
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempRepo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn doc_only_diff_is_exempt_from_tdd_replay() {
    let repo = TempRepo::new("docs");
    repo.write("README.md", "# Init\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "chore: init"]);
    let base = repo.git(&["rev-parse", "HEAD"]);

    repo.write("design/notes.md", "# Notes\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "docs: add notes"]);

    let code = verify_range(repo.path(), &base, true).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(code, EXIT_PASS);
}

#[test]
fn trust_sensitive_build_rs_edit_returns_exit_four() {
    let repo = TempRepo::new("trust");
    repo.write("crates/srx-proto/src/lib.rs", "pub fn ok() {}\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "chore: init"]);
    let base = repo.git(&["rev-parse", "HEAD"]);

    repo.write("crates/srx-proto/build.rs", "fn main() {}\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "build: add script"]);

    let code = verify_range(repo.path(), &base, true).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(code, EXIT_TRUST_REVIEW);
}

#[test]
fn tier1_prod_only_edit_without_refactor_label_returns_exit_two() {
    let repo = TempRepo::new("no-tests");
    repo.write("VERSION", "0.0.1\n");
    repo.write(
        "Cargo.toml",
        "[workspace]\nmembers = [\"crates/srx-proto\"]\nresolver = \"3\"\n",
    );
    repo.write(
        "crates/srx-proto/Cargo.toml",
        "[package]\nname = \"srx-proto\"\nversion = \"0.0.1\"\nedition = \"2024\"\n",
    );
    repo.write(
        "crates/srx-proto/src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "chore: init"]);
    let base = repo.git(&["rev-parse", "HEAD"]);

    repo.write(
        "crates/srx-proto/src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n",
    );
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "fix: wrapping add"]);

    let fake_verify = repo.path().join("fake-srx-verify");
    fs::write(&fake_verify, "#!/bin/sh\nexit 0\n").unwrap_or_else(|e| panic!("write fake: {e}"));
    #[cfg(unix)]
    {
        let status = Command::new("chmod")
            .arg("+x")
            .arg(&fake_verify)
            .status()
            .unwrap_or_else(|e| panic!("chmod fake: {e}"));
        assert!(status.success());
    }

    let bin = env!("CARGO_BIN_EXE_srx-xtask");
    let out = Command::new(bin)
        .current_dir(repo.path())
        .env("SRX_GATE_VERIFY_BIN", &fake_verify)
        .env_remove("SRX_REFACTOR_ONLY")
        .args(["tdd", "verify-range", "--base", &base])
        .output()
        .unwrap_or_else(|e| panic!("spawn srx-xtask: {e}"));
    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_TDD_DEFECT)),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("[T1:TDD]"));
}

#[test]
fn prepare_replay_dir_strips_git_and_copies_common_and_fixtures() {
    let repo = TempRepo::new("replay-dir");
    repo.write("crates/srx-proto/src/lib.rs", "pub fn val() -> i32 { 1 }\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "chore: base"]);
    let base = repo.git(&["rev-parse", "HEAD"]);

    repo.write("crates/srx-proto/src/lib.rs", "pub fn val() -> i32 { 2 }\n");
    repo.write(
        "crates/srx-proto/tests/check.rs",
        "#[test] fn t() { assert_eq!(2, 2); }\n",
    );
    repo.write(
        "crates/srx-proto/tests/common/mod.rs",
        "pub const HELPER: i32 = 2;\n",
    );
    repo.write("crates/srx-proto/tests/fixtures/sample.txt", "fixture\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "fix: bump val"]);

    let replay_dir = TempRepo::new("replay-out");
    let out_dir = replay_dir.path().join("clean");
    fs::create_dir_all(&out_dir).unwrap_or_else(|e| panic!("mkdir out: {e}"));

    prepare_merge_base_replay_dir(
        repo.path(),
        &base,
        "srx-proto",
        &[('A', "crates/srx-proto/tests/check.rs".to_owned())],
        &out_dir,
    )
    .unwrap_or_else(|e| panic!("{e}"));

    assert!(
        !out_dir.join(".git").exists(),
        "replay dir must have no .git"
    );
    assert_eq!(
        fs::read_to_string(out_dir.join("crates/srx-proto/src/lib.rs"))
            .unwrap_or_else(|e| panic!("{e}")),
        "pub fn val() -> i32 { 1 }\n"
    );
    assert!(out_dir.join("crates/srx-proto/tests/check.rs").is_file());
    assert!(
        out_dir
            .join("crates/srx-proto/tests/common/mod.rs")
            .is_file()
    );
    assert!(
        out_dir
            .join("crates/srx-proto/tests/fixtures/sample.txt")
            .is_file()
    );
}

#[test]
fn prepare_replay_dir_keeps_the_staged_changes_of_the_caller() {
    let repo = TempRepo::new("replay-index");
    repo.write("crates/srx-proto/src/lib.rs", "pub fn val() -> i32 { 1 }\n");
    repo.git(&["add", "."]);
    repo.git(&["commit", "-m", "chore: base"]);
    let base = repo.git(&["rev-parse", "HEAD"]);
    repo.write("crates/srx-proto/src/lib.rs", "pub fn val() -> i32 { 2 }\n");
    repo.git(&["commit", "-am", "fix: bump val"]);
    repo.write("staged.txt", "staged work\n");
    repo.git(&["add", "staged.txt"]);
    let before = repo.git(&["status", "--porcelain"]);
    let tree = repo.git(&["write-tree"]);

    let replay_dir = TempRepo::new("replay-index-out");
    let out_dir = replay_dir.path().join("clean");
    fs::create_dir_all(&out_dir).unwrap_or_else(|e| panic!("mkdir out: {e}"));
    prepare_merge_base_replay_dir(repo.path(), &base, "srx-proto", &[], &out_dir)
        .unwrap_or_else(|e| panic!("{e}"));

    assert_eq!(repo.git(&["status", "--porcelain"]), before);
    assert_eq!(repo.git(&["write-tree"]), tree);
    let names: Vec<_> = fs::read_dir(&out_dir)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .map(|entry| entry.file_name())
        .collect();
    assert_eq!(names, ["crates"], "the replay dir holds only the base tree");
}
