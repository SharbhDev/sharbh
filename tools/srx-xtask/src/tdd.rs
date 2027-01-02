//! Trusted Red-First diff-shape replay judge (`cargo xtask tdd verify-range`)
//! and local offline verification entrypoint (`cargo xtask check --offline`).

use crate::dispatch::read_regular_utf8_capped;
use crate::gui::run_command_bounded;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, DirBuilder};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const EXIT_PASS: u8 = 0;
pub const EXIT_TDD_DEFECT: u8 = 2;
pub const EXIT_TDD_INFRA: u8 = 3;
pub const EXIT_TRUST_REVIEW: u8 = 4;

pub const REPLAY_TIMEOUT_SECS: u64 = 300;
const GIT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_STDERR_BYTES: usize = 512 * 1024;
const MAX_DIFF_BYTES: usize = 16 * 1024 * 1024;
const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_COPY_DEPTH: usize = 32;

/// Closed `10`-crate `Tier 2` allowlist exempt from external `tests/*.rs` replay (ADR-0028).
pub const TIER2_CRATES: &[&str] = &[
    "srx-docgen",
    "srx-dossier",
    "srx-font",
    "srx-icons",
    "srx-pitch",
    "srx-site",
    "srx-track",
    "srx-xtask",
    "srx-arcade-sys",
    "srx-island-sys",
];

const EXEMPT_PREFIXES: &[&str] = &[
    "design/",
    "dossiers/",
    "docs/",
    "specs/",
    "adr/",
    "principles/",
    "features/",
    "journeys/",
    "research/",
    "brand/",
    "plan/",
    "CHANGELOG.d/",
];

const EXEMPT_FILES: &[&str] = &[
    "CHANGELOG.md",
    "README.md",
    "AGENTS.md",
    "GEMINI.md",
    "CLAUDE.md",
    "Cargo.lock",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayVerdict {
    RedConfirmed,
    PassedOnBase,
    Infra,
}

#[derive(Debug, Default)]
struct CrateChange {
    prod_files: Vec<String>,
    test_files: Vec<(char, String)>,
    cargo_toml_changed: bool,
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| format!("failed to create temp dir {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub fn is_tier2_crate(crate_name: &str) -> bool {
    TIER2_CRATES.contains(&crate_name)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn decode_base64_std(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length in bootstrap manifest".to_owned());
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.as_chunks::<4>().0 {
        let a = val(chunk[0]).ok_or_else(|| "invalid base64 char".to_owned())?;
        let b = val(chunk[1]).ok_or_else(|| "invalid base64 char".to_owned())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or_else(|| "invalid base64 char".to_owned())?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or_else(|| "invalid base64 char".to_owned())?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("invalid base64 padding".to_owned());
        }
    }
    Ok(out)
}

fn extract_json_str_after(text: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = text.find(&needle)?;
    let rest = text[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' | '\\' | '/' => out.push(esc),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    _ => return None,
                }
            }
            _ => out.push(ch),
        }
    }
    None
}

/// Verifies `binary_path`'s SHA-256 digest against the `binary_name` entry inside a DSSE bootstrap manifest.
pub fn verify_binary_digest_against_bootstrap_manifest(
    manifest_path: &Path,
    binary_name: &str,
    binary_path: &Path,
) -> Result<(), String> {
    let manifest_raw = read_regular_utf8_capped(manifest_path, 2 * 1024 * 1024)?;
    let payload_b64 = extract_json_str_after(&manifest_raw, "payload")
        .ok_or_else(|| "bootstrap manifest missing DSSE payload field".to_owned())?;
    let payload_bytes = decode_base64_std(&payload_b64)?;
    let payload = std::str::from_utf8(&payload_bytes)
        .map_err(|_| "bootstrap manifest payload is not valid UTF-8".to_owned())?;

    let bins_key = payload
        .find("\"binaries\"")
        .ok_or_else(|| "bootstrap manifest payload missing binaries array".to_owned())?;
    let name_marker = format!("\"name\":\"{binary_name}\"");
    let name_marker_sp = format!("\"name\": \"{binary_name}\"");
    let slice = &payload[bins_key..];
    let entry_start = slice
        .find(&name_marker)
        .or_else(|| slice.find(&name_marker_sp))
        .ok_or_else(|| format!("bootstrap manifest missing binary entry '{binary_name}'"))?;
    let entry_tail = &slice[entry_start..];
    let entry_end = entry_tail.find('}').unwrap_or(entry_tail.len());
    let expected_hex = extract_json_str_after(&entry_tail[..entry_end], "sha256_hex")
        .ok_or_else(|| format!("bootstrap manifest missing sha256_hex for '{binary_name}'"))?
        .to_ascii_lowercase();
    if expected_hex.len() != 64 || !expected_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid sha256_hex in manifest for '{binary_name}'"
        ));
    }
    let actual_hex = crate::sha256::sha256_file(binary_path)
        .map_err(|e| format!("failed to hash '{}': {e}", binary_path.display()))?
        .to_ascii_lowercase();
    if !ct_eq_bytes(actual_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err(format!(
            "SHA-256 mismatch for '{binary_name}' against bootstrap manifest"
        ));
    }
    Ok(())
}

/// Mirrors `crates/srx-policy/src/paths.rs::is_bootstrap_protected_path` with zero external crates.
pub fn is_trust_sensitive_path(rel: &str) -> bool {
    if rel.chars().any(crate::is_invisible_or_control) || rel.trim() != rel {
        return true;
    }
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.contains(':') {
        return true;
    }
    let mut normalized = rel;
    while let Some(rest) = normalized
        .strip_prefix("./")
        .or_else(|| normalized.strip_prefix('/'))
    {
        normalized = rest;
    }
    if normalized.is_empty() {
        return true;
    }
    let lower = normalized.to_ascii_lowercase();
    let segments: Vec<&str> = lower.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == ".." || s.ends_with('.') || s.ends_with(' '))
    {
        return true;
    }
    let first = segments[0];
    let last = segments[segments.len() - 1];
    if first == "plan"
        || segments.iter().any(|seg| {
            matches!(
                *seg,
                ".srx"
                    | ".cargo"
                    | ".git"
                    | ".githooks"
                    | ".agents"
                    | ".claude"
                    | ".codex"
                    | ".cursor"
                    | ".gemini"
                    | ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".kube"
                    | ".vscode"
                    | ".devcontainer"
            )
        })
    {
        return true;
    }
    if segments.len() >= 2
        && first == ".github"
        && matches!(
            segments[1],
            "workflows" | "actions" | "codeowners" | "dependabot.yml" | "dependabot.yaml"
        )
    {
        return true;
    }
    if last.starts_with("rust-toolchain") || last == ".env" || last.starts_with(".env.") {
        return true;
    }
    if segments.len() == 1 && last == "plugin.toml" {
        return true;
    }
    if matches!(
        last,
        "cargo.toml"
            | "cargo.lock"
            | "ddl.rs"
            | "deny.toml"
            | "build.rs"
            | "package.json"
            | "pnpm-workspace.yaml"
            | "pyproject.toml"
            | "setup.py"
            | "makefile"
            | "justfile"
            | "cmakelists.txt"
            | ".envrc"
            | ".npmrc"
            | ".netrc"
            | ".pypirc"
            | ".yarnrc"
            | ".yarnrc.yml"
            | ".pip.conf"
            | "dockerfile"
            | "containerfile"
            | "agents.md"
            | "claude.md"
            | "gemini.md"
            | "design.md"
            | "skill.md"
            | "codeowners"
            | ".mcp.json"
    ) {
        return true;
    }
    if segments
        .iter()
        .any(|seg| matches!(*seg, "migrations" | "auth"))
    {
        return true;
    }
    if segments.len() >= 2 {
        const BOOTSTRAP_TOOLS: &[&str] = &["srx-xtask", "srx-flow", "srx-docgen", "srx-pqc-sys"];
        const PROTECTED_CRATES: &[&str] = &[
            "srx-policy",
            "srx-sandbox",
            "srx-sandbox-sys",
            "srx-proto",
            "srx-proto-sys",
            "srx-store",
            "srx-vcs",
            "srxd",
            "srx-verify",
            "srx-oracle",
            "srx-kernel",
            "srx-sys",
            "srx-web",
            "srx",
            "srx-agent",
            "srx-llm",
            "srx-wasm",
        ];
        if (segments[0] == "tools" && BOOTSTRAP_TOOLS.contains(&segments[1]))
            || (segments[0] == "crates" && PROTECTED_CRATES.contains(&segments[1]))
        {
            return true;
        }
    }
    false
}

pub fn is_doc_or_metadata_exempt(rel: &str) -> bool {
    EXEMPT_FILES.contains(&rel) || EXEMPT_PREFIXES.iter().any(|p| rel.starts_with(p))
}

/// Return `true` if a unified diff of a `Cargo.toml` touches any `[dev-dependencies]` entry.
pub fn cargo_toml_changes_dev_deps(diff_text: &str) -> bool {
    let mut in_dev_deps = false;
    for line in diff_text.lines() {
        if line.starts_with("@@") {
            in_dev_deps = line.contains("[dev-dependencies");
            continue;
        }
        if let Some(rest) = line.strip_prefix('[').or_else(|| {
            line.strip_prefix('+')
                .or_else(|| line.strip_prefix('-'))
                .and_then(|s| s.strip_prefix('['))
        }) {
            let trimmed = rest.trim();
            if trimmed.starts_with("dev-dependencies") {
                in_dev_deps = true;
                continue;
            }
            if !trimmed.is_empty() && trimmed.ends_with(']') {
                in_dev_deps = false;
                continue;
            }
        }
        if line.starts_with("+++") || line.starts_with("---") {
            continue;
        }
        if in_dev_deps && (line.starts_with('+') || line.starts_with('-')) {
            let body = line[1..].trim();
            if !body.is_empty() && !body.starts_with('#') {
                return true;
            }
        }
    }
    false
}

/// Classify a `merge_base + ΔT` replay run into RedConfirmed, PassedOnBase, or Infra.
pub fn classify_replay_outcome(
    exit_code: Option<i32>,
    timed_out: bool,
    stdout: &str,
    stderr: &str,
) -> ReplayVerdict {
    if timed_out || exit_code == Some(137) {
        return ReplayVerdict::Infra;
    }
    if exit_code == Some(0) {
        return ReplayVerdict::PassedOnBase;
    }
    if exit_code == Some(101) {
        let combined_compile_err = stderr.contains("error[E")
            || stderr.contains("could not compile")
            || stderr.contains("failed to select a version")
            || stderr.contains("no matching package named")
            || stderr.contains("no matching package found");
        if combined_compile_err {
            return ReplayVerdict::Infra;
        }
        if stdout.contains("test result: FAILED")
            || stdout.contains("panicked at")
            || stderr.contains("panicked at")
        {
            return ReplayVerdict::RedConfirmed;
        }
    }
    ReplayVerdict::Infra
}

/// Emit a compact `< 20`-line `[T1:*]` diagnostic envelope.
pub fn format_t1_report(
    code: &str,
    target: &str,
    rule: &str,
    fix_hint: &str,
    repro_cmd: &str,
) -> String {
    format!(
        "[{code}] {target}\nrule: {rule}\nfix: {fix_hint}\nrepro: {repro_cmd}\nnote: escalate to a human after 2 failed retries on [{code}]."
    )
}

fn scrub_ci_env(cmd: &mut Command) {
    cmd.env_remove("CI");
    let gh_keys: Vec<String> = env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("GITHUB_"))
        .collect();
    for key in gh_keys {
        cmd.env_remove(key);
    }
}

fn git_stdout(repo_root: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args(args);
    let out = run_command_bounded(&mut cmd, GIT_TIMEOUT, MAX_DIFF_BYTES, MAX_STDERR_BYTES)?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn git_status_ok(repo_root: &Path, args: &[&str]) -> bool {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(repo_root).args(args);
    run_command_bounded(&mut cmd, GIT_TIMEOUT, 4_096, MAX_STDERR_BYTES)
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn find_trusted_verify_bin(repo_root: &Path, offline: bool) -> Option<PathBuf> {
    if let Ok(raw) = env::var("SRX_GATE_VERIFY_BIN")
        && !raw.trim().is_empty()
    {
        let p = PathBuf::from(raw.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(runner_tmp) = env::var("RUNNER_TEMP")
        && !runner_tmp.trim().is_empty()
    {
        let p = PathBuf::from(runner_tmp.trim())
            .join("srx-gate")
            .join("srx-verify");
        if p.is_file() {
            return Some(p);
        }
    }
    if offline {
        let shared = crate::dispatch::shared_tools_target_dir("sharbh");
        for cand in [
            shared.join("debug/srx-verify"),
            shared.join("release/srx-verify"),
            repo_root.join("target/debug/srx-verify"),
            repo_root.join("target/release/srx-verify"),
        ] {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn parse_crate_path(rel: &str) -> Option<(&str, &str, &str)> {
    let (prefix, rest) = if let Some(r) = rel.strip_prefix("crates/") {
        ("crates", r)
    } else {
        ("tools", rel.strip_prefix("tools/")?)
    };
    let (crate_name, inner) = rest.split_once('/')?;
    if crate_name.is_empty() {
        return None;
    }
    Some((prefix, crate_name, inner))
}

fn parse_crate_rel(rel: &str) -> Option<(&str, &str)> {
    let (_, crate_name, inner) = parse_crate_path(rel)?;
    Some((crate_name, inner))
}

fn resolve_crate_dir_rel(repo_root: &Path, crate_name: &str) -> PathBuf {
    let crates_rel = Path::new("crates").join(crate_name);
    if repo_root.join(&crates_rel).join("Cargo.toml").is_file() {
        return crates_rel;
    }
    let tools_rel = Path::new("tools").join(crate_name);
    if repo_root.join(&tools_rel).join("Cargo.toml").is_file() {
        return tools_rel;
    }
    crates_rel
}

fn parse_name_status(raw: &str) -> Vec<(char, String)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        let Some(status_col) = cols.first() else {
            continue;
        };
        let code = status_col.chars().next().unwrap_or('M');
        let path = if (code == 'R' || code == 'C') && cols.len() >= 3 {
            cols[2]
        } else if cols.len() >= 2 {
            cols[1]
        } else {
            continue;
        };
        out.push((code, path.to_owned()));
    }
    out
}

fn has_fix_commit_prefix(repo_root: &Path, range: &str) -> bool {
    let Ok(log) = git_stdout(repo_root, &["log", "--format=%s", range]) else {
        return false;
    };
    log.lines().any(|s| {
        let t = s.trim_start();
        t.starts_with("fix:") || t.starts_with("fix(")
    })
}

fn copy_dir_regular_files(src: &Path, dst: &Path, depth: usize) -> Result<(), String> {
    if depth > MAX_COPY_DEPTH {
        return Err(format!("copy depth exceeded {MAX_COPY_DEPTH}"));
    }
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("readdir {}: {e}", src.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_regular_files(&path, &target, depth + 1)?;
        } else if meta.is_file() {
            let bytes = crate::dispatch::read_regular_bytes_capped(&path, 16 * 1024 * 1024)
                .map_err(|e| format!("read {}: {e}", path.display()))?;
            crate::dispatch::write_atomic_nofollow(&target, &bytes)
                .map_err(|e| format!("write {}: {e}", target.display()))?;
        }
    }
    Ok(())
}

fn run_assert_delta_for_file(
    repo_root: &Path,
    merge_base: &str,
    verify_bin: &Path,
    rel: &str,
    status_code: char,
    tmp_dir: &Path,
) -> Result<(), String> {
    let before_content = if status_code == 'A' {
        String::new()
    } else {
        let spec = format!("{merge_base}:{rel}");
        git_stdout(repo_root, &["show", &spec]).unwrap_or_default()
    };
    let after_content = if status_code == 'D' {
        String::new()
    } else {
        read_regular_utf8_capped(&repo_root.join(rel), MAX_SOURCE_BYTES).unwrap_or_default()
    };
    let before_path = tmp_dir.join("before.rs");
    let after_path = tmp_dir.join("after.rs");
    crate::dispatch::write_atomic_nofollow(&before_path, before_content.as_bytes())
        .map_err(|e| format!("write before fixture: {e}"))?;
    crate::dispatch::write_atomic_nofollow(&after_path, after_content.as_bytes())
        .map_err(|e| format!("write after fixture: {e}"))?;

    let mut cmd = Command::new(verify_bin);
    cmd.args([
        "assert-delta",
        "--before",
        &before_path.to_string_lossy(),
        "--after",
        &after_path.to_string_lossy(),
        "--rel-path",
        rel,
        "--json",
    ]);
    let out = run_command_bounded(
        &mut cmd,
        Duration::from_secs(30),
        MAX_STDOUT_BYTES,
        MAX_STDERR_BYTES,
    )?;
    if out.status.code() == Some(0) {
        return Ok(());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Err(format_t1_report(
        "T1:TDD",
        rel,
        "assertion-delta gate rejected dropped assertions, tautology, or blocked pattern",
        "restore assertions or replace tautological checks (see specs/verify.md §5.3)",
        &format!("srx-verify assert-delta --before {rel} --after {rel} --json"),
    ) + &format!("\ndetail: {}", stdout.lines().next().unwrap_or("failed")))
}

/// Check out `merge_base` without `.git` into `tmp_dir` and overlay changed tests plus siblings.
pub fn prepare_merge_base_replay_dir(
    repo_root: &Path,
    merge_base: &str,
    crate_name: &str,
    test_files: &[(char, String)],
    tmp_dir: &Path,
) -> Result<(), String> {
    let git_dir = git_stdout(repo_root, &["rev-parse", "--git-dir"])?
        .trim()
        .to_owned();
    let git_dir_path = if Path::new(&git_dir).is_absolute() {
        PathBuf::from(git_dir)
    } else {
        repo_root.join(git_dir)
    };
    // `git checkout <tree> -- .` also writes the index. A private index file keeps the staged
    // changes of the caller, which are in the index of the real repository.
    let index_file = tmp_dir.join(".git-replay-index");
    let mut co_cmd = Command::new("git");
    co_cmd
        .env("GIT_INDEX_FILE", &index_file)
        .arg("--git-dir")
        .arg(&git_dir_path)
        .arg("--work-tree")
        .arg(tmp_dir)
        .args(["checkout", merge_base, "--", "."]);
    let co_out = run_command_bounded(&mut co_cmd, GIT_TIMEOUT, MAX_STDOUT_BYTES, MAX_STDERR_BYTES)?;
    let _ = fs::remove_file(&index_file);
    if !co_out.status.success() {
        return Err(format!(
            "merge_base checkout failed: {}",
            String::from_utf8_lossy(&co_out.stderr).trim()
        ));
    }

    for (code, rel) in test_files {
        if *code == 'D' {
            continue;
        }
        let src = repo_root.join(rel);
        let dst = tmp_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        let bytes = read_regular_utf8_capped(&src, MAX_SOURCE_BYTES)?;
        crate::dispatch::write_atomic_nofollow(&dst, bytes.as_bytes())
            .map_err(|e| format!("write {}: {e}", dst.display()))?;
    }

    let crate_rel = resolve_crate_dir_rel(repo_root, crate_name);
    for sub in ["common", "fixtures"] {
        let src = repo_root.join(&crate_rel).join("tests").join(sub);
        let dst = tmp_dir.join(&crate_rel).join("tests").join(sub);
        copy_dir_regular_files(&src, &dst, 0)?;
    }
    Ok(())
}

fn build_test_targets(test_files: &[(char, String)]) -> Vec<String> {
    let mut stems = BTreeSet::new();
    for (code, rel) in test_files {
        if *code == 'D' {
            continue;
        }
        if let Some((_, inner)) = parse_crate_rel(rel)
            && let Some(test_rel) = inner.strip_prefix("tests/")
            && !test_rel.contains('/')
            && let Some(stem) = test_rel.strip_suffix(".rs")
            && !stem.is_empty()
        {
            stems.insert(stem.to_owned());
        }
    }
    stems.into_iter().collect()
}

fn run_crate_cargo_test(
    work_dir: &Path,
    crate_name: &str,
    targets: &[String],
) -> (Option<i32>, bool, String, String) {
    let mut cmd = Command::new("cargo");
    cmd.current_dir(work_dir);
    cmd.env(
        "CARGO_TARGET_DIR",
        crate::dispatch::shared_tools_target_dir("sharbh"),
    );
    scrub_ci_env(&mut cmd);
    let crate_rel = resolve_crate_dir_rel(work_dir, crate_name);
    let manifest_rel = crate_rel.join("Cargo.toml");
    if (is_tier2_crate(crate_name) || crate_rel.starts_with("tools"))
        && work_dir.join(&manifest_rel).is_file()
    {
        cmd.args(["test", "--offline", "--manifest-path"])
            .arg(&manifest_rel);
    } else {
        cmd.args(["test", "--offline", "-p", crate_name]);
    }
    if targets.is_empty() {
        cmd.arg("--tests");
    } else {
        for stem in targets {
            cmd.args(["--test", stem]);
        }
    }
    match run_command_bounded(
        &mut cmd,
        Duration::from_secs(REPLAY_TIMEOUT_SECS),
        MAX_STDOUT_BYTES,
        MAX_STDERR_BYTES,
    ) {
        Ok(out) => (
            out.status.code(),
            false,
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ),
        Err(e) if e.contains("timed out") => (None, true, String::new(), e),
        Err(e) => (None, false, String::new(), e),
    }
}

/// Run trusted Red-First diff-shape replay over `<merge_base>..HEAD`.
pub fn verify_range(repo_root: &Path, base: &str, offline: bool) -> Result<u8, String> {
    let merge_base = git_stdout(repo_root, &["merge-base", base, "HEAD"])?
        .trim()
        .to_owned();
    let range = format!("{merge_base}..HEAD");
    let ns_raw = git_stdout(repo_root, &["diff", "-M", "--name-status", &range])?;
    let changes = parse_name_status(&ns_raw);
    if changes.is_empty() {
        println!("OK: empty diff in {range}; TDD replay passed.");
        return Ok(EXIT_PASS);
    }

    let is_fix = has_fix_commit_prefix(repo_root, &range);
    let mut trust_hits = Vec::new();
    let mut per_crate: BTreeMap<String, CrateChange> = BTreeMap::new();
    let mut any_non_exempt = false;

    for (code, rel) in &changes {
        if is_trust_sensitive_path(rel) {
            trust_hits.push(rel.clone());
        }
        if !is_doc_or_metadata_exempt(rel) {
            any_non_exempt = true;
        }
        if let Some((crate_name, inner)) = parse_crate_rel(rel) {
            let entry = per_crate.entry(crate_name.to_owned()).or_default();
            if inner.starts_with("src/") && inner.ends_with(".rs") {
                entry.prod_files.push(rel.clone());
            } else if inner.starts_with("tests/") && inner.ends_with(".rs") {
                entry.test_files.push((*code, rel.clone()));
            } else if inner == "Cargo.toml" {
                entry.cargo_toml_changed = true;
            }
        }
    }

    let bootstrap_manifest = env::var("SRX_BOOTSTRAP_MANIFEST")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let verify_bin = find_trusted_verify_bin(repo_root, offline);
    let mut manifest_verified = false;
    if let (Some(manifest), Some(bin)) = (bootstrap_manifest.as_deref(), verify_bin.as_ref()) {
        if let Err(err) =
            verify_binary_digest_against_bootstrap_manifest(Path::new(manifest), "srx-verify", bin)
        {
            eprintln!(
                "{}",
                format_t1_report(
                    "T1:TDD-INFRA",
                    "srx-verify",
                    &err,
                    "restore signed N-1 srx-verify binary matching SRX_BOOTSTRAP_MANIFEST",
                    &format!("cargo xtask tdd verify-range --base {base}"),
                )
            );
            return Ok(EXIT_TDD_INFRA);
        }
        manifest_verified = true;
    }

    if !trust_hits.is_empty() {
        let allow_n1 = env::var("SRX_ALLOW_PROTECTED_WITH_N1").ok().as_deref() == Some("1");
        if allow_n1 && manifest_verified {
            println!(
                "[T1:TRUST-N1] protected bootstrap paths verified under external N-1 manifest: {}",
                trust_hits.join(", ")
            );
        } else {
            eprintln!(
                "{}",
                format_t1_report(
                    "T1:TRUST",
                    &trust_hits.join(", "),
                    "edits to bootstrap-protected paths require external N-1 evaluation and maintainer walkthrough",
                    "request explicit maintainer approval or pass SRX_ALLOW_PROTECTED_WITH_N1=1 with verified SRX_BOOTSTRAP_MANIFEST",
                    &format!("cargo xtask tdd verify-range --base {base}"),
                )
            );
            return Ok(EXIT_TRUST_REVIEW);
        }
    }

    if !any_non_exempt && !is_fix {
        println!("OK: doc/metadata-only diff exempt from TDD replay.");
        return Ok(EXIT_PASS);
    }
    if per_crate
        .values()
        .all(|c| c.prod_files.is_empty() && c.test_files.is_empty())
    {
        println!("OK: no Rust crate src/tests changes in {range}.");
        return Ok(EXIT_PASS);
    }

    let tmp_guard = TempDirGuard::new("srx-tdd-replay")?;
    if let Some(ref bin) = verify_bin {
        for cc in per_crate.values() {
            for (code, rel) in &cc.test_files {
                if let Err(report) = run_assert_delta_for_file(
                    repo_root,
                    &merge_base,
                    bin,
                    rel,
                    *code,
                    tmp_guard.path(),
                ) {
                    eprintln!("{report}");
                    return Ok(EXIT_TDD_DEFECT);
                }
            }
        }
    } else if offline {
        println!(
            "UnknownReason::AvailabilityHold: srx-verify binary not found; skipping assertion-delta check."
        );
    } else {
        eprintln!(
            "{}",
            format_t1_report(
                "T1:TDD-INFRA",
                "srx-verify",
                "trusted srx-verify binary missing from SRX_GATE_VERIFY_BIN and $RUNNER_TEMP/srx-gate/",
                "restore trusted merge_base srx-verify artifact",
                &format!("cargo xtask tdd verify-range --base {base}"),
            )
        );
        return Ok(EXIT_TDD_INFRA);
    }

    for (crate_name, cc) in &per_crate {
        if cc.prod_files.is_empty() {
            continue;
        }
        let crate_rel = resolve_crate_dir_rel(repo_root, crate_name);
        let manifest_spec = format!("{merge_base}:{}/Cargo.toml", crate_rel.display());
        let is_new_crate = !git_status_ok(repo_root, &["cat-file", "-e", &manifest_spec]);
        let targets = build_test_targets(&cc.test_files);

        if is_tier2_crate(crate_name) || crate_rel.starts_with("tools") || is_new_crate {
            let (code, timed_out, _stdout, stderr) =
                run_crate_cargo_test(repo_root, crate_name, &targets);
            if timed_out || code != Some(0) {
                eprintln!(
                    "{}",
                    format_t1_report(
                        if timed_out { "T1:TDD-INFRA" } else { "T1:TDD" },
                        crate_name,
                        "HEAD tests failed for Tier 2 or new crate",
                        stderr.lines().next().unwrap_or("inspect test output"),
                        &format!("cargo test --offline -p {crate_name}"),
                    )
                );
                return Ok(if timed_out {
                    EXIT_TDD_INFRA
                } else {
                    EXIT_TDD_DEFECT
                });
            }
            continue;
        }

        if cc.cargo_toml_changed {
            let diff_spec = format!("{}/Cargo.toml", crate_rel.display());
            let diff_text =
                git_stdout(repo_root, &["diff", &range, "--", &diff_spec]).unwrap_or_default();
            if cargo_toml_changes_dev_deps(&diff_text) {
                let (code, timed_out, _stdout, stderr) =
                    run_crate_cargo_test(repo_root, crate_name, &targets);
                if timed_out || code != Some(0) {
                    eprintln!(
                        "{}",
                        format_t1_report(
                            if timed_out { "T1:TDD-INFRA" } else { "T1:TDD" },
                            crate_name,
                            "HEAD tests failed with modified [dev-dependencies]",
                            stderr.lines().next().unwrap_or("inspect test output"),
                            &format!("cargo test --offline -p {crate_name}"),
                        )
                    );
                    return Ok(if timed_out {
                        EXIT_TDD_INFRA
                    } else {
                        EXIT_TDD_DEFECT
                    });
                }
                eprintln!(
                    "{}",
                    format_t1_report(
                        "T1:TRUST",
                        &diff_spec,
                        "[dev-dependencies] modified; quarantined from merge_base replay",
                        "request maintainer review before merging dependency changes",
                        &format!("cargo xtask tdd verify-range --base {base}"),
                    )
                );
                return Ok(EXIT_TRUST_REVIEW);
            }
        }

        let live_tests: Vec<(char, String)> = cc
            .test_files
            .iter()
            .filter(|(c, _)| *c != 'D')
            .cloned()
            .collect();
        if live_tests.is_empty() {
            let refactor_ok = env::var("SRX_REFACTOR_ONLY").ok().as_deref() == Some("1");
            if !refactor_ok {
                if offline {
                    println!(
                        "UnknownReason::AvailabilityHold: SRX_REFACTOR_ONLY not set locally for '{crate_name}' (CI derives from Refactor-Only label)."
                    );
                } else {
                    eprintln!(
                        "{}",
                        format_t1_report(
                            "T1:TDD",
                            crate_name,
                            "Tier 1 production edits require changed external tests/*.rs or Refactor-Only label",
                            "add a Red-First test under tests/*.rs or apply maintainer label Refactor-Only",
                            &format!("cargo xtask tdd verify-range --base {base}"),
                        )
                    );
                    return Ok(EXIT_TDD_DEFECT);
                }
            }
            let (code, timed_out, _stdout, stderr) =
                run_crate_cargo_test(repo_root, crate_name, &[]);
            if timed_out || code != Some(0) {
                eprintln!(
                    "{}",
                    format_t1_report(
                        if timed_out { "T1:TDD-INFRA" } else { "T1:TDD" },
                        crate_name,
                        "unchanged tests/*.rs failed on HEAD",
                        stderr.lines().next().unwrap_or("inspect test output"),
                        &format!("cargo test --offline -p {crate_name} --tests"),
                    )
                );
                return Ok(if timed_out {
                    EXIT_TDD_INFRA
                } else {
                    EXIT_TDD_DEFECT
                });
            }
            continue;
        }

        let replay_dir = tmp_guard.path().join(format!("replay-{crate_name}"));
        fs::create_dir_all(&replay_dir).map_err(|e| format!("mkdir replay dir: {e}"))?;
        if let Err(e) = prepare_merge_base_replay_dir(
            repo_root,
            &merge_base,
            crate_name,
            &live_tests,
            &replay_dir,
        ) {
            eprintln!(
                "{}",
                format_t1_report(
                    "T1:TDD-INFRA",
                    crate_name,
                    "failed to prepare merge_base replay worktree",
                    &e,
                    &format!("cargo xtask tdd verify-range --base {base}"),
                )
            );
            return Ok(EXIT_TDD_INFRA);
        }

        let (base_code, base_timed_out, base_stdout, base_stderr) =
            run_crate_cargo_test(&replay_dir, crate_name, &targets);
        match classify_replay_outcome(base_code, base_timed_out, &base_stdout, &base_stderr) {
            ReplayVerdict::RedConfirmed => {}
            ReplayVerdict::PassedOnBase => {
                eprintln!(
                    "{}",
                    format_t1_report(
                        "T1:TDD",
                        crate_name,
                        "new/modified tests/*.rs passed on merge_base (not Red-First)",
                        "strengthen test assertions so they fail without the production fix",
                        &format!("cargo xtask tdd verify-range --base {base}"),
                    )
                );
                return Ok(EXIT_TDD_DEFECT);
            }
            ReplayVerdict::Infra => {
                eprintln!(
                    "{}",
                    format_t1_report(
                        "T1:TDD-INFRA",
                        crate_name,
                        "merge_base replay failed due to compile error, OOM, timeout, or cache miss",
                        base_stderr
                            .lines()
                            .next()
                            .unwrap_or("inspect replay output"),
                        &format!("cargo xtask tdd verify-range --base {base}"),
                    )
                );
                return Ok(EXIT_TDD_INFRA);
            }
        }

        let (head_code, head_timed_out, _head_stdout, head_stderr) =
            run_crate_cargo_test(repo_root, crate_name, &targets);
        if head_timed_out || head_code != Some(0) {
            eprintln!(
                "{}",
                format_t1_report(
                    if head_timed_out {
                        "T1:TDD-INFRA"
                    } else {
                        "T1:TDD"
                    },
                    crate_name,
                    "tests confirmed Red on merge_base but failed on HEAD",
                    head_stderr
                        .lines()
                        .next()
                        .unwrap_or("inspect HEAD test output"),
                    &format!("cargo test --offline -p {crate_name}"),
                )
            );
            return Ok(if head_timed_out {
                EXIT_TDD_INFRA
            } else {
                EXIT_TDD_DEFECT
            });
        }
    }

    println!("OK: TDD verify-range passed for {range}.");
    Ok(EXIT_PASS)
}

/// Run offline local check (`validate`, touched-crate `clippy`/`test`, and `tdd verify-range`).
pub fn run_check(repo_root: &Path, base: &str, _offline: bool) -> Result<u8, String> {
    crate::validate::run(repo_root)?;
    let merge_base = git_stdout(repo_root, &["merge-base", base, "HEAD"])?
        .trim()
        .to_owned();
    let changed = git_stdout(
        repo_root,
        &["diff", "--name-only", &format!("{merge_base}..HEAD")],
    )?;
    let mut touched = BTreeSet::new();
    for line in changed.lines() {
        if let Some((crate_name, _)) = parse_crate_rel(line.trim()) {
            touched.insert(crate_name.to_owned());
        }
    }
    if touched.is_empty() {
        println!("Skipped: no crates modified relative to {base}.");
    } else {
        for crate_name in &touched {
            let mut clippy_cmd = Command::new("cargo");
            clippy_cmd.current_dir(repo_root);
            clippy_cmd.env(
                "CARGO_TARGET_DIR",
                crate::dispatch::shared_tools_target_dir("sharbh"),
            );
            let crate_rel = resolve_crate_dir_rel(repo_root, crate_name);
            let manifest_rel = crate_rel.join("Cargo.toml");
            if (is_tier2_crate(crate_name) || crate_rel.starts_with("tools"))
                && repo_root.join(&manifest_rel).is_file()
            {
                clippy_cmd
                    .args(["clippy", "--offline", "--manifest-path"])
                    .arg(&manifest_rel)
                    .args(["--all-targets", "--", "-D", "warnings"]);
            } else {
                clippy_cmd.args([
                    "clippy",
                    "--offline",
                    "-p",
                    crate_name,
                    "--all-targets",
                    "--",
                    "-D",
                    "warnings",
                ]);
            }
            let out = run_command_bounded(
                &mut clippy_cmd,
                Duration::from_secs(REPLAY_TIMEOUT_SECS),
                MAX_STDOUT_BYTES,
                MAX_STDERR_BYTES,
            )?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if stderr.contains("attempting to make an HTTP request")
                    || stderr.contains("no matching package named")
                {
                    println!(
                        "UnknownReason::AvailabilityHold: offline cargo cache missing for {crate_name}."
                    );
                } else {
                    eprintln!("{stderr}");
                    return Ok(EXIT_TDD_DEFECT);
                }
            }
        }
    }
    verify_range(repo_root, base, true)
}

pub fn run_cli(repo_root: &Path, args: &[String]) -> Result<u8, String> {
    match args.first().map(String::as_str) {
        Some("verify-range") => {
            let mut base: Option<String> = None;
            let mut offline = false;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--base" => {
                        i += 1;
                        base = args.get(i).cloned();
                    }
                    "--offline" => offline = true,
                    other => return Err(format!("Unknown tdd verify-range argument '{other}'.")),
                }
                i += 1;
            }
            let base_ref = base.ok_or_else(|| "Missing required --base <sha>.".to_owned())?;
            verify_range(repo_root, &base_ref, offline)
        }
        Some("clippy-ratchet") => {
            let mut offline = false;
            for arg in &args[1..] {
                match arg.as_str() {
                    "--offline" => offline = true,
                    other => return Err(format!("Unknown tdd clippy-ratchet argument '{other}'.")),
                }
            }
            crate::ratchet::run_clippy_ratchet(repo_root, offline)
        }
        Some("cdp") => {
            let mut offline = false;
            let mut check_env = false;
            let mut runs: u32 = 1;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--offline" => offline = true,
                    "--check-env" => check_env = true,
                    "--runs" => {
                        i += 1;
                        let raw = args
                            .get(i)
                            .ok_or_else(|| "Missing value for --runs.".to_owned())?;
                        runs = raw
                            .parse::<u32>()
                            .map_err(|_| format!("Invalid --runs integer '{raw}'."))?;
                    }
                    other => return Err(format!("Unknown tdd cdp argument '{other}'.")),
                }
                i += 1;
            }
            if check_env {
                crate::cdp::check_cdp_env()
            } else {
                crate::cdp::run_cdp_gate_with_runs(repo_root, offline, runs)
            }
        }
        Some("metrics") => {
            let mut opts = crate::tdd_metrics::MetricsOptions::default();
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--window-days" => {
                        i += 1;
                        let raw = args
                            .get(i)
                            .ok_or_else(|| "Missing value for --window-days.".to_owned())?;
                        opts.window_days = raw
                            .parse::<u32>()
                            .map_err(|_| format!("Invalid --window-days integer '{raw}'."))?;
                    }
                    "--since-ref" => {
                        i += 1;
                        let raw = args
                            .get(i)
                            .ok_or_else(|| "Missing value for --since-ref.".to_owned())?;
                        opts.since_ref = Some(raw.clone());
                    }
                    "--base" => {
                        i += 1;
                        let raw = args
                            .get(i)
                            .ok_or_else(|| "Missing value for --base.".to_owned())?;
                        opts.base_ref = raw.clone();
                    }
                    "--offline" => opts.offline = true,
                    "--json" => opts.format = crate::tdd_metrics::MetricsFormat::Json,
                    "--markdown" => opts.format = crate::tdd_metrics::MetricsFormat::Markdown,
                    other => return Err(format!("Unknown tdd metrics argument '{other}'.")),
                }
                i += 1;
            }
            let report = crate::tdd_metrics::collect_metrics(repo_root, &opts)?;
            let rendered = match opts.format {
                crate::tdd_metrics::MetricsFormat::Text => {
                    crate::tdd_metrics::format_text_report(&report)
                }
                crate::tdd_metrics::MetricsFormat::Json => {
                    crate::tdd_metrics::format_json_report(&report)
                }
                crate::tdd_metrics::MetricsFormat::Markdown => {
                    crate::tdd_metrics::format_markdown_report(&report)
                }
            };
            print!("{rendered}");
            Ok(EXIT_PASS)
        }
        Some("-h" | "--help" | "help") | None => {
            println!(
                "Usage: cargo xtask tdd <verify-range --base <sha> [--offline] | clippy-ratchet [--offline] | cdp [--offline] [--runs <N>] [--check-env] | metrics [--window-days <N>] [--since-ref <ref>] [--base <ref>] [--offline] [--json|--markdown]>"
            );
            Ok(EXIT_PASS)
        }
        Some(other) => Err(format!(
            "Unknown tdd subcommand '{other}'. Use verify-range, clippy-ratchet, cdp, or metrics."
        )),
    }
}

pub fn run_check_cli(repo_root: &Path, args: &[String]) -> Result<u8, String> {
    let mut base: Option<String> = None;
    let mut offline = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--base" => {
                i += 1;
                base = args.get(i).cloned();
            }
            "--offline" => offline = true,
            "-h" | "--help" | "help" => {
                println!("Usage: cargo xtask check [--offline] --base <sha>");
                return Ok(EXIT_PASS);
            }
            other => return Err(format!("Unknown check argument '{other}'.")),
        }
        i += 1;
    }
    let base_ref = base.unwrap_or_else(|| "origin/main".to_owned());
    run_check(repo_root, &base_ref, offline)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier2_allowlist_has_exact_ten_crates() {
        assert_eq!(TIER2_CRATES.len(), 10);
        for c in [
            "srx-docgen",
            "srx-dossier",
            "srx-font",
            "srx-icons",
            "srx-pitch",
            "srx-site",
            "srx-track",
            "srx-xtask",
            "srx-arcade-sys",
            "srx-island-sys",
        ] {
            assert!(is_tier2_crate(c), "missing Tier 2 crate {c}");
        }
        assert!(!is_tier2_crate("srxd"));
        assert!(!is_tier2_crate("srx-ui"));
    }

    #[test]
    fn trust_and_exempt_paths_classify_correctly() {
        assert!(is_trust_sensitive_path(".cargo/config.toml"));
        assert!(is_trust_sensitive_path("build.rs"));
        assert!(is_trust_sensitive_path("crates/srx-sys/build.rs"));
        assert!(is_trust_sensitive_path("tools/srx-xtask/src/tdd.rs"));
        assert!(is_trust_sensitive_path("crates/srx-verify/src/main.rs"));
        assert!(is_trust_sensitive_path("crates/srx-proto/src/lib.rs"));
        assert!(!is_trust_sensitive_path("crates/srx-kit/src/lib.rs"));

        assert!(is_doc_or_metadata_exempt("design/testing.md"));
        assert!(is_doc_or_metadata_exempt("Cargo.lock"));
        assert!(is_doc_or_metadata_exempt("CHANGELOG.d/fix.md"));
        assert!(!is_doc_or_metadata_exempt("crates/srx-proto/src/lib.rs"));
    }

    #[test]
    fn dev_deps_diff_detection_works() {
        let dev_diff = "@@ -10,2 +10,3 @@ [dev-dependencies]\n proptest = \"1\"\n+fake = \"0.1\"\n";
        assert!(cargo_toml_changes_dev_deps(dev_diff));
        let prod_diff = "@@ -5,2 +5,3 @@ [dependencies]\n subtle = \"2\"\n+zeroize = \"1\"\n";
        assert!(!cargo_toml_changes_dev_deps(prod_diff));
    }

    #[test]
    fn classify_replay_outcome_distinguishes_red_pass_and_infra() {
        assert_eq!(
            classify_replay_outcome(Some(101), false, "test result: FAILED. 0 passed", ""),
            ReplayVerdict::RedConfirmed
        );
        assert_eq!(
            classify_replay_outcome(Some(0), false, "test result: ok.", ""),
            ReplayVerdict::PassedOnBase
        );
        assert_eq!(
            classify_replay_outcome(Some(101), false, "", "error[E0425]: cannot find value"),
            ReplayVerdict::Infra
        );
        assert_eq!(
            classify_replay_outcome(Some(137), false, "", ""),
            ReplayVerdict::Infra
        );
        assert_eq!(
            classify_replay_outcome(None, true, "", "timed out"),
            ReplayVerdict::Infra
        );
    }

    #[test]
    fn format_t1_report_stays_under_twenty_lines() {
        let msg = format_t1_report(
            "T1:TDD",
            "srx-proto",
            "passed on merge_base",
            "strengthen test",
            "cargo xtask tdd verify-range --base origin/main",
        );
        assert!(msg.lines().count() < 20);
        assert!(msg.contains("[T1:TDD]"));
        assert!(msg.contains("escalate"));
    }
}
