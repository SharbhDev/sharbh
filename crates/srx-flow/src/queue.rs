use crate::fragment::fold_changelog_fragments;
use crate::guard::{escape_json_str, redact_secrets};
use crate::lock::{FlowLock, now_epoch_secs};
use crate::worktree::{
    BUILD_VERIFY_TIMEOUT, GIT_CMD_TIMEOUT, MAX_CMD_STDERR_BYTES, MAX_CMD_STDOUT_BYTES,
    PROBE_CMD_TIMEOUT, common_git_dir, git_output, git_run, hardened_git_cmd, repo_prefix_for,
    resolve_worktree_root, run_command_bounded, validate_slug, worktree_path_for_repo,
};
use std::env;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const QUEUE_FILE_NAME: &str = "queue.tsv";
pub const EVENTS_FILE_NAME: &str = "events.jsonl";
pub const VERIFIED_REF: &str = "refs/heads/refinery/verified";
pub const LEGACY_VERIFIED_REF: &str = "refs/refinery/staging/verified";
pub const STAGE_WORKTREE_NAME: &str = "sharbh-refinery-stage";

/// Delete any stale local `refs/refinery/staging/verified` ref left by older versions.
pub fn cleanup_legacy_verified_ref(repo: &Path) {
    if git_output(repo, &["rev-parse", "--verify", LEGACY_VERIFIED_REF]).is_ok() {
        let _ = git_run(repo, &["update-ref", "-d", LEGACY_VERIFIED_REF]);
    }
}

pub fn stage_worktree_name_for(repo: &Path) -> String {
    format!("{}-refinery-stage", repo_prefix_for(repo))
}
pub const REFINERY_TARGET_DIR_NAME: &str = ".srx-target-refinery";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureAttribution {
    Ok,
    CodeDefect,
    SpecDefect,
    OracleDefect,
    SandboxFault,
    ToolchainFault,
    AvailabilityHold,
}

impl FailureAttribution {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "Ok",
            Self::CodeDefect => "CodeDefect",
            Self::SpecDefect => "SpecDefect",
            Self::OracleDefect => "OracleDefect",
            Self::SandboxFault => "SandboxFault",
            Self::ToolchainFault => "ToolchainFault",
            Self::AvailabilityHold => "AvailabilityHold",
        }
    }
}

impl fmt::Display for FailureAttribution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BisectOutcome {
    AllPassed {
        tip: String,
    },
    Partial {
        passed: Vec<QueueRow>,
        culprits: Vec<QueueRow>,
        interaction_conflicts: Vec<QueueRow>,
        last_tip: Option<String>,
    },
    Halted {
        attribution: FailureAttribution,
        untouched: Vec<QueueRow>,
    },
}

/// Recursively bisect a batch to isolate CodeDefect culprits.
/// Halts immediately on non-CodeDefect attribution so infrastructure faults never reject good work.
pub fn bisect_batch<F>(items: &[QueueRow], max_depth: u8, eval: &mut F) -> BisectOutcome
where
    F: FnMut(&[QueueRow]) -> Result<String, FailureAttribution>,
{
    if items.is_empty() {
        return BisectOutcome::AllPassed { tip: String::new() };
    }
    match eval(items) {
        Ok(tip) => BisectOutcome::AllPassed { tip },
        Err(FailureAttribution::CodeDefect) => {
            if items.len() == 1 || max_depth == 0 {
                return BisectOutcome::Partial {
                    passed: Vec::new(),
                    culprits: items.to_vec(),
                    interaction_conflicts: Vec::new(),
                    last_tip: None,
                };
            }
            let mid = items.len() / 2;
            let left = &items[..mid];
            let right = &items[mid..];
            let left_res = bisect_batch(left, max_depth - 1, eval);
            if let BisectOutcome::Halted { attribution, .. } = left_res {
                return BisectOutcome::Halted {
                    attribution,
                    untouched: items.to_vec(),
                };
            }
            let right_res = bisect_batch(right, max_depth - 1, eval);
            if let BisectOutcome::Halted { attribution, .. } = right_res {
                return BisectOutcome::Halted {
                    attribution,
                    untouched: items.to_vec(),
                };
            }

            if matches!(left_res, BisectOutcome::AllPassed { .. })
                && matches!(right_res, BisectOutcome::AllPassed { .. })
            {
                return BisectOutcome::Partial {
                    passed: Vec::new(),
                    culprits: Vec::new(),
                    interaction_conflicts: items.to_vec(),
                    last_tip: None,
                };
            }

            let mut passed = Vec::new();
            let mut culprits = Vec::new();
            let mut interaction_conflicts = Vec::new();
            let mut last_tip = None;

            for (slice, res) in [(left, left_res), (right, right_res)] {
                match res {
                    BisectOutcome::AllPassed { tip } => {
                        passed.extend_from_slice(slice);
                        last_tip = Some(tip);
                    }
                    BisectOutcome::Partial {
                        passed: p,
                        culprits: c,
                        interaction_conflicts: ic,
                        last_tip: t,
                    } => {
                        passed.extend(p);
                        culprits.extend(c);
                        interaction_conflicts.extend(ic);
                        if t.is_some() {
                            last_tip = t;
                        }
                    }
                    BisectOutcome::Halted { .. } => {}
                }
            }

            BisectOutcome::Partial {
                passed,
                culprits,
                interaction_conflicts,
                last_tip,
            }
        }
        Err(attr) => BisectOutcome::Halted {
            attribution: attr,
            untouched: items.to_vec(),
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueRow {
    pub queue_id: u64,
    pub slug: String,
    pub head_oid: String,
    pub target_branch: String,
    pub state: String,
    pub enqueued_epoch: u64,
    pub updated_epoch: u64,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct StepReport {
    pub batch_id: u64,
    pub claimed: Vec<QueueRow>,
    pub advanced_to: Option<String>,
    pub attribution: String,
    pub dry_run: bool,
    pub landed: Vec<String>,
    pub rejected: Vec<String>,
    pub conflicts: Vec<String>,
}

struct StageGuard {
    repo: PathBuf,
    path: PathBuf,
}

impl StageGuard {
    fn prepare(repo: &Path, stage_path: &Path, base_oid: &str) -> Result<Self, String> {
        remove_stage_dir(repo, stage_path);
        if let Some(parent) = stage_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let stage_str = stage_path.to_string_lossy().into_owned();
        git_run(repo, &["worktree", "add", "--detach", &stage_str, base_oid])?;
        Ok(Self {
            repo: repo.to_path_buf(),
            path: stage_path.to_path_buf(),
        })
    }
}

impl Drop for StageGuard {
    fn drop(&mut self) {
        remove_stage_dir(&self.repo, &self.path);
    }
}

fn remove_stage_dir(repo: &Path, stage_path: &Path) {
    if stage_path.exists() {
        let stage_str = stage_path.to_string_lossy().into_owned();
        let _ = git_run(repo, &["worktree", "remove", "--force", &stage_str]);
        if stage_path.exists() {
            let _ = fs::remove_dir_all(stage_path);
        }
    }
    let _ = git_run(repo, &["worktree", "prune"]);
}

const MAX_QUEUE_FILE_BYTES: u64 = 4 * 1024 * 1024;

fn load_rows(common: &Path) -> Result<Vec<QueueRow>, String> {
    let path = common.join("srx-flow").join(QUEUE_FILE_NAME);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("failed to stat {}: {e}", path.display())),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err(format!(
                "refusing symlink or non-regular queue file: {}",
                path.display()
            ));
        }
        Ok(_) => {}
    }
    let text = crate::lock::read_regular_utf8_capped(&path, MAX_QUEUE_FILE_BYTES)?;
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 8 {
            continue;
        }
        let queue_id = cols[0]
            .parse::<u64>()
            .map_err(|_| format!("invalid queue_id: {}", cols[0]))?;
        let enqueued_epoch = cols[5].parse::<u64>().unwrap_or(0);
        let updated_epoch = cols[6].parse::<u64>().unwrap_or(0);
        out.push(QueueRow {
            queue_id,
            slug: cols[1].to_owned(),
            head_oid: cols[2].to_owned(),
            target_branch: cols[3].to_owned(),
            state: cols[4].to_owned(),
            enqueued_epoch,
            updated_epoch,
            note: cols[7].to_owned(),
        });
    }
    Ok(out)
}

fn save_rows(common: &Path, rows: &[QueueRow]) -> Result<(), String> {
    let dir = common.join("srx-flow");
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let path = dir.join(QUEUE_FILE_NAME);
    let mut buf = String::from(
        "# queue_id\tslug\thead_oid\ttarget_branch\tstate\tenqueued_epoch\tupdated_epoch\tnote\n",
    );
    for r in rows {
        let clean_note = r.note.replace(['\t', '\r', '\n'], " ");
        buf.push_str(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            r.queue_id,
            r.slug,
            r.head_oid,
            r.target_branch,
            r.state,
            r.enqueued_epoch,
            r.updated_epoch,
            clean_note
        ));
    }
    fs::write(&path, buf).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(())
}

/// Probe whether `sccache` is available on PATH.
pub fn sccache_available() -> bool {
    let mut cmd = Command::new("sccache");
    cmd.arg("--version");
    run_command_bounded(&mut cmd, None, PROBE_CMD_TIMEOUT, 4_096, 4_096)
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Build isolated environment variables for Refinery verification commands.
pub fn build_env_for_stage(wt_root: &Path, stage: &Path) -> Vec<(String, String)> {
    let mut vars = vec![
        (
            "CARGO_TARGET_DIR".to_owned(),
            wt_root
                .join(REFINERY_TARGET_DIR_NAME)
                .to_string_lossy()
                .into_owned(),
        ),
        ("CARGO_INCREMENTAL".to_owned(), "0".to_owned()),
    ];
    if sccache_available() {
        vars.push(("RUSTC_WRAPPER".to_owned(), "sccache".to_owned()));
        vars.push((
            "SCCACHE_BASEDIRS".to_owned(),
            stage.to_string_lossy().into_owned(),
        ));
    }
    vars
}

/// Return true when commits between `base_oid` and `HEAD` touch any Cargo manifest or lockfile.
pub fn touches_dependency_manifests(stage: &Path, base_oid: &str) -> bool {
    let diff = git_output(stage, &["diff", "--name-only", base_oid, "HEAD"]).unwrap_or_default();
    diff.lines().any(|line| {
        let p = line.trim();
        p == "Cargo.toml"
            || p == "Cargo.lock"
            || p.ends_with("/Cargo.toml")
            || p.ends_with("/Cargo.lock")
    })
}

/// Run the Gate 1 dependency check when changes touch Cargo manifests or lockfiles.
pub fn check_dependency_lane(
    repo: &Path,
    base_ref: &str,
    require_deny: bool,
) -> Result<String, FailureAttribution> {
    let base_oid = git_output(repo, &["rev-parse", base_ref])
        .map_err(|_| FailureAttribution::ToolchainFault)?
        .trim()
        .to_owned();
    if !touches_dependency_manifests(repo, &base_oid) {
        return Ok("clean: no Cargo manifest changes".to_owned());
    }
    if !repo.join("deny.toml").is_file() || !repo.join("Cargo.toml").is_file() {
        return Ok("skipped: no workspace deny.toml".to_owned());
    }
    let mut deny_ver_cmd = Command::new("cargo");
    deny_ver_cmd.args(["deny", "--version"]);
    let deny_present =
        run_command_bounded(&mut deny_ver_cmd, None, PROBE_CMD_TIMEOUT, 4_096, 4_096)
            .map(|o| o.status.success())
            .unwrap_or(false);
    if !deny_present {
        if require_deny {
            return Err(FailureAttribution::AvailabilityHold);
        }
        return Ok("advisory: cargo-deny unavailable (AvailabilityHold)".to_owned());
    }
    let mut deny_cmd = Command::new("cargo");
    deny_cmd
        .args(["deny", "check", "--config", "deny.toml"])
        .current_dir(repo);
    let out = run_command_bounded(
        &mut deny_cmd,
        None,
        BUILD_VERIFY_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|_| FailureAttribution::ToolchainFault)?;
    if out.status.success() {
        Ok("ok: cargo-deny passed".to_owned())
    } else {
        Err(FailureAttribution::CodeDefect)
    }
}

/// Compute a lowercase 64-hex SHA-256 digest using OS tooling (`shasum` or `sha256sum`).
pub fn sha256_bytes_via_os(data: &[u8]) -> Result<String, String> {
    let candidates: &[(&str, &[&str])] = &[("shasum", &["-a", "256"]), ("sha256sum", &[])];
    for &(bin, args) in candidates {
        let mut cmd = Command::new(bin);
        cmd.args(args);
        let Ok(out) = run_command_bounded(
            &mut cmd,
            Some(data),
            GIT_CMD_TIMEOUT,
            4_096,
            MAX_CMD_STDERR_BYTES,
        ) else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        if let Some(hex) = stdout.split_whitespace().next()
            && hex.len() == 64
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Ok(hex.to_ascii_lowercase());
        }
    }
    Err("no SHA-256 tool succeeded (tried shasum -a 256 and sha256sum).".to_owned())
}

/// Append one AdeSpanEvent-aligned JSONL diagnostic line with secret redaction.
pub fn emit_event(
    common: &Path,
    batch_id: u64,
    slug: &str,
    event: &str,
    attribution: &str,
) -> Result<(), String> {
    let dir = common.join("srx-flow");
    fs::create_dir_all(&dir).map_err(|e| format!("failed to create {}: {e}", dir.display()))?;
    let path = dir.join(EVENTS_FILE_NAME);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let ts = now_epoch_secs();
    let trace_id = format!("flow-{ts}");
    let span_id = format!("b{batch_id}-{ts}");
    let session_id = env::var("SRX_SESSION_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "refinery".to_owned());
    let ready_queue_len = load_rows(common)
        .map(|rows| rows.iter().filter(|r| r.state == "Queued").count())
        .unwrap_or(0);
    let sccache_enabled = sccache_available();
    let cargo_incremental_drift = env::var("CARGO_INCREMENTAL")
        .ok()
        .is_some_and(|v| !v.trim().is_empty() && v.trim() != "0");
    let lock_pid = std::process::id();
    let safe_slug = escape_json_str(&redact_secrets(slug));
    let safe_session = escape_json_str(&redact_secrets(&session_id));
    let safe_event = escape_json_str(&redact_secrets(event));
    let safe_attr = escape_json_str(&redact_secrets(attribution));
    let line = format!(
        "{{\"trace_id\":\"{}\",\"span_id\":\"{}\",\"parent_span_id\":null,\"change_id\":\"{}\",\"session_id\":\"{}\",\"span_bucket\":\"D\",\"dropped_spans_total\":0,\"batch_id\":{},\"worktree_slug\":\"{}\",\"lock_pid\":{},\"ready_queue_len\":{},\"sccache_enabled\":{},\"cargo_incremental_drift\":{},\"event\":\"{}\",\"attribution\":\"{}\",\"ts_epoch\":{}}}\n",
        escape_json_str(&trace_id),
        escape_json_str(&span_id),
        safe_slug,
        safe_session,
        batch_id,
        safe_slug,
        lock_pid,
        ready_queue_len,
        sccache_enabled,
        cargo_incremental_drift,
        safe_event,
        safe_attr,
        ts
    );
    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to append {}: {e}", path.display()))?;
    Ok(())
}

pub fn enqueue(repo: &Path, slug: &str, target_branch: &str) -> Result<QueueRow, String> {
    validate_slug(slug)?;
    let root = resolve_worktree_root(repo)?;
    let wt_path = worktree_path_for_repo(repo, &root, slug);
    if !wt_path.exists() {
        return Err(format!("worktree not found: {}", wt_path.display()));
    }
    let head = git_output(&wt_path, &["rev-parse", "HEAD"])?;
    let head_oid = head.trim().to_owned();
    let common = common_git_dir(repo)?;
    let _lock = FlowLock::acquire(&common)?;
    let mut rows = load_rows(&common)?;
    if let Some(existing) = rows
        .iter()
        .find(|r| r.slug == slug && r.head_oid == head_oid && r.state != "Rejected")
    {
        return Ok(existing.clone());
    }
    let next_id = rows.iter().map(|r| r.queue_id).max().unwrap_or(0) + 1;
    let ts = now_epoch_secs();
    let row = QueueRow {
        queue_id: next_id,
        slug: slug.to_owned(),
        head_oid,
        target_branch: target_branch.to_owned(),
        state: "Queued".to_owned(),
        enqueued_epoch: ts,
        updated_epoch: ts,
        note: "pending".to_owned(),
    };
    rows.push(row.clone());
    save_rows(&common, &rows)?;
    emit_event(&common, 0, slug, "enqueue", FailureAttribution::Ok.as_str())?;
    Ok(row)
}

pub fn status_summary(repo: &Path, max_batch: usize) -> Result<String, String> {
    let common = common_git_dir(repo)?;
    let rows = load_rows(&common)?;
    let ready_len = rows.iter().filter(|r| r.state == "Queued").count();
    let effective_batch = ready_len.clamp(0, max_batch.max(1));
    let holder = FlowLock::try_read_holder(&common).unwrap_or_else(|| "none".to_owned());
    let mut out = format!(
        "ready_queue_len={ready_len} effective_batch={effective_batch} max_batch={} lock={holder}\n",
        max_batch.max(1)
    );
    for r in &rows {
        out.push_str(&format!(
            "  #{} {} {} {} -> {} ({})\n",
            r.queue_id,
            r.state,
            r.slug,
            &r.head_oid[..r.head_oid.len().min(10)],
            r.target_branch,
            r.note
        ));
    }
    Ok(out.trim_end().to_owned())
}

fn is_ancestor(repo: &Path, ancestor: &str, descendant: &str) -> bool {
    let mut cmd = hardened_git_cmd(repo);
    cmd.args(["merge-base", "--is-ancestor", ancestor, descendant]);
    run_command_bounded(&mut cmd, None, GIT_CMD_TIMEOUT, 4_096, MAX_CMD_STDERR_BYTES)
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Return the merge base of `a` and `b`.
/// A missing merge base or an unknown object is a defect of the queued row, so it maps to
/// `CodeDefect`. A git spawn failure maps to `ToolchainFault`.
fn merge_base(repo: &Path, a: &str, b: &str) -> Result<String, FailureAttribution> {
    let mut cmd = hardened_git_cmd(repo);
    cmd.args(["merge-base", a, b]);
    let out = run_command_bounded(&mut cmd, None, GIT_CMD_TIMEOUT, 4_096, MAX_CMD_STDERR_BYTES)
        .map_err(|_| FailureAttribution::ToolchainFault)?;
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if !out.status.success() || oid.is_empty() {
        return Err(FailureAttribution::CodeDefect);
    }
    Ok(oid)
}

fn should_sync_docs(stage: &Path, base_oid: &str) -> bool {
    if !stage.join("crates/srx-xtask/Cargo.toml").is_file() {
        return false;
    }
    let diff = git_output(stage, &["diff", "--name-only", base_oid, "HEAD"]).unwrap_or_default();
    diff.lines().any(|line| {
        line.ends_with(".md")
            || line == "VERSION"
            || line == "Cargo.toml"
            || line.starts_with("scripts/")
            || line.starts_with("crates/srx-xtask/")
            || line.starts_with("brand/")
    })
}

fn stage_is_dirty(stage: &Path) -> bool {
    git_output(stage, &["status", "--porcelain"])
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

fn eval_subset(
    repo: &Path,
    stage_path: &Path,
    base_oid: &str,
    subset: &[QueueRow],
    verify_cmd: Option<&str>,
) -> Result<String, FailureAttribution> {
    let guard = StageGuard::prepare(repo, stage_path, base_oid)
        .map_err(|_| FailureAttribution::ToolchainFault)?;
    let stage = &guard.path;

    for row in subset {
        let cur_head = git_output(stage, &["rev-parse", "HEAD"])
            .map_err(|_| FailureAttribution::ToolchainFault)?;
        let cur_tip = cur_head.trim();
        if is_ancestor(stage, &row.head_oid, cur_tip) {
            continue;
        }
        if is_ancestor(stage, cur_tip, &row.head_oid) {
            if git_run(stage, &["merge", "--ff-only", &row.head_oid]).is_err() {
                return Err(FailureAttribution::CodeDefect);
            }
            continue;
        }
        // Land every commit of the worktree after its merge base, not only the tip.
        let base = merge_base(stage, cur_tip, &row.head_oid)?;
        let range = format!("{base}..{}", row.head_oid);
        let mut cp_cmd = hardened_git_cmd(stage);
        cp_cmd
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=srx-flow",
                "-c",
                "user.email=sarvex.jatasra@gmail.com",
                "cherry-pick",
                "--no-edit",
                &range,
            ])
            .env("SRX_WORKER", "1");
        let cp_status = run_command_bounded(
            &mut cp_cmd,
            None,
            GIT_CMD_TIMEOUT,
            MAX_CMD_STDOUT_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .map_err(|_| FailureAttribution::ToolchainFault)?;
        if !cp_status.status.success() {
            let _ = git_run(stage, &["cherry-pick", "--abort"]);
            return Err(FailureAttribution::CodeDefect);
        }
    }

    let fold_report =
        fold_changelog_fragments(stage, false).map_err(|_| FailureAttribution::CodeDefect)?;

    if (fold_report.fragments_folded > 0 || should_sync_docs(stage, base_oid))
        && stage.join("crates/srx-xtask/Cargo.toml").is_file()
    {
        let mut sync_cmd = Command::new("cargo");
        sync_cmd.args(["xtask", "docs", "sync"]).current_dir(stage);
        let sync_out = run_command_bounded(
            &mut sync_cmd,
            None,
            BUILD_VERIFY_TIMEOUT,
            MAX_CMD_STDOUT_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .map_err(|_| FailureAttribution::ToolchainFault)?;
        if !sync_out.status.success() {
            return Err(FailureAttribution::CodeDefect);
        }
        let mut check_cmd = Command::new("cargo");
        check_cmd
            .args(["xtask", "docs", "check"])
            .current_dir(stage);
        let check_out = run_command_bounded(
            &mut check_cmd,
            None,
            BUILD_VERIFY_TIMEOUT,
            MAX_CMD_STDOUT_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .map_err(|_| FailureAttribution::ToolchainFault)?;
        if !check_out.status.success() {
            return Err(FailureAttribution::CodeDefect);
        }
    }

    if touches_dependency_manifests(stage, base_oid) {
        let require_deny = env::var("SRX_REQUIRE_DENY").ok().as_deref() == Some("1");
        let _ = check_dependency_lane(stage, base_oid, require_deny)?;
    }

    if let Some(cmd) = verify_cmd {
        let wt_root = stage_path.parent().unwrap_or(repo);
        let env_vars = build_env_for_stage(wt_root, stage);
        let mut verify = Command::new("sh");
        verify.args(["-c", cmd]).current_dir(stage).envs(env_vars);
        let out = run_command_bounded(
            &mut verify,
            None,
            BUILD_VERIFY_TIMEOUT,
            MAX_CMD_STDOUT_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .map_err(|_| FailureAttribution::ToolchainFault)?;
        if !out.status.success() {
            return Err(FailureAttribution::CodeDefect);
        }
    }

    if stage_is_dirty(stage) {
        git_run(stage, &["add", "-A"]).map_err(|_| FailureAttribution::ToolchainFault)?;
        let mut commit_cmd = hardened_git_cmd(stage);
        commit_cmd
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "user.name=srx-flow",
                "-c",
                "user.email=sarvex.jatasra@gmail.com",
                "commit",
                "-m",
                "chore(refinery): fold changelog and sync docs",
            ])
            .env("SRX_WORKER", "1");
        let commit_out = run_command_bounded(
            &mut commit_cmd,
            None,
            GIT_CMD_TIMEOUT,
            MAX_CMD_STDOUT_BYTES,
            MAX_CMD_STDERR_BYTES,
        )
        .map_err(|_| FailureAttribution::ToolchainFault)?;
        if !commit_out.status.success() {
            return Err(FailureAttribution::CodeDefect);
        }
    }

    let final_head = git_output(stage, &["rev-parse", "HEAD"])
        .map_err(|_| FailureAttribution::ToolchainFault)?;
    Ok(final_head.trim().to_owned())
}

pub fn step_queue(
    repo: &Path,
    max_batch: usize,
    max_bisect_depth: u8,
    dry_run: bool,
    verify_cmd: Option<&str>,
) -> Result<StepReport, String> {
    let common = common_git_dir(repo)?;
    let _lock = FlowLock::acquire(&common)?;
    cleanup_legacy_verified_ref(repo);
    let mut rows = load_rows(&common)?;
    let ts = now_epoch_secs();
    let batch_size = max_batch.max(1);
    let mut claimed_indices = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        if row.state == "Queued" {
            claimed_indices.push(idx);
            if claimed_indices.len() >= batch_size {
                break;
            }
        }
    }
    if claimed_indices.is_empty() {
        return Ok(StepReport {
            batch_id: ts,
            claimed: Vec::new(),
            advanced_to: None,
            attribution: "Idle".to_owned(),
            dry_run,
            landed: Vec::new(),
            rejected: Vec::new(),
            conflicts: Vec::new(),
        });
    }

    let claimed: Vec<QueueRow> = claimed_indices.iter().map(|&i| rows[i].clone()).collect();
    if dry_run {
        for r in &claimed {
            emit_event(
                &common,
                ts,
                &r.slug,
                "step_dry_run",
                FailureAttribution::Ok.as_str(),
            )?;
        }
        return Ok(StepReport {
            batch_id: ts,
            claimed,
            advanced_to: None,
            attribution: "DryRun".to_owned(),
            dry_run: true,
            landed: Vec::new(),
            rejected: Vec::new(),
            conflicts: Vec::new(),
        });
    }

    let base_ref = if git_output(repo, &["rev-parse", "--verify", VERIFIED_REF]).is_ok() {
        VERIFIED_REF.to_owned()
    } else {
        claimed[0].target_branch.clone()
    };
    let base_oid = git_output(repo, &["rev-parse", &base_ref])?
        .trim()
        .to_owned();
    let wt_root = resolve_worktree_root(repo)?;
    let stage_path = wt_root.join(stage_worktree_name_for(repo));

    let outcome = bisect_batch(&claimed, max_bisect_depth, &mut |subset| {
        eval_subset(repo, &stage_path, &base_oid, subset, verify_cmd)
    });

    let mut landed_slugs = Vec::new();
    let mut rejected_slugs = Vec::new();
    let mut conflict_slugs = Vec::new();
    let mut advanced_to: Option<String> = None;
    let attribution: String;

    match outcome {
        BisectOutcome::AllPassed { tip } => {
            git_run(repo, &["update-ref", VERIFIED_REF, &tip])?;
            for &idx in &claimed_indices {
                let slug = rows[idx].slug.clone();
                rows[idx].state = "Landed".to_owned();
                rows[idx].updated_epoch = ts;
                rows[idx].note = format!("verified={}", &tip[..tip.len().min(10)]);
                emit_event(
                    &common,
                    ts,
                    &slug,
                    "batch_landed",
                    FailureAttribution::Ok.as_str(),
                )?;
                landed_slugs.push(slug);
            }
            advanced_to = Some(tip);
            attribution = FailureAttribution::Ok.as_str().to_owned();
        }
        BisectOutcome::Partial {
            passed,
            culprits,
            mut interaction_conflicts,
            last_tip,
        } => {
            // Re-verify combined passed set if items were split across independent branches.
            let mut final_passed = passed;
            let mut combined_tip: Option<String> = None;
            let mut halted_attr: Option<FailureAttribution> = None;

            if !final_passed.is_empty() {
                if final_passed.len() == 1 && last_tip.is_some() {
                    combined_tip = last_tip;
                } else {
                    match eval_subset(repo, &stage_path, &base_oid, &final_passed, verify_cmd) {
                        Ok(tip) => combined_tip = Some(tip),
                        Err(FailureAttribution::CodeDefect) => {
                            interaction_conflicts.append(&mut final_passed);
                        }
                        Err(attr) => {
                            halted_attr = Some(attr);
                        }
                    }
                }
            }

            if let Some(attr) = halted_attr {
                for &idx in &claimed_indices {
                    let slug = rows[idx].slug.clone();
                    rows[idx].updated_epoch = ts;
                    rows[idx].note = format!("halted={} batch={ts}", attr.as_str());
                    emit_event(&common, ts, &slug, "batch_halted", attr.as_str())?;
                }
                attribution = attr.as_str().to_owned();
            } else {
                if let Some(tip) = combined_tip {
                    git_run(repo, &["update-ref", VERIFIED_REF, &tip])?;
                    for p in &final_passed {
                        if let Some(r) = rows.iter_mut().find(|r| r.queue_id == p.queue_id) {
                            r.state = "Landed".to_owned();
                            r.updated_epoch = ts;
                            r.note = format!("verified={}", &tip[..tip.len().min(10)]);
                            emit_event(
                                &common,
                                ts,
                                &r.slug,
                                "batch_landed",
                                FailureAttribution::Ok.as_str(),
                            )?;
                            landed_slugs.push(r.slug.clone());
                        }
                    }
                    advanced_to = Some(tip);
                }

                for c in &culprits {
                    if let Some(r) = rows.iter_mut().find(|r| r.queue_id == c.queue_id) {
                        r.state = "Rejected".to_owned();
                        r.updated_epoch = ts;
                        r.note = format!("attribution=CodeDefect batch={ts}");
                        emit_event(
                            &common,
                            ts,
                            &r.slug,
                            "batch_rejected",
                            FailureAttribution::CodeDefect.as_str(),
                        )?;
                        rejected_slugs.push(r.slug.clone());
                    }
                }

                for ic in &interaction_conflicts {
                    if let Some(r) = rows.iter_mut().find(|r| r.queue_id == ic.queue_id) {
                        r.state = "ConflictWaiting".to_owned();
                        r.updated_epoch = ts;
                        r.note = format!("interaction conflict batch={ts}");
                        emit_event(
                            &common,
                            ts,
                            &r.slug,
                            "conflict_waiting",
                            FailureAttribution::CodeDefect.as_str(),
                        )?;
                        conflict_slugs.push(r.slug.clone());
                    }
                }

                attribution = FailureAttribution::CodeDefect.as_str().to_owned();
            }
        }
        BisectOutcome::Halted {
            attribution: attr, ..
        } => {
            for &idx in &claimed_indices {
                let slug = rows[idx].slug.clone();
                rows[idx].updated_epoch = ts;
                rows[idx].note = format!("halted={} batch={ts}", attr.as_str());
                emit_event(&common, ts, &slug, "batch_halted", attr.as_str())?;
            }
            attribution = attr.as_str().to_owned();
        }
    }

    save_rows(&common, &rows)?;
    Ok(StepReport {
        batch_id: ts,
        claimed,
        advanced_to,
        attribution,
        dry_run: false,
        landed: landed_slugs,
        rejected: rejected_slugs,
        conflicts: conflict_slugs,
    })
}

struct PromoteData {
    tip: String,
    tree: String,
    base_oid: String,
    changelog_blob: String,
    commit_oids: Vec<String>,
    log: String,
    manifest_sha256: String,
}

fn collect_promote_data(repo: &Path) -> Result<PromoteData, String> {
    let tip = git_output(repo, &["rev-parse", "--verify", VERIFIED_REF])
        .map_err(|_| "no refs/heads/refinery/verified tip found. Run `srx-flow step` first.")?
        .trim()
        .to_owned();
    let tree = git_output(repo, &["rev-parse", &format!("{tip}^{{tree}}")])?
        .trim()
        .to_owned();
    let base_oid = git_output(repo, &["rev-parse", "--verify", "origin/main"])
        .or_else(|_| git_output(repo, &["rev-parse", "HEAD"]))?
        .trim()
        .to_owned();
    let changelog_blob = git_output(
        repo,
        &["rev-parse", "--verify", &format!("{tip}:CHANGELOG.md")],
    )
    .map(|s| s.trim().to_owned())
    .unwrap_or_else(|_| "-".to_owned());
    let range = format!("{base_oid}..{tip}");
    let mut commit_oids: Vec<String> = git_output(repo, &["rev-list", "--reverse", &range])
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    let log = git_output(repo, &["log", "--oneline", &range]).unwrap_or_default();
    let mut sorted_oids = commit_oids.clone();
    sorted_oids.sort();
    commit_oids.shrink_to_fit();

    let mut canonical = String::new();
    canonical.push_str(&format!("verified_ref={VERIFIED_REF}\n"));
    canonical.push_str(&format!("head_oid={tip}\n"));
    canonical.push_str(&format!("tree_oid={tree}\n"));
    canonical.push_str(&format!("base_oid={base_oid}\n"));
    canonical.push_str(&format!("changelog_blob={changelog_blob}\n"));
    for oid in &sorted_oids {
        canonical.push_str(&format!("commit={oid}\n"));
    }
    let manifest_sha256 = sha256_bytes_via_os(canonical.as_bytes())?;
    Ok(PromoteData {
        tip,
        tree,
        base_oid,
        changelog_blob,
        commit_oids,
        log,
        manifest_sha256,
    })
}

pub fn promote_manifest(repo: &Path, json: bool) -> Result<String, String> {
    let data = collect_promote_data(repo)?;
    if json {
        let commits_json: Vec<String> = data
            .commit_oids
            .iter()
            .map(|c| format!("\"{}\"", escape_json_str(c)))
            .collect();
        return Ok(format!(
            "{{\"verified_ref\":\"{}\",\"head_oid\":\"{}\",\"tree_oid\":\"{}\",\"base_oid\":\"{}\",\"changelog_blob\":\"{}\",\"manifest_sha256\":\"{}\",\"commits\":[{}]}}",
            escape_json_str(VERIFIED_REF),
            escape_json_str(&data.tip),
            escape_json_str(&data.tree),
            escape_json_str(&data.base_oid),
            escape_json_str(&data.changelog_blob),
            escape_json_str(&data.manifest_sha256),
            commits_json.join(",")
        ));
    }

    let mut out = String::new();
    out.push_str("Sharbh Wave Promotion Manifest\n");
    out.push_str(&format!("  verified_ref: {VERIFIED_REF}\n"));
    out.push_str(&format!("  head_oid: {}\n", data.tip));
    out.push_str(&format!("  tree_oid: {}\n", data.tree));
    out.push_str(&format!("  base_oid: {}\n", data.base_oid));
    out.push_str(&format!("  changelog_blob: {}\n", data.changelog_blob));
    out.push_str(&format!("  manifest_sha256: {}\n", data.manifest_sha256));
    out.push_str("  commits:\n");
    for line in data.log.lines() {
        out.push_str(&format!("    - {line}\n"));
    }
    out.push_str("  sign_and_push:\n");
    out.push_str(&format!(
        "    PROMOTED=$(git commit-tree {} -p origin/main -S -m \"chore(wave): promote verified Refinery batch\" -m \"Signed-off-by: <Name> <email>\" -m \"Refinery-Attestation: sha256:{}\")\n",
        data.tree, data.manifest_sha256
    ));
    out.push_str("    git push origin \"$PROMOTED\":refs/heads/main\n");
    Ok(out.trim_end().to_owned())
}

/// Push `refs/heads/refinery/verified` to `origin` while holding the Refinery advisory lock.
pub fn stage_push(repo: &Path) -> Result<String, String> {
    let common = common_git_dir(repo)?;
    let _lock = FlowLock::acquire(&common)?;
    cleanup_legacy_verified_ref(repo);
    let tip = git_output(repo, &["rev-parse", "--verify", VERIFIED_REF])
        .map_err(|_| "no refs/heads/refinery/verified tip found. Run `srx-flow step` first.")?
        .trim()
        .to_owned();
    let refspec = format!("{VERIFIED_REF}:{VERIFIED_REF}");
    // Do not use hardened_git_cmd here: `-c` injects GIT_CONFIG_PARAMETERS, which pre-push rejects.
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(repo)
        .args(["push", "origin", &refspec])
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env("SRX_STAGE_PUSH", "1");
    let out = run_command_bounded(
        &mut cmd,
        None,
        BUILD_VERIFY_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to run git push for staging ref: {e}"))?;
    if !out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&out.stderr));
        return Err(format!("stage-push failed: {}", stderr.trim()));
    }
    Ok(tip)
}

/// Create one SSH-signed wave commit bound to `(tree_oid, base_oid)` and push `refs/heads/main`.
pub fn promote_execute(
    repo: &Path,
    message: Option<&str>,
    sign_off: Option<&str>,
) -> Result<String, String> {
    let common = common_git_dir(repo)?;
    let _lock = FlowLock::acquire(&common)?;
    let data = collect_promote_data(repo)?;
    let base_oid = git_output(repo, &["rev-parse", "--verify", "origin/main"])
        .map_err(|_| "origin/main is required for promote-execute.".to_owned())?
        .trim()
        .to_owned();
    let subject = message.unwrap_or("chore(wave): promote verified Refinery batch");
    let sob_value = match sign_off {
        Some(explicit) if !explicit.trim().is_empty() => explicit.trim().to_owned(),
        _ => {
            let name = git_output(repo, &["config", "--get", "user.name"])?
                .trim()
                .to_owned();
            let email = git_output(repo, &["config", "--get", "user.email"])?
                .trim()
                .to_owned();
            if name.is_empty() || email.is_empty() {
                return Err("missing git user.name or user.email for Signed-off-by.".to_owned());
            }
            format!("{name} <{email}>")
        }
    };
    let sob_trailer = if sob_value.starts_with("Signed-off-by:") {
        sob_value
    } else {
        format!("Signed-off-by: {sob_value}")
    };
    let att_trailer = format!("Refinery-Attestation: sha256:{}", data.manifest_sha256);

    let mut commit_cmd = Command::new("git");
    commit_cmd
        .arg("-C")
        .arg(repo)
        .args([
            "commit-tree",
            &data.tree,
            "-p",
            &base_oid,
            "-S",
            "-m",
            subject,
            "-m",
            &sob_trailer,
            "-m",
            &att_trailer,
        ])
        .env_remove("GIT_CONFIG_PARAMETERS");
    let commit_out = run_command_bounded(
        &mut commit_cmd,
        None,
        GIT_CMD_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to run git commit-tree: {e}"))?;
    if !commit_out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&commit_out.stderr));
        return Err(format!(
            "promote-execute commit-tree failed: {}",
            stderr.trim()
        ));
    }
    let promoted_oid = String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_owned();
    if promoted_oid.is_empty() {
        return Err("git commit-tree returned an empty commit OID.".to_owned());
    }

    let refspec = format!("{promoted_oid}:refs/heads/main");
    let mut push_cmd = Command::new("git");
    push_cmd
        .arg("-C")
        .arg(repo)
        .args(["push", "origin", &refspec])
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("SRX_STAGE_PUSH");
    let push_out = run_command_bounded(
        &mut push_cmd,
        None,
        BUILD_VERIFY_TIMEOUT,
        MAX_CMD_STDOUT_BYTES,
        MAX_CMD_STDERR_BYTES,
    )
    .map_err(|e| format!("failed to push promoted wave commit: {e}"))?;
    if !push_out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&push_out.stderr));
        return Err(format!("promote-execute push failed: {}", stderr.trim()));
    }
    Ok(promoted_oid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let name = format!("srx-flow-queue-{label}-{}-{nanos}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn load_rows_reads_regular_queue_file() {
        let dir = unique_tmp_dir("regular");
        let qdir = dir.join("srx-flow");
        let _ = fs::create_dir_all(&qdir);
        let _ = fs::write(
            qdir.join(QUEUE_FILE_NAME),
            "1\tdemo\tdeadbeef\tmain\tqueued\t100\t200\tnote\n",
        );

        let rows = load_rows(&dir).unwrap_or_else(|e| panic!("load_rows failed: {e}"));
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].slug, "demo");
    }

    #[cfg(unix)]
    #[test]
    fn load_rows_rejects_symlink_queue_file() {
        use std::os::unix::fs::symlink;

        let dir = unique_tmp_dir("symlink");
        let qdir = dir.join("srx-flow");
        let _ = fs::create_dir_all(&qdir);
        let real = dir.join("real.tsv");
        let _ = fs::write(&real, "1\tdemo\tdeadbeef\tmain\tqueued\t100\t200\tnote\n");
        let _ = symlink(&real, qdir.join(QUEUE_FILE_NAME));

        let res = load_rows(&dir);
        let _ = fs::remove_dir_all(&dir);
        assert!(res.is_err(), "expected symlinked queue file to be rejected");
    }
}
