use std::collections::HashSet;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const MAX_GIT_STDOUT_BYTES: usize = 4 * 1024 * 1024;
const MAX_GIT_STDERR_BYTES: usize = 64 * 1024;
const GIT_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

struct BoundedCommandOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
}

fn hardened_git_cmd(root: &Path) -> Command {
    #[cfg(windows)]
    const NULL_DEV: &str = "NUL";
    #[cfg(not(windows))]
    const NULL_DEV: &str = "/dev/null";

    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            &format!("core.hooksPath={NULL_DEV}"),
            "-c",
            "protocol.ext.allow=never",
            "-c",
            "protocol.file.allow=never",
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", NULL_DEV)
        .env("GIT_TERMINAL_PROMPT", "0");
    cmd
}

fn drain_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::with_capacity(max_bytes.min(8 * 1024));
    let mut chunk = [0u8; 8 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                let take = n.min(remaining);
                out.extend_from_slice(&chunk[..take]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

fn run_command_bounded(
    cmd: &mut Command,
    timeout: Duration,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Option<BoundedCommandOutput> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().ok()?;
    let Some(stdout_pipe) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };

    let stdout_handle =
        std::thread::spawn(move || drain_bounded_reader(stdout_pipe, max_stdout_bytes));
    let stderr_handle =
        std::thread::spawn(move || drain_bounded_reader(stderr_pipe, max_stderr_bytes));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return None;
                }
                let wait_for = POLL_INTERVAL.min(deadline.saturating_duration_since(now));
                std::thread::sleep(wait_for);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return None;
            }
        }
    };

    let stdout = stdout_handle.join().ok()?.ok()?;
    let _ = stderr_handle.join();
    Some(BoundedCommandOutput { status, stdout })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredReport {
    pub total_rows: usize,
    pub open_rows: usize,
    pub closed_rows: usize,
    pub open_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredIssue {
    pub line: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeferredGateResult {
    pub current: DeferredReport,
    pub baseline_open: usize,
    pub adr_recorded: bool,
    pub passed: bool,
}

pub fn parse_deferred_md(text: &str) -> (DeferredReport, Vec<DeferredIssue>) {
    let mut total_rows = 0usize;
    let mut open_rows = 0usize;
    let mut closed_rows = 0usize;
    let mut open_ids = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut issues = Vec::new();

    let mut in_fence = false;
    let mut fence_char = '\0';
    let mut fence_len = 0usize;

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if update_fence(line, &mut in_fence, &mut fence_char, &mut fence_len) || in_fence {
            continue;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cells = split_table_row(trimmed);
        let Some(first) = cells.first() else {
            continue;
        };
        let id = first.trim().trim_matches('`').trim();
        if !id.starts_with("DEF-") {
            continue;
        }
        if cells.len() < 4 {
            issues.push(DeferredIssue {
                line: line_no,
                message: format!(
                    "Row `{id}` has {} column(s); expected 4 (ID, Spec Ref, Enforced By, Rationale).",
                    cells.len()
                ),
            });
            continue;
        }
        if !seen_ids.insert(id.to_owned()) {
            issues.push(DeferredIssue {
                line: line_no,
                message: format!("Duplicate deferred entry ID `{id}`."),
            });
            continue;
        }

        total_rows += 1;
        let enforced_by_has_visible = cells[2]
            .chars()
            .any(|c| !c.is_whitespace() && !c.is_control() && !is_invisible_format(c));
        if !enforced_by_has_visible {
            open_rows += 1;
            open_ids.push(id.to_owned());
        } else {
            closed_rows += 1;
        }
    }

    (
        DeferredReport {
            total_rows,
            open_rows,
            closed_rows,
            open_ids,
        },
        issues,
    )
}

fn is_invisible_format(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

pub fn validate_git_ref(git_ref: &str) -> Result<(), String> {
    if git_ref.is_empty()
        || git_ref.len() > 256
        || git_ref.starts_with('-')
        || git_ref.starts_with('/')
        || git_ref.ends_with('/')
        || git_ref.ends_with('.')
        || git_ref.ends_with(".lock")
        || git_ref.contains("..")
        || git_ref.contains("//")
        || git_ref.contains("@{")
        || git_ref.contains(':')
        || git_ref.contains('\\')
        || git_ref.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || c.is_whitespace()
                || is_invisible_format(c)
                || matches!(c, '*' | '?' | '[')
        })
    {
        return Err(format!("invalid git ref '{git_ref}'"));
    }
    Ok(())
}

pub fn check_deferred_gate(
    root: &Path,
    base_ref: Option<&str>,
    explicit_baseline: Option<usize>,
) -> Result<DeferredGateResult, String> {
    let effective_ref = base_ref.unwrap_or("HEAD~1");
    validate_git_ref(effective_ref)?;

    let deferred_path = root.join("DEFERRED.md");
    match fs::symlink_metadata(&deferred_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            return Err("DEFERRED.md must be a regular non-symlink file".to_owned());
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DeferredGateResult {
                current: DeferredReport {
                    total_rows: 0,
                    open_rows: 0,
                    closed_rows: 0,
                    open_ids: Vec::new(),
                },
                baseline_open: 0,
                adr_recorded: false,
                passed: true,
            });
        }
        Err(e) => return Err(format!("failed to stat DEFERRED.md: {e}")),
    }

    let text = crate::read_regular_utf8_capped(&deferred_path, 4 * 1024 * 1024)
        .map_err(|e| format!("failed to read DEFERRED.md: {e}"))?;
    let (current, issues) = parse_deferred_md(&text);
    if !issues.is_empty() {
        let details: Vec<String> = issues
            .iter()
            .map(|i| format!("DEFERRED.md:{} {}", i.line, i.message))
            .collect();
        return Err(details.join("\n"));
    }

    let baseline_open = if let Some(b) = explicit_baseline {
        b
    } else if let Some(prev_text) = git_show_file(root, effective_ref, "DEFERRED.md") {
        let (prev_report, prev_issues) = parse_deferred_md(&prev_text);
        if prev_issues.is_empty() {
            prev_report.open_rows
        } else {
            current.open_rows
        }
    } else {
        current.open_rows
    };

    if current.open_rows <= baseline_open {
        return Ok(DeferredGateResult {
            current,
            baseline_open,
            adr_recorded: false,
            passed: true,
        });
    }

    let adr_recorded = has_adr_change(root, effective_ref);
    Ok(DeferredGateResult {
        current,
        baseline_open,
        adr_recorded,
        passed: adr_recorded,
    })
}

fn split_table_row(line: &str) -> Vec<&str> {
    let inner = line.strip_prefix('|').unwrap_or(line);
    let inner = inner.strip_suffix('|').unwrap_or(inner);
    inner.split('|').collect()
}

fn update_fence(
    line: &str,
    in_fence: &mut bool,
    fence_char: &mut char,
    fence_len: &mut usize,
) -> bool {
    let leading_spaces = line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 || line.as_bytes().get(leading_spaces) == Some(&b'\t') {
        return false;
    }
    let trimmed = &line[leading_spaces..];
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '`' && first != '~' {
        return false;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return false;
    }
    if !*in_fence {
        if first == '`' && trimmed[count..].contains('`') {
            return false;
        }
        *in_fence = true;
        *fence_char = first;
        *fence_len = count;
        true
    } else if first == *fence_char && count >= *fence_len {
        let rest = &trimmed[count..];
        if rest.trim().is_empty() {
            *in_fence = false;
            *fence_char = '\0';
            *fence_len = 0;
            true
        } else {
            false
        }
    } else {
        false
    }
}

fn git_show_file(root: &Path, git_ref: &str, rel_path: &str) -> Option<String> {
    if validate_git_ref(git_ref).is_err()
        || rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains("..")
        || rel_path.contains('\\')
        || rel_path.chars().any(|c| c == '\0' || c.is_control())
    {
        return None;
    }
    let spec = format!("{git_ref}:{rel_path}");
    let mut cmd = hardened_git_cmd(root);
    cmd.args(["show", &spec]);
    let out = run_command_bounded(
        &mut cmd,
        GIT_CMD_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    )?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn has_adr_change(root: &Path, base_ref: &str) -> bool {
    if validate_git_ref(base_ref).is_err() {
        return false;
    }
    let mut changed = Vec::new();
    let mut diff_cmd = hardened_git_cmd(root);
    diff_cmd.args([
        "diff",
        "--diff-filter=AM",
        "--name-only",
        base_ref,
        "--",
        "adr/",
    ]);
    if let Some(out) = run_command_bounded(
        &mut diff_cmd,
        GIT_CMD_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    ) && out.status.success()
        && let Ok(stdout) = String::from_utf8(out.stdout)
    {
        changed.extend(stdout.lines().map(str::to_owned));
    }
    let mut ls_cmd = hardened_git_cmd(root);
    ls_cmd.args(["ls-files", "--others", "--exclude-standard", "--", "adr/"]);
    if let Some(out) = run_command_bounded(
        &mut ls_cmd,
        GIT_CMD_TIMEOUT,
        MAX_GIT_STDOUT_BYTES,
        MAX_GIT_STDERR_BYTES,
    ) && out.status.success()
        && let Ok(stdout) = String::from_utf8(out.stdout)
    {
        changed.extend(stdout.lines().map(str::to_owned));
    }
    changed
        .iter()
        .any(|p| p.starts_with("adr/") && p.ends_with(".md") && p != "adr/README.md")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drain_bounded_reader_caps_oversized_output() {
        let payload = vec![b'a'; 20_000];
        let kept = drain_bounded_reader(payload.as_slice(), 256)
            .unwrap_or_else(|e| panic!("drain failed: {e}"));
        assert_eq!(kept.len(), 256);
    }

    #[test]
    fn run_command_bounded_returns_none_on_timeout_and_reaps_child() {
        #[cfg(windows)]
        let mut cmd = {
            let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
            let mut c = Command::new(format!(r"{sys_root}\System32\ping.exe"));
            c.args(["-n", "30", "127.0.0.1"]);
            c
        };
        #[cfg(not(windows))]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("30");
            c
        };

        let started = Instant::now();
        let out = run_command_bounded(&mut cmd, Duration::from_millis(120), 1_024, 1_024);
        let elapsed = started.elapsed();
        assert!(
            out.is_none(),
            "hanging git helper must return None on timeout"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "bounded command timeout took too long: {elapsed:?}"
        );
    }

    #[test]
    fn parse_deferred_blocks_invisible_enforced_by_and_inline_backtick_fence_spoof() {
        let doc = "```inline`code\n                   | `DEF-001` | `specs/a.md` | \u{200B}\u{E0001} | Open despite ZWSP |\n                   | `DEF-002` | `specs/b.md` | `tests/b.rs` | Closed |\n";
        let (report, issues) = parse_deferred_md(doc);
        assert!(issues.is_empty());
        assert_eq!(report.total_rows, 2);
        assert_eq!(report.open_rows, 1);
        assert_eq!(report.open_ids, vec!["DEF-001".to_owned()]);
    }

    #[test]
    fn validate_git_ref_rejects_reflog_globs_invisibles_and_slashes() {
        assert!(validate_git_ref("HEAD~1").is_ok());
        assert!(validate_git_ref("origin/main").is_ok());
        for bad in [
            "HEAD@{1}",
            "refs/heads/main.lock",
            "main//other",
            "/main",
            "main/",
            "main.",
            "feat/*",
            "main\u{200B}",
            "main\u{E0001}",
        ] {
            assert!(validate_git_ref(bad).is_err(), "expected err for {bad:?}");
        }
    }
}
