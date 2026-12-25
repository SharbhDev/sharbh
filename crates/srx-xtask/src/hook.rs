use crate::dispatch::{run_tool, run_tool_capture};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Component, Path};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const HOOK_GIT_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_COMMIT_MSG_BYTES: u64 = 1024 * 1024;

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn run_command_status_bounded(
    cmd: &mut Command,
    timeout: Duration,
    label: &str,
) -> Result<(), String> {
    cmd.stdin(Stdio::null());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn {label}: {e}"))?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!("{label} failed (exit status {status})."));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{label} timed out after {}s.",
                        timeout.as_secs().max(1)
                    ));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("Failed waiting for {label}: {e}"));
            }
        }
    }
}

fn run_git_status_bounded(repo_root: &Path, args: &[&str], label: &str) -> Result<(), String> {
    let mut cmd = Command::new("git");
    cmd.args(args)
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0");
    run_command_status_bounded(&mut cmd, HOOK_GIT_TIMEOUT, label)
}

fn read_regular_utf8_capped(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("Failed to stat commit message '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Refusing symlink or non-regular commit message '{}'.",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("Failed to open commit message '{}': {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("Failed to inspect commit message '{}': {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "Opened commit message '{}' is not a regular file.",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (fmeta.dev(), fmeta.ino()) != (meta.dev(), meta.ino()) {
            return Err(format!(
                "Commit message '{}' changed between stat and open.",
                path.display()
            ));
        }
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("Failed to read commit message '{}': {e}", path.display()))?;
    if (buf.len() as u64) > max_bytes {
        return Err(format!(
            "Commit message '{}' exceeds {max_bytes} byte limit.",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| {
        format!(
            "Commit message '{}' is not valid UTF-8: {e}",
            path.display()
        )
    })
}

pub const HOOK_NAMES: &[&str] = &[
    "pre-commit",
    "commit-msg",
    "pre-push",
    "reference-transaction",
];

pub fn run(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "Missing hook name. Use pre-commit, commit-msg, pre-push, or reference-transaction."
                .to_owned(),
        );
    };
    let rest = &args[1..];
    match sub {
        "pre-commit" => pre_commit(repo_root),
        "commit-msg" => commit_msg(repo_root, rest),
        "pre-push" => pre_push(repo_root),
        "reference-transaction" => reference_transaction(repo_root, rest),
        other => Err(format!(
            "Unknown hook '{other}'. Use pre-commit, commit-msg, pre-push, or reference-transaction."
        )),
    }
}

pub fn install_hooks(repo_root: &Path) -> Result<(), String> {
    run_git_status_bounded(
        repo_root,
        &["config", "core.hooksPath", ".githooks"],
        "git config core.hooksPath .githooks",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let hooks_dir = repo_root.join(".githooks");
        if let Ok(meta) = fs::symlink_metadata(&hooks_dir)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(format!(
                "Refusing symlink or non-directory hooks dir {}",
                hooks_dir.display()
            ));
        }
        for name in HOOK_NAMES {
            let path = repo_root.join(".githooks").join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(format!("Refusing to chmod symlink hook {}", path.display()));
                }
                Ok(meta) if meta.file_type().is_file() => {
                    fs::set_permissions(&path, fs::Permissions::from_mode(0o755))
                        .map_err(|e| format!("Cannot chmod 0755 {}: {e}", path.display()))?;
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("Cannot stat {}: {e}", path.display())),
            }
        }
    }
    println!("OK: Configured core.hooksPath=.githooks");
    Ok(())
}

fn is_invisible_or_bidi(c: char) -> bool {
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

fn is_safe_staged_rel_path(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('-')
        && !rel.contains('\\')
        && !rel
            .chars()
            .any(|c| c.is_control() || is_invisible_or_bidi(c))
        && !rel
            .split('/')
            .any(|seg| seg.is_empty() || seg.ends_with('.') || seg.ends_with(' '))
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PreCommitPlan {
    agents: bool,
    docs: bool,
    research: bool,
    backlog: bool,
    journeys: bool,
}

impl PreCommitPlan {
    const fn all() -> Self {
        Self {
            agents: true,
            docs: true,
            research: true,
            backlog: true,
            journeys: true,
        }
    }
}

fn select_pre_commit_checks(staged: &[String]) -> PreCommitPlan {
    if staged.is_empty() {
        return PreCommitPlan::all();
    }
    let mut plan = PreCommitPlan {
        agents: false,
        docs: false,
        research: false,
        backlog: false,
        journeys: false,
    };
    for raw in staged {
        let path = raw.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        if path == "AGENTS.md"
            || path == "GEMINI.md"
            || path.starts_with(".agents/")
            || path.starts_with(".claude/")
            || path.starts_with(".codex/")
            || path.starts_with(".cursor/")
            || path.starts_with(".gemini/")
            || path.starts_with(".opencode/")
        {
            plan.agents = true;
        }
        if path.ends_with(".md")
            || path == "VERSION"
            || path.starts_with("design/")
            || path.starts_with("dossiers/")
            || path.starts_with("learn/")
            || path.starts_with("specs/")
            || path.starts_with("adr/")
            || path.starts_with("principles/")
            || path.starts_with("features/")
            || path.starts_with("research/")
            || path.starts_with("journeys/")
            || path.starts_with("brand/")
            || path.starts_with("scripts/")
        {
            plan.docs = true;
        }
        if path.starts_with("research/")
            || path.starts_with("design/")
            || path.starts_with("specs/")
            || path.starts_with("adr/")
            || path.starts_with("principles/")
            || path.starts_with("features/")
            || path.starts_with("dossiers/")
        {
            plan.research = true;
        }
        if path.starts_with("plan/") {
            plan.backlog = true;
        }
        if path.starts_with("journeys/") {
            plan.journeys = true;
        }
    }
    plan
}

fn staged_paths(repo_root: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .args(["diff", "--cached", "--name-only"])
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn pre_commit(repo_root: &Path) -> Result<(), String> {
    let staged = staged_paths(repo_root);
    let plan = select_pre_commit_checks(&staged);

    run_tool(
        repo_root,
        "srx-flow",
        "crates/srx-flow",
        &["check-commit".to_owned()],
    )?;
    if plan.agents {
        run_tool(
            repo_root,
            "srx-flow",
            "crates/srx-flow",
            &["agents".to_owned(), "check".to_owned()],
        )?;
    }

    if env::var("SRX_WORKER").ok().as_deref() == Some("1") {
        println!(
            "srx-flow: worker mode skips global docs sync; Refinery runs docs sync once per batch."
        );
        return Ok(());
    }

    if plan.docs {
        let modified = run_tool_capture(
            repo_root,
            "srx-docgen",
            "crates/srx-docgen",
            &["sync".to_owned()],
        )?;
        let files: Vec<&str> = modified
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        if !files.is_empty() {
            println!("srx-docgen: updated synced documentation files:");
            for rel in files {
                if !is_safe_staged_rel_path(rel) {
                    return Err(format!("Refusing to stage unsafe path '{rel}'."));
                }
                println!("  - {rel}");
                run_git_status_bounded(repo_root, &["add", "--", rel], &format!("git add {rel}"))?;
            }
        }

        run_tool(
            repo_root,
            "srx-docgen",
            "crates/srx-docgen",
            &["check".to_owned()],
        )?;
    }

    if plan.research
        && repo_root.join("crates/srx-research/Cargo.toml").is_file()
        && repo_root.join("research/catalog.yaml").is_file()
    {
        run_tool(
            repo_root,
            "srx-research",
            "crates/srx-research",
            &["check".to_owned(), "--strict".to_owned()],
        )?;
        run_tool(
            repo_root,
            "srx-research",
            "crates/srx-research",
            &["audit-citations".to_owned()],
        )?;
        run_tool(
            repo_root,
            "srx-research",
            "crates/srx-research",
            &["audit-coverage".to_owned(), "--strict".to_owned()],
        )?;
    }

    if plan.backlog && repo_root.join("plan").is_dir() {
        crate::backlog::check_repo(repo_root)?;
    }
    if plan.journeys && repo_root.join("journeys").is_dir() {
        crate::journeys::check_static(repo_root, None)?;
    }
    Ok(())
}

fn validate_dco_message(text: &str) -> Result<(), String> {
    let mut has_valid_sob = false;
    for line in text.lines() {
        if line == "# ------------------------ >8 ------------------------" {
            break;
        }
        if line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Signed-off-by:") {
            let value = rest.trim();
            if value
                .chars()
                .any(|c| c.is_control() || is_invisible_or_bidi(c))
            {
                return Err(
                    "Signed-off-by trailer contains control or invisible Unicode characters."
                        .to_owned(),
                );
            }
            if let Some((name, email_part)) = value.rsplit_once('<')
                && let Some(email) = email_part.strip_suffix('>')
            {
                let name = name.trim();
                let email = email.trim();
                if !name.is_empty()
                    && !name.contains('<')
                    && !name.contains('>')
                    && is_valid_dco_email(email)
                {
                    has_valid_sob = true;
                }
            }
        }
    }
    if !has_valid_sob {
        return Err(
            "Missing valid DCO 1.1 `Signed-off-by: Name <email>` trailer. Commit with `git commit -s`."
                .to_owned(),
        );
    }
    Ok(())
}

fn is_valid_dco_email(email: &str) -> bool {
    if email.is_empty()
        || email.contains(char::is_whitespace)
        || email.contains('<')
        || email.contains('>')
    {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && !domain.contains('@')
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains("..")
}

fn commit_msg(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let Some(msg_path) = args.first() else {
        return Err("Missing commit message file path for commit-msg hook.".to_owned());
    };
    if msg_path.is_empty()
        || msg_path
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_or_bidi(c))
    {
        return Err("Invalid commit message file path.".to_owned());
    }
    let path = if Path::new(msg_path).is_absolute() {
        Path::new(msg_path).to_path_buf()
    } else {
        repo_root.join(msg_path)
    };
    let content = read_regular_utf8_capped(&path, MAX_COMMIT_MSG_BYTES)?;
    validate_dco_message(&content)
}

fn pre_push(repo_root: &Path) -> Result<(), String> {
    let repo_arg = repo_root.to_string_lossy().into_owned();
    run_tool(
        repo_root,
        "srx-flow",
        "crates/srx-flow",
        &["check-push".to_owned(), "--repo".to_owned(), repo_arg],
    )
}

fn reference_transaction(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let phase = args.first().map(String::as_str).unwrap_or("");
    if phase != "prepared" {
        return Ok(());
    }
    run_tool(
        repo_root,
        "srx-flow",
        "crates/srx-flow",
        &["check-ref-tx".to_owned(), phase.to_owned()],
    )
}

#[cfg(test)]
mod tests {
    use super::{read_regular_utf8_capped, run_command_status_bounded, validate_dco_message};
    use std::fs;
    use std::process::Command;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn unique_test_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "srx-hook-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    #[test]
    fn dco_accepts_valid_and_noreply_trailers() {
        assert!(
            validate_dco_message("feat(core): demo\n\nSigned-off-by: Dev <dev@example.com>\n")
                .is_ok()
        );
        assert!(
            validate_dco_message(
                "fix(ci): demo\n\nSigned-off-by: Dev <123+dev@users.noreply.github.com>\n# comment\n"
            )
            .is_ok()
        );
    }

    #[test]
    fn dco_rejects_missing_commented_scissors_and_bidi() {
        assert!(validate_dco_message("feat: missing trailer\n").is_err());
        assert!(validate_dco_message("feat: x\n# Signed-off-by: Dev <dev@example.com>\n").is_err());
        assert!(
            validate_dco_message(
                "feat: x\n# ------------------------ >8 ------------------------\nSigned-off-by: Dev <dev@example.com>\n"
            )
            .is_err()
        );
        assert!(validate_dco_message("feat: x\n\nSigned-off-by: <dev@example.com>\n").is_err());
        assert!(validate_dco_message("feat: x\n\nSigned-off-by: Dev <invalid>\n").is_err());
        assert!(
            validate_dco_message("feat: x\n\nSigned-off-by: Dev <bad\temail@example.com>\n")
                .is_err()
        );
        assert!(
            validate_dco_message("feat: x\n\nSigned-off-by: Dev\u{202E} <dev@example.com>\n")
                .is_err()
        );
    }

    #[test]
    fn commit_msg_reader_enforces_size_cap_and_rejects_non_regular() {
        let dir = unique_test_dir("reader");
        let small = dir.join("COMMIT_EDITMSG");
        let _ = fs::write(&small, "feat: ok\n\nSigned-off-by: Dev <dev@example.com>\n");
        assert!(read_regular_utf8_capped(&small, 128).is_ok());

        let big = dir.join("BIG_MSG");
        let _ = fs::write(&big, "a".repeat(256));
        assert!(read_regular_utf8_capped(&big, 128).is_err());
        assert!(read_regular_utf8_capped(&dir, 128).is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link_msg");
            let _ = std::os::unix::fs::symlink(&small, &link);
            assert!(read_regular_utf8_capped(&link, 128).is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_command_reaps_timed_out_child() {
        #[cfg(unix)]
        let mut cmd = {
            let mut c = Command::new("sleep");
            c.arg("5");
            c
        };
        #[cfg(windows)]
        let mut cmd = {
            let mut c = Command::new("cmd");
            c.args(["/C", "ping", "-n", "6", "127.0.0.1", ">NUL"]);
            c
        };
        let err = run_command_status_bounded(&mut cmd, Duration::from_millis(50), "sleep test");
        assert!(err.is_err());
    }

    #[test]
    fn select_pre_commit_checks_scopes_by_staged_paths() {
        use super::{PreCommitPlan, select_pre_commit_checks};
        assert_eq!(select_pre_commit_checks(&[]), PreCommitPlan::all());

        let code_only = vec!["crates/srx/src/main.rs".to_owned()];
        assert_eq!(
            select_pre_commit_checks(&code_only),
            PreCommitPlan {
                agents: false,
                docs: false,
                research: false,
                backlog: false,
                journeys: false,
            }
        );

        let readme = vec!["README.md".to_owned()];
        assert_eq!(
            select_pre_commit_checks(&readme),
            PreCommitPlan {
                agents: false,
                docs: true,
                research: false,
                backlog: false,
                journeys: false,
            }
        );

        let door = vec![".agents/doors/start.md".to_owned()];
        assert_eq!(
            select_pre_commit_checks(&door),
            PreCommitPlan {
                agents: true,
                docs: true,
                research: false,
                backlog: false,
                journeys: false,
            }
        );

        let design = vec!["design/onboarding.md".to_owned()];
        assert_eq!(
            select_pre_commit_checks(&design),
            PreCommitPlan {
                agents: false,
                docs: true,
                research: true,
                backlog: false,
                journeys: false,
            }
        );

        let plan_and_journey = vec!["plan/README.md".to_owned(), "journeys/README.md".to_owned()];
        assert_eq!(
            select_pre_commit_checks(&plan_and_journey),
            PreCommitPlan {
                agents: false,
                docs: true,
                research: false,
                backlog: true,
                journeys: true,
            }
        );
    }

    #[test]
    fn dco_and_staged_path_reject_malformed_emails_invisibles_and_backslashes() {
        for bad_dco in [
            "feat: x\n\nSigned-off-by: Dev <@>\n",
            "feat: x\n\nSigned-off-by: Dev <a@@b.com>\n",
            "feat: x\n\nSigned-off-by: Dev <user@nodot>\n",
            "feat: x\n\nSigned-off-by: Dev <user@.example.com>\n",
            "feat: x\n\nSigned-off-by: \u{200B} <dev@example.com>\n",
            "feat: x\n\nSigned-off-by: Dev <dev\u{E0001}@example.com>\n",
        ] {
            assert!(
                validate_dco_message(bad_dco).is_err(),
                "expected err for {bad_dco:?}"
            );
        }
        assert!(super::is_safe_staged_rel_path("README.md"));
        for bad_rel in [
            "docs\\README.md",
            "docs/README.md.",
            "docs/README\u{200B}.md",
            "docs/README\u{E0001}.md",
        ] {
            assert!(!super::is_safe_staged_rel_path(bad_rel));
        }
    }
}
