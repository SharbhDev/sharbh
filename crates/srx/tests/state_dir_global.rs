#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! One table test over `srx` commands that resolve a daemon state directory. It
//! proves that the global `--state-dir` flag, placed before the subcommand,
//! reaches each command in the table. `dag`, `web`, and `usage` are not in
//! the table, because their output does not name the directory.
//!
//! Old code dropped the global flag for these commands. The command then used
//! the default directory, so this test fails on old code.
//!
//! A new command that reads a state directory must get a row in `cases`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn srx_bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_srx"))
}

fn unique_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("srx-sdglobal-{nanos}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// 64 hex characters. The daemon never validates it, because the client cannot
/// connect to the absent socket first.
const DUMMY_SHA256: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Kills the spawned daemon when the test ends early or panics.
struct Daemon(std::process::Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn find_srxd() -> Option<PathBuf> {
    let dir = srx_bin().parent()?;
    let candidate = dir.join("srxd");
    if candidate.is_file() {
        return Some(candidate);
    }
    let parent = dir.parent()?.join("srxd");
    if parent.is_file() {
        return Some(parent);
    }
    None
}

#[cfg(unix)]
#[test]
fn global_state_dir_flag_reaches_every_command() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root()?;
    let home = root.join("home");
    let xdg = home.join("xdg");
    fs::create_dir_all(&xdg)?;
    let target = root.join("target-state");
    fs::create_dir_all(&target)?;
    let model = root.join("model.gguf");
    fs::write(&model, b"gguf")?;
    let bundle = root.join("bundle.policy");
    fs::write(&bundle, b"dummy")?;

    let target_s = target.to_string_lossy().to_string();
    let model_s = model.to_string_lossy().to_string();
    let bundle_s = bundle.to_string_lossy().to_string();
    let default_dir = xdg.join("srx/daemon").to_string_lossy().to_string();
    let uuid = "11111111-1111-1111-1111-111111111111";

    let cases: Vec<(&str, Vec<String>)> = vec![
        ("llm status", vec!["llm".into(), "status".into()]),
        (
            "llm pool status",
            vec!["llm".into(), "pool".into(), "status".into()],
        ),
        (
            "llm rollback",
            vec!["llm".into(), "rollback".into(), "--to-interop".into()],
        ),
        (
            "wakeup list",
            vec![
                "wakeup".into(),
                "list".into(),
                "--workspace-id".into(),
                "ws1".into(),
            ],
        ),
        (
            "wakeup upsert",
            vec![
                "wakeup".into(),
                "upsert".into(),
                "--workspace-id".into(),
                "ws1".into(),
                "--task-id".into(),
                "t1".into(),
                "--trigger-kind".into(),
                "manual".into(),
                "--predicate-jcs".into(),
                "{}".into(),
            ],
        ),
        (
            "autopilot explain",
            vec!["autopilot".into(), "explain".into(), uuid.into()],
        ),
        (
            "env list",
            vec![
                "env".into(),
                "list".into(),
                "--workspace-id".into(),
                "ws1".into(),
            ],
        ),
        ("plan list", vec!["plan".into(), "list".into()]),
        (
            "plan create",
            vec!["plan".into(), "create".into(), "T-1".into(), "hi".into()],
        ),
        (
            "model import",
            vec!["model".into(), "import".into(), model_s.clone()],
        ),
        (
            "route explain",
            vec![
                "route".into(),
                "explain".into(),
                "--intent".into(),
                "quick".into(),
                "--egress".into(),
                "airgap".into(),
            ],
        ),
        (
            "policy reload",
            vec![
                "policy".into(),
                "reload".into(),
                "--bundle".into(),
                bundle_s.clone(),
                "--sha256".into(),
                DUMMY_SHA256.into(),
            ],
        ),
        ("fork", vec!["fork".into(), "sess-1".into()]),
        ("review", vec!["review".into()]),
        ("status", vec!["status".into(), "--json".into()]),
        ("up", vec!["up".into(), "--dry-run".into(), "--json".into()]),
        ("connect", vec!["connect".into(), "--json".into()]),
        // Worktree group (WRITE + READ).
        (
            "worktree create",
            vec!["worktree".into(), "create".into(), "viaglobal".into()],
        ),
        ("worktree list", vec!["worktree".into(), "list".into()]),
        // Run group.
        (
            "run create",
            vec!["run".into(), "create".into(), "myrun".into()],
        ),
        ("run list", vec!["run".into(), "list".into()]),
        // Task group.
        (
            "task create",
            vec![
                "task".into(),
                "create".into(),
                "--run".into(),
                "r1".into(),
                "--title".into(),
                "hi".into(),
            ],
        ),
        (
            "task list",
            vec!["task".into(), "list".into(), "--run".into(), "r1".into()],
        ),
        // Worker group.
        (
            "worker start",
            vec![
                "worker".into(),
                "start".into(),
                "--run".into(),
                "r1".into(),
                "--task".into(),
                "t1".into(),
            ],
        ),
        (
            "worker list",
            vec!["worker".into(), "list".into(), "--run".into(), "r1".into()],
        ),
        // Inbox group.
        (
            "inbox send",
            vec![
                "inbox".into(),
                "send".into(),
                "--run".into(),
                "r1".into(),
                "--from".into(),
                "a".into(),
                "--to".into(),
                "@all".into(),
                "hello".into(),
            ],
        ),
        (
            "inbox check",
            vec![
                "inbox".into(),
                "check".into(),
                "--run".into(),
                "r1".into(),
                "--as".into(),
                "@me".into(),
            ],
        ),
        // Gate group.
        (
            "gate create",
            vec![
                "gate".into(),
                "create".into(),
                "--run".into(),
                "r1".into(),
                "--question".into(),
                "q".into(),
            ],
        ),
        (
            "gate list",
            vec!["gate".into(), "list".into(), "--run".into(), "r1".into()],
        ),
        // Session group.
        (
            "session kill",
            vec!["session".into(), "kill".into(), "sid1".into()],
        ),
        ("session list", vec!["session".into(), "list".into()]),
        // Approval group.
        (
            "approval decide",
            vec![
                "approval".into(),
                "decide".into(),
                "aid1".into(),
                "--allow".into(),
            ],
        ),
        ("approval list", vec!["approval".into(), "list".into()]),
        // Pair group.
        ("pair create", vec!["pair".into(), "create".into()]),
        ("pair list", vec!["pair".into(), "list".into()]),
        // Sessions (plural).
        ("sessions list", vec!["sessions".into(), "list".into()]),
    ];

    for (label, args) in &cases {
        let mut full = vec!["--state-dir".to_string(), target_s.clone()];
        full.extend(args.iter().cloned());
        let out = Command::new(srx_bin())
            .args(&full)
            .env("HOME", &home)
            .env("XDG_STATE_HOME", &xdg)
            .output()?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            combined.contains(&target_s),
            "command `{label}` dropped the global --state-dir flag; output did not name {target_s}:\n{combined}"
        );
        assert!(
            !combined.contains(&default_dir),
            "command `{label}` fell back to the default state directory {default_dir}:\n{combined}"
        );
    }

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

/// Both flags set and different: the per-subcommand flag wins, per the
/// documented order sub > global > default.
#[cfg(unix)]
#[test]
fn subcommand_state_dir_flag_wins_over_global() -> Result<(), Box<dyn std::error::Error>> {
    let root = unique_root()?;
    let home = root.join("home");
    fs::create_dir_all(&home)?;
    let global_dir = root.join("global-state");
    let sub_dir = root.join("sub-state");
    fs::create_dir_all(&global_dir)?;
    fs::create_dir_all(&sub_dir)?;
    let global_s = global_dir.to_string_lossy().to_string();
    let sub_s = sub_dir.to_string_lossy().to_string();

    let out = Command::new(srx_bin())
        .args([
            "--state-dir",
            &global_s,
            "worktree",
            "list",
            "--state-dir",
            &sub_s,
        ])
        .env("HOME", &home)
        .output()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains(&sub_s),
        "the subcommand --state-dir must win; output did not name {sub_s}:\n{combined}"
    );
    assert!(
        !combined.contains(&global_s),
        "the global --state-dir must not win over the subcommand flag {global_s}:\n{combined}"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}

/// `usage` prints no directory name, so the table above cannot cover it. A live
/// daemon under the target directory gives the signal: when the global flag
/// reaches `usage`, it queries that daemon and reports a live model with a
/// `closed` breaker. Old code dropped the flag, reached the absent default
/// daemon, and reported `offline`. The test skips when srxd is not built.
#[cfg(unix)]
#[test]
fn global_state_dir_flag_reaches_usage() -> Result<(), Box<dyn std::error::Error>> {
    let Some(srxd) = find_srxd() else {
        eprintln!("skipping usage daemon test: sibling srxd binary not built");
        return Ok(());
    };
    let root = unique_root()?;
    let home = root.join("home");
    let target = root.join("target-state");
    let work = root.join("work");
    fs::create_dir_all(&home)?;
    fs::create_dir_all(&target)?;
    fs::create_dir_all(&work)?;
    let target_s = target.to_string_lossy().to_string();
    let work_s = work.to_string_lossy().to_string();

    let _daemon = Daemon(
        Command::new(&srxd)
            .args(["--state-dir", &target_s, "--workspace", &work_s])
            .env("HOME", &home)
            .spawn()?,
    );
    let sock = target.join("client.sock");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline && !sock.exists() {
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    if !sock.exists() {
        eprintln!("skipping usage daemon test: srxd did not bind client.sock");
        let _ = fs::remove_dir_all(&root);
        return Ok(());
    }

    let out = Command::new(srx_bin())
        .args(["--state-dir", &target_s, "usage"])
        .env("HOME", &home)
        .output()?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("model=offline") && !combined.contains("breaker=offline"),
        "the global --state-dir did not reach `usage`; it read the default offline daemon:\n{combined}"
    );

    let _ = fs::remove_dir_all(&root);
    Ok(())
}
