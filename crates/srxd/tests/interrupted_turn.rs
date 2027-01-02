//! An interrupt during the agent run keeps the edits of the turn out of the workspace.

#![cfg(unix)]

use srx_proto::{
    ChatPromptReq, ChatRevertReq, ChatSessionCreateReq, ChatSessionIdReq, InboxDeliveryMode,
    RevertPhaseDto,
};
use srx_sandbox_sys::keychain::InMemoryKeychainStore;
use srxd::restore::KeychainRestoreKeys;
use srxd::{DaemonConfig, DaemonRuntime};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Names the folder of the stub helpers. `srxd` reads `SRX_LIBEXEC_DIR` from its environment,
/// so each test runs again in a child process that has it.
const ROOT_ENV: &str = "SRXD_TEST_INTERRUPTED_TURN_ROOT";

/// Asks `srxd` for the turn worktree and edits `lib.rs` there, as `srx-agent` does. It then
/// answers at once, or waits for the interrupt when the prompt is `slow`.
const AGENT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --lazy-turn-worktree) worktree=$2 ;;
    --lazy-turn-need) need=$2 ;;
    --lazy-turn-ready) ready=$2 ;;
    --cancel-file) cancel=$2 ;;
    --prompt) prompt=$2 ;;
  esac
  shift
done
: > "$need"
while [ ! -f "$ready" ]; do sleep 0.05; done
printf 'pub fn broken( {\n' > "$worktree/lib.rs"
if [ "$prompt" = slow ]; then
  : > "$(dirname "$cancel")/waiting"
  while [ ! -f "$cancel" ]; do sleep 0.05; done
fi
printf '{"final_text":"partial answer","halted":false,"events":[]}'
"#;

/// A Quick Check that runs until `srxd` stops it.
const VERIFY: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --skip-file) skip=$2 ;;
  esac
  shift
done
: > "$(dirname "$skip")/waiting"
while :; do sleep 0.05; done
"#;

/// Runs the test `name` again in a child process that finds the stub helpers.
fn run_in_child(name: &str) -> TestResult {
    let root = std::env::temp_dir().join(format!("srxd-interrupt-{}", uuid::Uuid::now_v7()));
    let helpers = root.join("helpers");
    fs::create_dir_all(&helpers)?;
    for (bin, script) in [("srx-agent", AGENT), ("srx-verify", VERIFY)] {
        fs::write(helpers.join(bin), script)?;
        fs::set_permissions(helpers.join(bin), fs::Permissions::from_mode(0o755))?;
    }
    let out = Command::new(std::env::current_exe()?)
        .args(["--exact", name, "--nocapture"])
        .env(ROOT_ENV, fs::canonicalize(&root)?)
        .env("SRX_LIBEXEC_DIR", fs::canonicalize(&helpers)?)
        .env("SRX_LLM_PORT", "9")
        .output()?;
    let _ = fs::remove_dir_all(&root);
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}

fn git(workspace: &Path, args: &[&str]) -> Result<String, Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@example.com"])
        .args(args)
        .current_dir(workspace)
        .output()?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into());
    }
    Ok(String::from_utf8(out.stdout)?)
}

struct Turn {
    workspace: PathBuf,
    state: PathBuf,
    session: String,
    runtime: Arc<DaemonRuntime>,
    answer: String,
}

/// Runs one chat turn and interrupts it when a stub helper waits.
fn interrupted_turn(root: &Path, prompt: &str) -> Result<Turn, Box<dyn std::error::Error>> {
    let (workspace, state) = (root.join("ws dir"), root.join("state"));
    fs::create_dir_all(&workspace)?;
    fs::write(workspace.join("lib.rs"), "pub fn works() {}\n")?;
    git(&workspace, &["init", "-q"])?;
    git(&workspace, &["add", "lib.rs"])?;
    git(&workspace, &["commit", "-q", "-m", "start"])?;

    let keys = Arc::new(KeychainRestoreKeys::new(InMemoryKeychainStore::new()));
    let config = DaemonConfig::zero_config(state.clone(), workspace.clone());
    let runtime = Arc::new(DaemonRuntime::open(config)?.with_restore_keys(keys));
    let session = runtime
        .handle_chat_session_create(&ChatSessionCreateReq::default())?
        .session_id;
    let req = ChatPromptReq {
        session_id: session.clone(),
        prompt: prompt.to_owned(),
        delivery: InboxDeliveryMode::Steer,
        agent_mode: "Build".to_owned(),
        model_id: Some("stub".to_owned()),
        attachments: Vec::new(),
        btw: false,
    };
    let turn_runtime = Arc::clone(&runtime);
    let turn = std::thread::spawn(move || turn_runtime.handle_chat_prompt(&req));
    let waiting = state.join("cuj1").join(&session).join("waiting");
    let start = Instant::now();
    while !waiting.exists() && !turn.is_finished() && start.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(20));
    }
    runtime.handle_chat_interrupt(&ChatSessionIdReq {
        session_id: session.clone(),
    })?;
    let answer = turn
        .join()
        .map_err(|_| "the turn panicked")??
        .assistant_text;
    Ok(Turn {
        workspace,
        state,
        session,
        runtime,
        answer,
    })
}

#[test]
fn an_interrupt_of_the_agent_saves_the_patch_and_keeps_the_files() -> TestResult {
    let Some(root) = std::env::var_os(ROOT_ENV) else {
        return run_in_child("an_interrupt_of_the_agent_saves_the_patch_and_keeps_the_files");
    };
    let turn = interrupted_turn(Path::new(&root), "slow")?;
    let file = turn.workspace.join("lib.rs");

    assert!(turn.answer.contains("Turn interrupted."), "{}", turn.answer);
    assert!(!turn.answer.contains("Patch applied"), "{}", turn.answer);
    assert_eq!(fs::read_to_string(&file)?, "pub fn works() {}\n");
    assert_eq!(git(&turn.workspace, &["status", "--porcelain"])?, "");
    // The saved patch has the whole edit, so no worktree or branch stays behind.
    let worktrees = git(&turn.workspace, &["worktree", "list"])?;
    assert_eq!(worktrees.lines().count(), 1, "{worktrees}");
    assert_eq!(git(&turn.workspace, &["branch", "--list", "task/*"])?, "");

    // The turn has no Restore Point, so an undo changes only the chat.
    let undo = turn.runtime.handle_chat_revert(&ChatRevertReq {
        session_id: turn.session.clone(),
        phase: RevertPhaseDto::Undo,
        target_node_id: None,
        expected_worktree_digest: None,
    })?;
    assert_eq!(undo.status, "undo_chat_only");

    // The command from the answer applies the edit.
    let command = turn
        .answer
        .rsplit_once("To apply it, run: ")
        .ok_or("the answer has no command")?
        .1;
    assert!(
        command.contains(&*turn.state.to_string_lossy()),
        "{command}"
    );
    assert!(
        Command::new("/bin/sh")
            .args(["-c", command])
            .status()?
            .success()
    );
    assert_eq!(fs::read_to_string(&file)?, "pub fn broken( {\n");
    Ok(())
}

#[test]
fn an_interrupt_of_the_quick_check_skips_only_the_check() -> TestResult {
    let Some(root) = std::env::var_os(ROOT_ENV) else {
        return run_in_child("an_interrupt_of_the_quick_check_skips_only_the_check");
    };
    let turn = interrupted_turn(Path::new(&root), "quick")?;
    assert!(
        turn.answer.contains("Quick Check skipped."),
        "{}",
        turn.answer
    );
    assert!(turn.answer.contains("Patch applied."), "{}", turn.answer);
    assert_eq!(
        fs::read_to_string(turn.workspace.join("lib.rs"))?,
        "pub fn broken( {\n"
    );
    Ok(())
}
