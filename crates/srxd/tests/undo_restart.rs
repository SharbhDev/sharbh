//! Chat `/undo` restores an encrypted durable Restore Point after a `srxd` restart (`C-04`, `#1685`).

use srx_kernel::KernelError;
use srx_proto::{
    ChatPromptReq, ChatRevertReq, ChatRevertResp, ChatSessionCreateReq, ChatSessionIdReq,
    InboxDeliveryMode, RevertPhaseDto,
};
use srx_sandbox_sys::keychain::InMemoryKeychainStore;
use srx_store::{CheckpointKey, CheckpointKeyStore};
use srxd::restore::KeychainRestoreKeys;
use srxd::{DaemonConfig, DaemonError, DaemonRuntime};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

struct LockedKeys;

impl CheckpointKeyStore for LockedKeys {
    fn load(&self, _key_id: &str) -> Result<Option<CheckpointKey>, KernelError> {
        Err(KernelError::Storage("keyring locked".to_owned()))
    }

    fn save(&self, _key_id: &str, _key: &CheckpointKey) -> Result<(), KernelError> {
        Err(KernelError::Storage("keyring locked".to_owned()))
    }

    fn delete(&self, _key_id: &str) -> Result<(), KernelError> {
        Err(KernelError::Storage("keyring locked".to_owned()))
    }
}

fn temp_dir(label: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!(
        "srxd-undo-{label}-{}",
        uuid::Uuid::now_v7().simple()
    ));
    fs::create_dir_all(&dir)?;
    fs::canonicalize(&dir)
}

fn digest(text: &str) -> String {
    blake3::hash(text.as_bytes()).to_hex().to_string()
}

fn dir_contains_bytes(root: &Path, needle: &[u8]) -> bool {
    let Ok(entries) = fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if dir_contains_bytes(&p, needle) {
                return true;
            }
        } else if let Ok(data) = fs::read(&p)
            && data.windows(needle.len()).any(|w| w == needle)
        {
            return true;
        }
    }
    false
}

#[test]
fn chat_undo_restores_encrypted_pre_images_after_daemon_restart() -> TestResult {
    let workspace = temp_dir("ws")?;
    let state = temp_dir("state")?;
    let session = uuid::Uuid::now_v7().to_string();
    let config = || DaemonConfig::zero_config(state.clone(), workspace.clone());
    // Shared in-memory keyring simulates the OS keyring surviving daemon restart.
    let shared_keys: Arc<dyn CheckpointKeyStore> =
        Arc::new(KeychainRestoreKeys::new(InMemoryKeychainStore::new()));

    let first = DaemonRuntime::open(config())?.with_restore_keys(Arc::clone(&shared_keys));
    let secret_before = b"SECRET_TOKEN=before-restart\r\n";
    fs::write(workspace.join("a.txt"), secret_before)?;
    let diff = "--- a/a.txt\n+++ b/a.txt\n--- /dev/null\n+++ b/new.txt\n";
    first.cuj1_save_restore_point(&session, &workspace, diff)?;

    // Record post-turn state matching the simulated applied patch.
    let points = state.join("restore-points");
    let prefix = format!("{session}-");
    let stem = fs::read_dir(&points)?
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .find_map(|n| {
            n.starts_with(&prefix)
                .then(|| n.strip_suffix(".json").map(str::to_owned))
                .flatten()
        })
        .ok_or("missing encrypted restore point manifest")?;
    let post = serde_json::json!({
        "a.txt": digest("after\n"),
        "new.txt": digest("created\n"),
    });
    fs::write(points.join(format!("{stem}.post")), post.to_string())?;
    fs::write(workspace.join("a.txt"), "after\n")?;
    fs::write(workspace.join("new.txt"), "created\n")?;
    drop(first);

    // Confirm zero plaintext pre-image or digest bytes exist on disk.
    assert!(!points.join(format!("{stem}.pre")).exists());
    assert!(!dir_contains_bytes(&state, b"before-restart"));
    assert!(!dir_contains_bytes(&state, b"SECRET_TOKEN"));

    // Locked keyring fails closed without touching workspace files.
    let locked = DaemonRuntime::open(config())?.with_restore_keys(Arc::new(LockedKeys));
    assert!(
        locked
            .handle_chat_revert(&ChatRevertReq {
                session_id: session.clone(),
                phase: RevertPhaseDto::Undo,
                target_node_id: None,
                expected_worktree_digest: None,
            })
            .is_err()
    );
    assert_eq!(fs::read(workspace.join("a.txt"))?, b"after\n");
    assert!(workspace.join("new.txt").exists());
    drop(locked);

    // Restart with the OS keyring available -> exact bytes restored.
    let restarted = DaemonRuntime::open(config())?.with_restore_keys(shared_keys);
    restarted.handle_chat_revert(&ChatRevertReq {
        session_id: session,
        phase: RevertPhaseDto::Undo,
        target_node_id: None,
        expected_worktree_digest: None,
    })?;

    assert_eq!(fs::read(workspace.join("a.txt"))?, secret_before);
    assert!(!workspace.join("new.txt").exists());
    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}

#[test]
fn chat_undo_with_locked_keyring_keeps_transcript_nodes() -> TestResult {
    let workspace = temp_dir("ws-lock")?;
    let state = temp_dir("state-lock")?;
    let config = || DaemonConfig::zero_config(state.clone(), workspace.clone());
    let shared_keys: Arc<dyn CheckpointKeyStore> =
        Arc::new(KeychainRestoreKeys::new(InMemoryKeychainStore::new()));

    let first = DaemonRuntime::open(config())?.with_restore_keys(Arc::clone(&shared_keys));
    let sess = first.handle_chat_session_create(&ChatSessionCreateReq {
        title: Some("lock-test".to_owned()),
        repo_id: None,
        parent_session_id: None,
        agent_mode: Some("Build".to_owned()),
        worktree_id: None,
    })?;
    let _ = first.handle_chat_prompt(&ChatPromptReq {
        session_id: sess.session_id.clone(),
        prompt: "update secret".to_owned(),
        delivery: InboxDeliveryMode::Steer,
        agent_mode: "Build".to_owned(),
        model_id: None,
        attachments: Vec::new(),
        btw: false,
    })?;
    fs::write(workspace.join("secret.txt"), b"v1-secret\n")?;
    first.cuj1_save_restore_point(
        &sess.session_id,
        &workspace,
        "--- a/secret.txt\n+++ b/secret.txt\n",
    )?;
    fs::write(workspace.join("secret.txt"), b"v2-after\n")?;
    drop(first);

    let locked = DaemonRuntime::open(config())?.with_restore_keys(Arc::new(LockedKeys));
    assert!(
        locked
            .handle_chat_revert(&ChatRevertReq {
                session_id: sess.session_id.clone(),
                phase: RevertPhaseDto::Undo,
                target_node_id: None,
                expected_worktree_digest: None,
            })
            .is_err()
    );
    assert_eq!(fs::read(workspace.join("secret.txt"))?, b"v2-after\n");
    assert_eq!(
        locked
            .handle_chat_session_get(&ChatSessionIdReq {
                session_id: sess.session_id,
            })?
            .nodes
            .len(),
        2
    );

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}

fn prompt(runtime: &DaemonRuntime, session_id: &str, text: &str) -> TestResult {
    runtime.handle_chat_prompt(&ChatPromptReq {
        session_id: session_id.to_owned(),
        prompt: text.to_owned(),
        delivery: InboxDeliveryMode::Steer,
        agent_mode: "Build".to_owned(),
        model_id: None,
        attachments: Vec::new(),
        btw: false,
    })?;
    Ok(())
}

/// Runs one chat turn that changes `file` from `before` to `after`, as a live agent turn does.
fn edit_turn(
    runtime: &DaemonRuntime,
    state: &Path,
    workspace: &Path,
    session_id: &str,
    (file, before, after): (&str, &str, &str),
) -> TestResult {
    prompt(runtime, session_id, "edit a file")?;
    let known = manifest_stems(state)?;
    let diff = format!("--- a/{file}\n+++ b/{file}\n@@ -1 +1 @@\n-{before}\n+{after}\n");
    runtime.cuj1_save_restore_point(session_id, workspace, &diff)?;
    let stem = manifest_stems(state)?
        .into_iter()
        .find(|stem| !known.contains(stem))
        .ok_or("the turn saved no restore point")?;
    fs::write(workspace.join(file), format!("{after}\n"))?;
    let post = serde_json::json!({ file: digest(&format!("{after}\n")) });
    fs::write(
        state.join("restore-points").join(format!("{stem}.post")),
        post.to_string(),
    )?;
    Ok(())
}

fn manifest_stems(state: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let Ok(entries) = fs::read_dir(state.join("restore-points")) else {
        return Ok(Vec::new());
    };
    let mut stems = Vec::new();
    for entry in entries {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(stem) = name.strip_suffix(".json") {
            stems.push(stem.to_owned());
        }
    }
    Ok(stems)
}

/// Sends `phase` once. An undo or a redo moves the chat and the files by one whole turn.
fn revert_turn(
    runtime: &DaemonRuntime,
    session_id: &str,
    phase: RevertPhaseDto,
) -> Result<ChatRevertResp, DaemonError> {
    runtime.handle_chat_revert(&ChatRevertReq {
        session_id: session_id.to_owned(),
        phase,
        target_node_id: None,
        expected_worktree_digest: None,
    })
}

/// Lists the turn index of each chat node.
fn node_turns(runtime: &DaemonRuntime, session_id: &str) -> Result<Vec<u32>, DaemonError> {
    let detail = runtime.handle_chat_session_get(&ChatSessionIdReq {
        session_id: session_id.to_owned(),
    })?;
    Ok(detail.nodes.iter().map(|node| node.turn_index).collect())
}

fn open_chat(
    workspace: &Path,
    state: &Path,
) -> Result<(DaemonRuntime, String), Box<dyn std::error::Error>> {
    let keys: Arc<dyn CheckpointKeyStore> =
        Arc::new(KeychainRestoreKeys::new(InMemoryKeychainStore::new()));
    let runtime = DaemonRuntime::open(DaemonConfig::zero_config(
        state.to_path_buf(),
        workspace.to_path_buf(),
    ))?
    .with_restore_keys(keys);
    let session = runtime.handle_chat_session_create(&ChatSessionCreateReq {
        title: Some("undo-turns".to_owned()),
        repo_id: None,
        parent_session_id: None,
        agent_mode: Some("Build".to_owned()),
        worktree_id: None,
    })?;
    Ok((runtime, session.session_id))
}

#[test]
fn chat_undo_of_a_turn_without_edits_keeps_the_files_of_the_earlier_turn() -> TestResult {
    let workspace = temp_dir("ws-question")?;
    let state = temp_dir("state-question")?;
    fs::write(workspace.join("a.txt"), "v1\n")?;
    let (runtime, session) = open_chat(&workspace, &state)?;

    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "v1", "v2"),
    )?;
    prompt(&runtime, &session, "explain the change")?;

    revert_turn(&runtime, &session, RevertPhaseDto::Undo)?;
    assert_eq!(
        fs::read_to_string(workspace.join("a.txt"))?,
        "v2\n",
        "the undone turn did not change a.txt"
    );
    revert_turn(&runtime, &session, RevertPhaseDto::Undo)?;
    assert_eq!(fs::read_to_string(workspace.join("a.txt"))?, "v1\n");

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}

#[test]
fn one_chat_undo_removes_the_prompt_the_answer_and_the_edits() -> TestResult {
    let workspace = temp_dir("ws-whole")?;
    let state = temp_dir("state-whole")?;
    fs::write(workspace.join("a.txt"), "v1\n")?;
    let (runtime, session) = open_chat(&workspace, &state)?;
    prompt(&runtime, &session, "explain the file")?;
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "v1", "v2"),
    )?;
    assert_eq!(node_turns(&runtime, &session)?, [0, 1, 2, 3]);

    let undo = revert_turn(&runtime, &session, RevertPhaseDto::Undo)?;
    assert_eq!((undo.status.as_str(), undo.affected_turns), ("undone", 1));
    assert_eq!(node_turns(&runtime, &session)?, [0, 1]);
    assert_eq!(fs::read_to_string(workspace.join("a.txt"))?, "v1\n");

    let redo = revert_turn(&runtime, &session, RevertPhaseDto::Redo)?;
    assert_eq!((redo.status.as_str(), redo.affected_turns), ("redone", 1));
    assert_eq!(node_turns(&runtime, &session)?, [0, 1, 2, 3]);
    assert_eq!(fs::read_to_string(workspace.join("a.txt"))?, "v2\n");

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}

#[test]
fn a_new_turn_after_an_undo_clears_the_redo_history() -> TestResult {
    let workspace = temp_dir("ws-new-turn")?;
    let state = temp_dir("state-new-turn")?;
    fs::write(workspace.join("a.txt"), "v1\n")?;
    let (runtime, session) = open_chat(&workspace, &state)?;
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "v1", "v2"),
    )?;

    revert_turn(&runtime, &session, RevertPhaseDto::Undo)?;
    prompt(&runtime, &session, "try another way")?;
    let redo = revert_turn(&runtime, &session, RevertPhaseDto::Redo)?;
    assert_eq!(redo.status, "redo_noop");
    assert_eq!(node_turns(&runtime, &session)?, [0, 1]);
    assert_eq!(fs::read_to_string(workspace.join("a.txt"))?, "v1\n");

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}

#[test]
fn chat_undo_and_redo_step_through_the_edits_of_each_turn() -> TestResult {
    let workspace = temp_dir("ws-steps")?;
    let state = temp_dir("state-steps")?;
    fs::write(workspace.join("a.txt"), "a1\n")?;
    fs::write(workspace.join("b.txt"), "b1\n")?;
    let (runtime, session) = open_chat(&workspace, &state)?;
    let files = || -> Result<(String, String), std::io::Error> {
        Ok((
            fs::read_to_string(workspace.join("a.txt"))?,
            fs::read_to_string(workspace.join("b.txt"))?,
        ))
    };
    let pair = |a: &str, b: &str| (format!("{a}\n"), format!("{b}\n"));

    // The third turn changes the same file as the first one.
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "a1", "a2"),
    )?;
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("b.txt", "b1", "b2"),
    )?;
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "a2", "a3"),
    )?;

    for expected in [pair("a2", "b2"), pair("a2", "b1"), pair("a1", "b1")] {
        revert_turn(&runtime, &session, RevertPhaseDto::Undo)?;
        assert_eq!(files()?, expected);
    }
    for expected in [pair("a2", "b1"), pair("a2", "b2"), pair("a3", "b2")] {
        revert_turn(&runtime, &session, RevertPhaseDto::Redo)?;
        assert_eq!(files()?, expected);
    }

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}

#[test]
fn chat_undo_to_an_early_node_restores_every_later_turn() -> TestResult {
    let workspace = temp_dir("ws-early")?;
    let state = temp_dir("state-early")?;
    fs::write(workspace.join("a.txt"), "a1\n")?;
    let (runtime, session) = open_chat(&workspace, &state)?;
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "a1", "a2"),
    )?;
    edit_turn(
        &runtime,
        &state,
        &workspace,
        &session,
        ("a.txt", "a2", "a3"),
    )?;
    let first_node = runtime
        .handle_chat_session_get(&ChatSessionIdReq {
            session_id: session.clone(),
        })?
        .nodes
        .first()
        .map(|node| node.node_id.clone())
        .ok_or("the session has no nodes")?;

    runtime.handle_chat_revert(&ChatRevertReq {
        session_id: session,
        phase: RevertPhaseDto::Undo,
        target_node_id: Some(first_node),
        expected_worktree_digest: None,
    })?;
    assert_eq!(fs::read_to_string(workspace.join("a.txt"))?, "a1\n");

    let _ = fs::remove_dir_all(&workspace);
    let _ = fs::remove_dir_all(&state);
    Ok(())
}
