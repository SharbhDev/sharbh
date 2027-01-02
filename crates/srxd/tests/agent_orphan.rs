#![cfg(unix)]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srxd` binds each live turn to itself, and SIGTERM is a clean stop.
//!
//! A stub stands in for `srx-agent`. The real agent has its own test for `--parent-pid`.

use srx_proto::{
    CMD_CHAT_PROMPT, CMD_CHAT_SESSION_CREATE, ChatPromptReq, ChatSessionCreateReq,
    ChatSessionRecord, InboxDeliveryMode, LocalRpcClient, SocketPlane,
};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// More than `SHUTDOWN_DRAIN_BUDGET`, because the turn of the stub never ends.
const DEADLINE: Duration = Duration::from_secs(20);

struct Fixture {
    daemon: Child,
    base: PathBuf,
}

impl Fixture {
    /// PID and arguments that the stub agent wrote, or `None` before it starts.
    fn agent_args(&self) -> Option<(String, Vec<String>)> {
        let raw = std::fs::read_to_string(self.base.join("agent.args")).ok()?;
        let mut lines = raw.strip_suffix("end\n")?.lines().map(str::to_owned);
        Some((lines.next()?, lines.collect()))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.daemon.kill();
        let _ = self.daemon.wait();
        if let Some((pid, _)) = self.agent_args() {
            signal(&pid, "-KILL");
        }
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn signal(pid: &str, flag: &str) {
    let _ = Command::new("kill")
        .args([flag, pid])
        .stderr(Stdio::null())
        .status();
}

fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + DEADLINE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn prompt(sock: &Path) {
    let mut client = LocalRpcClient::connect(sock, SocketPlane::Client)
        .unwrap_or_else(|e| panic!("connect: {e}"));
    let body = serde_json::to_vec(&ChatSessionCreateReq::default()).unwrap_or_default();
    let raw = client
        .call_raw(CMD_CHAT_SESSION_CREATE, body)
        .unwrap_or_else(|e| panic!("create session: {e}"));
    let session: ChatSessionRecord =
        serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("decode session: {e}"));
    let body = serde_json::to_vec(&ChatPromptReq {
        session_id: session.session_id,
        prompt: "count".to_owned(),
        delivery: InboxDeliveryMode::Steer,
        agent_mode: "Build".to_owned(),
        model_id: Some("stub".to_owned()),
        attachments: Vec::new(),
        btw: false,
    })
    .unwrap_or_default();
    // The daemon stops during this call, so the result does not matter.
    let _ = client.call_raw(CMD_CHAT_PROMPT, body);
}

#[test]
fn sigterm_stops_srxd_cleanly_and_a_live_turn_is_bound_to_it() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() % 1_000_000_000)
        .unwrap_or(0);
    // A short root keeps socket paths below the macOS `SUN_LEN` limit.
    let base = PathBuf::from(format!("/tmp/srxa-{}-{nanos}", std::process::id()));
    for dir in ["bin", "home", "s", "w"] {
        std::fs::create_dir_all(base.join(dir)).unwrap_or_else(|e| panic!("mkdir {dir}: {e}"));
    }
    let stub = base.join("bin/srx-agent");
    let script = format!(
        "#!/bin/sh\n{{ echo $$; printf '%s\\n' \"$@\"; echo end; }} > '{}'\nexec sleep 60\n",
        base.join("agent.args").display()
    );
    std::fs::write(&stub, script).unwrap_or_else(|e| panic!("write stub: {e}"));
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
        .unwrap_or_else(|e| panic!("chmod stub: {e}"));
    let state_dir = base.join("s");
    let daemon = Command::new(env!("CARGO_BIN_EXE_srxd"))
        .arg("--state-dir")
        .arg(&state_dir)
        .arg("--workspace")
        .arg(base.join("w"))
        .env("HOME", base.join("home"))
        .env("SRX_LIBEXEC_DIR", base.join("bin"))
        .env("SRX_LLM_PORT", "9")
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("XDG_DATA_HOME")
        .env_remove("XDG_STATE_HOME")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn srxd: {e}"));
    let daemon_pid = daemon.id().to_string();
    let mut fixture = Fixture { daemon, base };
    let socks = ["client.sock", "worker.sock", "admin.sock"].map(|name| state_dir.join(name));
    wait_for("srxd listens", || socks.iter().all(|sock| sock.exists()));

    let client_sock = socks[0].clone();
    let turn = std::thread::spawn(move || prompt(&client_sock));
    wait_for("srxd starts the agent", || fixture.agent_args().is_some());
    let (_, args) = fixture.agent_args().unwrap_or_default();
    assert!(
        args.windows(2)
            .any(|w| w[0] == "--parent-pid" && w[1] == daemon_pid),
        "the agent does not know its daemon: {args:?}"
    );

    signal(&daemon_pid, "-TERM");
    wait_for("srxd exits after SIGTERM", || {
        fixture
            .daemon
            .try_wait()
            .unwrap_or_else(|e| panic!("wait srxd: {e}"))
            .is_some()
    });
    let status = fixture.daemon.wait().ok();
    assert!(status.is_some_and(|s| s.success()), "srxd died: {status:?}");
    for sock in &socks {
        assert!(!sock.exists(), "srxd left {}", sock.display());
    }
    turn.join()
        .unwrap_or_else(|_| panic!("the client panicked"));
}
