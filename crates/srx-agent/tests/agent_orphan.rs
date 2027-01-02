#![cfg(unix)]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! A live turn must stop when the parent that `--parent-pid` names is killed.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEADLINE: Duration = Duration::from_secs(10);

/// Stands in for `srxd`. It removes the agent and the workspace on a failed assert.
struct Fixture {
    parent: Child,
    agent: String,
    workspace: std::path::PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.parent.kill();
        let _ = self.parent.wait();
        let _ = Command::new("kill")
            .args(["-KILL", &self.agent])
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.workspace);
    }
}

/// Accepts the model request of the agent and starts an answer that never ends.
fn answer_without_end(model: &TcpListener) -> TcpStream {
    model
        .set_nonblocking(true)
        .unwrap_or_else(|e| panic!("model port: {e}"));
    let deadline = Instant::now() + DEADLINE;
    let mut stream = loop {
        match model.accept() {
            Ok((stream, _)) => break stream,
            Err(e) => assert!(Instant::now() < deadline, "no model request: {e}"),
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    stream
        .set_nonblocking(false)
        .and_then(|()| stream.set_read_timeout(Some(DEADLINE)))
        .unwrap_or_else(|e| panic!("model stream: {e}"));
    let mut reader = BufReader::new(&stream);
    let mut body_len = 0usize;
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("read request: {e}"));
        let line = line.trim().to_ascii_lowercase();
        if let Some(len) = line.strip_prefix("content-length:") {
            body_len = len.trim().parse().unwrap_or(0);
        }
        if line.is_empty() {
            break;
        }
    }
    let mut body = vec![0u8; body_len];
    reader
        .read_exact(&mut body)
        .unwrap_or_else(|e| panic!("read request body: {e}"));
    let chunk = serde_json::json!({
        "choices": [{ "index": 0, "delta": { "content": "one " }, "finish_reason": null }],
    });
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: {chunk}\n\n"
    )
    .unwrap_or_else(|e| panic!("write answer: {e}"));
    stream
}

/// Reports whether the agent closed the model connection. Waits up to the read timeout.
fn agent_hung_up(stream: &mut TcpStream) -> bool {
    match stream.read(&mut [0u8; 1]) {
        Ok(n) => n == 0,
        Err(e) => !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

#[test]
fn live_turn_stops_when_its_parent_is_killed() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let workspace =
        std::env::temp_dir().join(format!("srx-agent-orphan-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&workspace).unwrap_or_else(|e| panic!("mkdir: {e}"));
    let model = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
    let port = model.local_addr().map(|a| a.port()).unwrap_or_default();

    // The shell starts the agent, then becomes `sleep` with the same PID.
    let mut parent = Command::new("sh")
        .args([
            "-c",
            r#"bin=$1; shift; "$bin" "$@" --parent-pid $$ >/dev/null & echo $!; exec sleep 60"#,
            "sh",
            env!("CARGO_BIN_EXE_srx-agent"),
            "run",
            "--ephemeral-checkpoints",
            "--model",
            "stub",
            "--prompt",
            "count",
            "--port",
            &port.to_string(),
            "--workspace",
        ])
        .arg(&workspace)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap_or_else(|e| panic!("spawn parent: {e}"));
    let stdout = parent.stdout.take().unwrap_or_else(|| panic!("no stdout"));
    let mut agent = String::new();
    BufReader::new(stdout)
        .read_line(&mut agent)
        .unwrap_or_else(|e| panic!("read agent PID: {e}"));
    let mut fixture = Fixture {
        parent,
        agent: agent.trim().to_owned(),
        workspace,
    };

    let mut stream = answer_without_end(&model);
    // Control: the agent keeps the connection open while its parent lives.
    stream
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap_or_else(|e| panic!("model stream: {e}"));
    assert!(!agent_hung_up(&mut stream), "the turn ended early");

    fixture
        .parent
        .kill()
        .unwrap_or_else(|e| panic!("kill parent: {e}"));
    let _ = fixture.parent.wait();
    let deadline = Instant::now() + DEADLINE;
    while !agent_hung_up(&mut stream) {
        assert!(
            Instant::now() < deadline,
            "srx-agent {} still uses the model after its parent ended",
            fixture.agent
        );
    }
}
