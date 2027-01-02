#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Persistent workspace-group `srx-pty` multiplexer binary.

use srx_proto::{ClientHello, HandshakeAuth, Ready, ReconnectSecret, RpcEnvelope, SocketPlane};
use srx_pty::{
    AttachSessionRequest, BoundedOscParser, ByteOffset, CMD_ATTACH, CMD_FENCED_WRITE,
    CMD_KILL_GROUP, CMD_LIST_MANIFESTS, CMD_RESIZE, FencedWriteOutcome, FencedWriteRequest,
    GridSize, IdempotencyKey, KillGroupResponse, Osc8Verdict, ProtoVersion, PtyGroupState,
    ResizeSessionRequest, SeqId, SessionId, ShellKind, VtSnapshot, WorkspaceGroupId,
    generate_shell_init, negotiate_protocol_version, validate_osc8_link,
    verify_reconnect_handshake,
};
use std::process::ExitCode;

use srx_proto::is_invisible_format;

fn sanitize_err_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && !is_invisible_format(*c))
        .take(64)
        .collect()
}

fn print_help() {
    println!("srx-pty - Persistent workspace-group terminal multiplexer");
    println!();
    println!("USAGE:");
    println!("  srx-pty [--group-id <hex>]");
    println!("  srx-pty --resume <id> [--group-id <hex>]");
    println!("  srx-pty --shell-init <bash|zsh|fish|nushell|sh>");
    println!("  srx-pty --soak-cycles <1..=10000>");
    println!("  srx-pty --soak-serve");
    println!("  srx-pty --self-test");
    println!("  srx-pty --version");
    println!("  srx-pty --help");
}

fn run_self_test() -> Result<(), String> {
    // 1. N / N-1 skew negotiation checks.
    let v10 = ProtoVersion { major: 1, minor: 0 };
    let v11 = ProtoVersion { major: 1, minor: 1 };
    let v12 = ProtoVersion { major: 1, minor: 2 };
    let v20 = ProtoVersion { major: 2, minor: 0 };
    negotiate_protocol_version(v11, v10).map_err(|e| format!("N-1 check failed: {e}"))?;
    if negotiate_protocol_version(v12, v10).is_ok() {
        return Err("N-2 skew was unexpectedly accepted".to_owned());
    }
    if negotiate_protocol_version(v20, v10).is_ok() {
        return Err("major mismatch was unexpectedly accepted".to_owned());
    }

    // 2. Two-step HMAC-SHA256 ReconnectSecret handshake checks.
    let secret = ReconnectSecret::from_bytes([0x42u8; 32]);
    let wrong = ReconnectSecret::from_bytes([0x99u8; 32]);
    let client_nonce = [0x11u8; 32];
    let daemon_nonce = [0x22u8; 32];
    let hello = ClientHello {
        min_ver: v10,
        max_ver: v10,
        plane: SocketPlane::Client,
        client_nonce,
        client_caps: 0,
        auth: HandshakeAuth::ReconnectChallenge,
    };
    let good_mac = secret
        .compute_challenge_mac(&client_nonce, &daemon_nonce)
        .map_err(|e| format!("compute mac failed: {e}"))?;
    let ready_ok = Ready {
        negotiated: v10,
        reconnect_mac: Some(good_mac),
    };
    verify_reconnect_handshake(&secret, &hello, v10, &daemon_nonce, &ready_ok)
        .map_err(|e| format!("valid handshake rejected: {e}"))?;
    let bad_mac = wrong
        .compute_challenge_mac(&client_nonce, &daemon_nonce)
        .map_err(|e| format!("compute wrong mac failed: {e}"))?;
    let ready_bad = Ready {
        negotiated: v10,
        reconnect_mac: Some(bad_mac),
    };
    if verify_reconnect_handshake(&secret, &hello, v10, &daemon_nonce, &ready_bad).is_ok() {
        return Err("invalid reconnect MAC was unexpectedly accepted".to_owned());
    }

    // 3. Drive PtyGroupState VT mux through attach -> list -> write -> resize -> kill.
    let group_id = WorkspaceGroupId([0x01u8; 16]);
    let session_id = SessionId([0x02u8; 16]);
    let mut state = PtyGroupState::new(group_id, "self-test.sock", secret);

    let attach_env = RpcEnvelope {
        proto_version: v10,
        kind: CMD_ATTACH,
        body_bytes: postcard::to_allocvec(&AttachSessionRequest {
            session_id,
            cols: 80,
            rows: 24,
        })
        .map_err(|e| e.to_string())?,
        ext_bytes: Vec::new(),
    };
    let snap_bytes = state
        .dispatch_envelope(&attach_env)
        .map_err(|e| format!("CMD_ATTACH failed: {e}"))?;
    let snap: VtSnapshot = postcard::from_bytes(&snap_bytes).map_err(|e| e.to_string())?;

    let list_env = RpcEnvelope {
        proto_version: v10,
        kind: CMD_LIST_MANIFESTS,
        body_bytes: Vec::new(),
        ext_bytes: Vec::new(),
    };
    let manifests_bytes = state
        .dispatch_envelope(&list_env)
        .map_err(|e| format!("CMD_LIST_MANIFESTS failed: {e}"))?;
    let manifests: Vec<srx_proto::SessionManifest> =
        postcard::from_bytes(&manifests_bytes).map_err(|e| e.to_string())?;
    if manifests.len() != 1 {
        return Err(format!("expected 1 manifest, got {}", manifests.len()));
    }

    let write_env = RpcEnvelope {
        proto_version: v10,
        kind: CMD_FENCED_WRITE,
        body_bytes: postcard::to_allocvec(&FencedWriteRequest {
            session_id,
            expected_fg_pgid: 0,
            expected_seq_id: snap.seq_id,
            idempotency_key: IdempotencyKey([0x03u8; 16]),
            payload: b"ok\r\n".to_vec(),
        })
        .map_err(|e| e.to_string())?,
        ext_bytes: Vec::new(),
    };
    let write_bytes = state
        .dispatch_envelope(&write_env)
        .map_err(|e| format!("CMD_FENCED_WRITE failed: {e}"))?;
    let outcome: FencedWriteOutcome =
        serde_json::from_slice(&write_bytes).map_err(|e| e.to_string())?;
    if outcome != (FencedWriteOutcome::Written { bytes: 4 }) {
        return Err(format!("unexpected write outcome: {outcome:?}"));
    }

    let resize_env = RpcEnvelope {
        proto_version: v10,
        kind: CMD_RESIZE,
        body_bytes: postcard::to_allocvec(&ResizeSessionRequest {
            session_id,
            size: GridSize {
                cols: 100,
                rows: 30,
                ..GridSize::default()
            },
        })
        .map_err(|e| e.to_string())?,
        ext_bytes: Vec::new(),
    };
    let resize_bytes = state
        .dispatch_envelope(&resize_env)
        .map_err(|e| format!("CMD_RESIZE failed: {e}"))?;
    let resized: VtSnapshot = postcard::from_bytes(&resize_bytes).map_err(|e| e.to_string())?;
    if resized.size.cols != 100 || resized.size.rows != 30 {
        return Err("CMD_RESIZE did not update grid dimensions".to_owned());
    }

    let kill_env = RpcEnvelope {
        proto_version: v10,
        kind: CMD_KILL_GROUP,
        body_bytes: Vec::new(),
        ext_bytes: Vec::new(),
    };
    let kill_bytes = state
        .dispatch_envelope(&kill_env)
        .map_err(|e| format!("CMD_KILL_GROUP failed: {e}"))?;
    let killed: KillGroupResponse = postcard::from_bytes(&kill_bytes).map_err(|e| e.to_string())?;
    if killed.terminated_sessions != 1 || !state.is_shutdown_requested() {
        return Err("CMD_KILL_GROUP did not terminate session cleanly".to_owned());
    }

    // 4. OSC 8 guard and BoundedOscParser checks.
    let mut parser = BoundedOscParser::new([0x02u8; 16], [0x42u8; 32]);
    let _ = parser.parse_osc(b"7;file:///tmp", SeqId(1), ByteOffset(0));
    if !matches!(
        validate_osc8_link("javascript:alert(1)", "click"),
        Osc8Verdict::Blocked(_)
    ) {
        return Err("javascript: OSC 8 link was not blocked".to_owned());
    }
    if !matches!(
        validate_osc8_link("file:////server/share/doc", "share"),
        Osc8Verdict::Blocked(_)
    ) {
        return Err("UNC file:// OSC 8 link was not blocked".to_owned());
    }

    println!("OK: srx-pty self-test passed (handshake=pass vt_mux=pass osc=pass)");
    Ok(())
}

const MAX_SOAK_CYCLES: u32 = 10_000;
/// Longest request line that `--soak-serve` accepts (a decimal cycle count and a newline).
const MAX_SOAK_LINE_BYTES: u64 = 32;

/// Serves soak requests for `cargo xtask bench soak`. Each `stdin` line holds a cycle count; each reply is one JSON
/// line on `stdout`. The process stays alive until `stdin` closes, so a leak across requests shows in its RSS.
fn run_soak_serve() -> ExitCode {
    use std::io::{BufRead, Read, Write};
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = match (&mut input)
            .take(MAX_SOAK_LINE_BYTES)
            .read_until(b'\n', &mut line)
        {
            Ok(n) => n,
            Err(e) => {
                eprintln!("ERROR: read soak request: {e}");
                return ExitCode::FAILURE;
            }
        };
        if n == 0 {
            return ExitCode::SUCCESS;
        }
        if line.last() != Some(&b'\n') {
            eprintln!("ERROR: soak request line is too long or incomplete.");
            return ExitCode::FAILURE;
        }
        let text = String::from_utf8_lossy(&line);
        let Ok(cycles) = text.trim().parse::<u32>() else {
            eprintln!(
                "ERROR: invalid soak request '{}'.",
                sanitize_err_token(text.trim())
            );
            return ExitCode::FAILURE;
        };
        match run_soak_cycles(cycles) {
            Ok(ops) => {
                let payload = serde_json::json!({
                    "surface": "srx-pty",
                    "cycles": cycles,
                    "ops": ops,
                    "passed": true,
                });
                if writeln!(out, "{payload}").is_err() || out.flush().is_err() {
                    eprintln!("ERROR: write soak reply failed.");
                    return ExitCode::FAILURE;
                }
            }
            Err(err) => {
                eprintln!("ERROR: {err}");
                return ExitCode::FAILURE;
            }
        }
    }
}

fn run_soak_cycles(cycles: u32) -> Result<u64, String> {
    if cycles == 0 || cycles > MAX_SOAK_CYCLES {
        return Err(format!("--soak-cycles must be in 1..={MAX_SOAK_CYCLES}"));
    }
    let v10 = ProtoVersion { major: 1, minor: 0 };
    let mut total_ops = 0u64;
    for cycle in 0..cycles {
        let tag = (cycle & 0xFF) as u8;
        let secret = ReconnectSecret::from_bytes([0x42u8 ^ tag; 32]);
        let group_id = WorkspaceGroupId([tag.wrapping_add(1); 16]);
        let mut sid = [tag.wrapping_add(2); 16];
        if sid == [0u8; 16] {
            sid[0] = 1;
        }
        let session_id = SessionId(sid);
        let mut state = PtyGroupState::new(group_id, "soak.sock", secret);

        let attach_env = RpcEnvelope {
            proto_version: v10,
            kind: CMD_ATTACH,
            body_bytes: postcard::to_allocvec(&AttachSessionRequest {
                session_id,
                cols: 80,
                rows: 24,
            })
            .map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        let snap_bytes = state
            .dispatch_envelope(&attach_env)
            .map_err(|e| format!("soak attach cycle {cycle}: {e}"))?;
        let snap: VtSnapshot = postcard::from_bytes(&snap_bytes).map_err(|e| e.to_string())?;
        total_ops += 1;

        let list_env = RpcEnvelope {
            proto_version: v10,
            kind: CMD_LIST_MANIFESTS,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        let manifests_bytes = state
            .dispatch_envelope(&list_env)
            .map_err(|e| format!("soak list cycle {cycle}: {e}"))?;
        let manifests: Vec<srx_proto::SessionManifest> =
            postcard::from_bytes(&manifests_bytes).map_err(|e| e.to_string())?;
        if manifests.len() != 1 {
            return Err(format!(
                "soak cycle {cycle}: expected 1 manifest, got {}",
                manifests.len()
            ));
        }
        total_ops += 1;

        let write_env = RpcEnvelope {
            proto_version: v10,
            kind: CMD_FENCED_WRITE,
            body_bytes: postcard::to_allocvec(&FencedWriteRequest {
                session_id,
                expected_fg_pgid: 0,
                expected_seq_id: snap.seq_id,
                idempotency_key: IdempotencyKey(
                    cycle
                        .to_le_bytes()
                        .repeat(4)
                        .try_into()
                        .unwrap_or([tag; 16]),
                ),
                payload: b"soak\r\n".to_vec(),
            })
            .map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        let write_bytes = state
            .dispatch_envelope(&write_env)
            .map_err(|e| format!("soak write cycle {cycle}: {e}"))?;
        let outcome: FencedWriteOutcome =
            serde_json::from_slice(&write_bytes).map_err(|e| e.to_string())?;
        if outcome != (FencedWriteOutcome::Written { bytes: 6 }) {
            return Err(format!(
                "soak cycle {cycle}: unexpected write outcome {outcome:?}"
            ));
        }
        total_ops += 1;

        let resize_env = RpcEnvelope {
            proto_version: v10,
            kind: CMD_RESIZE,
            body_bytes: postcard::to_allocvec(&ResizeSessionRequest {
                session_id,
                size: GridSize {
                    cols: 100 + u16::try_from(cycle % 20).unwrap_or(0),
                    rows: 30,
                    ..GridSize::default()
                },
            })
            .map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        let _ = state
            .dispatch_envelope(&resize_env)
            .map_err(|e| format!("soak resize cycle {cycle}: {e}"))?;
        total_ops += 1;

        let mut parser = BoundedOscParser::new([tag; 16], [0x42u8; 32]);
        let _ = parser.scan_stream(
            b"\x1b]7;file:///tmp\x07\x1b]8;;https://example.invalid\x07ok\x1b]8;;\x07",
            SeqId(u64::from(cycle) + 1),
            ByteOffset(0),
        );
        if !matches!(
            validate_osc8_link("javascript:alert(1)", "click"),
            Osc8Verdict::Blocked(_)
        ) {
            return Err("soak OSC 8 guard failed".to_owned());
        }
        total_ops += 1;

        let kill_env = RpcEnvelope {
            proto_version: v10,
            kind: CMD_KILL_GROUP,
            body_bytes: Vec::new(),
            ext_bytes: Vec::new(),
        };
        let kill_bytes = state
            .dispatch_envelope(&kill_env)
            .map_err(|e| format!("soak kill cycle {cycle}: {e}"))?;
        let killed: KillGroupResponse =
            postcard::from_bytes(&kill_bytes).map_err(|e| e.to_string())?;
        if killed.terminated_sessions != 1 || !state.is_shutdown_requested() {
            return Err(format!(
                "soak cycle {cycle}: kill_group did not reclaim session"
            ));
        }
        total_ops += 1;
    }
    Ok(total_ops)
}

const MAX_RESUME_LINE_BYTES: usize = 16 * 1024;

fn is_valid_resume_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_valid_group_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

fn run_resume(resume_id: &str, group_id: &str) -> Result<(), String> {
    use sha2::{Digest, Sha256};
    use std::io::{BufRead, Write};

    let seed_digest = Sha256::digest(format!("srx-pty-resume-v1:{resume_id}").as_bytes());
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&seed_digest);
    let mut group_bytes = [0u8; 16];
    group_bytes.copy_from_slice(&seed_bytes[..16]);
    let mut session_bytes = [0u8; 16];
    session_bytes.copy_from_slice(&seed_bytes[16..32]);
    let secret = ReconnectSecret::from_bytes(seed_bytes);
    let group_handle = WorkspaceGroupId(group_bytes);
    let session_id = SessionId(session_bytes);
    let mut state = PtyGroupState::new(group_handle, "resume.sock", secret);
    let v10 = ProtoVersion { major: 1, minor: 0 };

    let attach_env = RpcEnvelope {
        proto_version: v10,
        kind: CMD_ATTACH,
        body_bytes: postcard::to_allocvec(&AttachSessionRequest {
            session_id,
            cols: 100,
            rows: 30,
        })
        .map_err(|e| e.to_string())?,
        ext_bytes: Vec::new(),
    };
    let snap_bytes = state
        .dispatch_envelope(&attach_env)
        .map_err(|e| format!("resume CMD_ATTACH failed: {e}"))?;
    let mut snap: VtSnapshot = postcard::from_bytes(&snap_bytes).map_err(|e| e.to_string())?;

    let banner = serde_json::json!({
        "status": "resumed",
        "resume_id": resume_id,
        "group_id": group_id,
    });
    let mut stdout = std::io::stdout().lock();
    writeln!(stdout, "{banner}").map_err(|e| e.to_string())?;
    stdout.flush().map_err(|e| e.to_string())?;

    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut line = String::new();
    let mut counter: u8 = 1;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if line.len() > MAX_RESUME_LINE_BYTES {
            line.truncate(MAX_RESUME_LINE_BYTES);
            while !line.is_char_boundary(line.len()) {
                line.pop();
            }
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if matches!(trimmed, "/detach" | "/quit") {
            let done = serde_json::json!({
                "status": "detached",
                "resume_id": resume_id,
            });
            writeln!(stdout, "{done}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
            break;
        }
        let mut idem_bytes = [0u8; 16];
        idem_bytes[0] = counter;
        counter = counter.wrapping_add(1).max(1);
        let write_env = RpcEnvelope {
            proto_version: v10,
            kind: CMD_FENCED_WRITE,
            body_bytes: postcard::to_allocvec(&FencedWriteRequest {
                session_id,
                expected_fg_pgid: 0,
                expected_seq_id: snap.seq_id,
                idempotency_key: IdempotencyKey(idem_bytes),
                payload: format!("{trimmed}\n").into_bytes(),
            })
            .map_err(|e| e.to_string())?,
            ext_bytes: Vec::new(),
        };
        let write_bytes = state
            .dispatch_envelope(&write_env)
            .map_err(|e| format!("resume CMD_FENCED_WRITE failed: {e}"))?;
        let outcome: FencedWriteOutcome =
            serde_json::from_slice(&write_bytes).map_err(|e| e.to_string())?;
        if matches!(outcome, FencedWriteOutcome::Written { .. }) {
            let re_snap_bytes = state
                .dispatch_envelope(&attach_env)
                .map_err(|e| format!("resume snapshot refresh failed: {e}"))?;
            snap = postcard::from_bytes(&re_snap_bytes).map_err(|e| e.to_string())?;
        }
        let clean = sanitize_err_token(trimmed);
        writeln!(stdout, "srx-pty[resume:{resume_id}]: {clean}").map_err(|e| e.to_string())?;
        stdout.flush().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliAction<'a> {
    Help,
    Version,
    SelfTest,
    ShellInit(ShellKind),
    SoakCycles(u32),
    SoakServe,
    Resume {
        session_id: &'a str,
        group_id: &'a str,
    },
    Serve {
        group_id: &'a str,
    },
}

fn parse_cli_args<'a>(arg_refs: &[&'a str]) -> Result<CliAction<'a>, String> {
    match arg_refs {
        ["--help"] | ["-h"] => Ok(CliAction::Help),
        ["--version"] | ["-V"] => Ok(CliAction::Version),
        ["--self-test"] => Ok(CliAction::SelfTest),
        ["--shell-init", name] => {
            let Some(shell) = ShellKind::parse(name) else {
                return Err(format!("unsupported shell '{}'.", sanitize_err_token(name)));
            };
            Ok(CliAction::ShellInit(shell))
        }
        ["--soak-serve"] => Ok(CliAction::SoakServe),
        ["--soak-cycles", raw] => {
            let Ok(cycles) = raw.parse::<u32>() else {
                return Err(format!(
                    "invalid --soak-cycles value '{}'.",
                    sanitize_err_token(raw)
                ));
            };
            if cycles == 0 || cycles > MAX_SOAK_CYCLES {
                return Err(format!("--soak-cycles must be in 1..={MAX_SOAK_CYCLES}"));
            }
            Ok(CliAction::SoakCycles(cycles))
        }
        ["--resume", id] => {
            if !is_valid_resume_id(id) {
                return Err(
                    "--resume id must be 1..=128 ASCII [A-Za-z0-9._:-] without a leading '-'."
                        .to_owned(),
                );
            }
            Ok(CliAction::Resume {
                session_id: id,
                group_id: "0000000000000000",
            })
        }
        ["--resume", id, "--group-id", group_id] => {
            if !is_valid_resume_id(id) {
                return Err(
                    "--resume id must be 1..=128 ASCII [A-Za-z0-9._:-] without a leading '-'."
                        .to_owned(),
                );
            }
            if !is_valid_group_id(group_id) {
                return Err("--group-id must be 1..=64 ASCII hex digits.".to_owned());
            }
            Ok(CliAction::Resume {
                session_id: id,
                group_id,
            })
        }
        [] => Ok(CliAction::Serve {
            group_id: "0000000000000000",
        }),
        ["--group-id", id] => {
            if !is_valid_group_id(id) {
                return Err("--group-id must be 1..=64 ASCII hex digits.".to_owned());
            }
            Ok(CliAction::Serve { group_id: id })
        }
        _ => Err("invalid arguments. Run `srx-pty --help` for usage.".to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let group_id = match parse_cli_args(&arg_refs) {
        Ok(CliAction::Help) => {
            print_help();
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::Version) => {
            println!("srx-pty {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::SelfTest) => {
            return match run_self_test() {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliAction::ShellInit(shell)) => {
            print!("{}", generate_shell_init(shell));
            return ExitCode::SUCCESS;
        }
        Ok(CliAction::SoakServe) => return run_soak_serve(),
        Ok(CliAction::SoakCycles(cycles)) => {
            return match run_soak_cycles(cycles) {
                Ok(ops) => {
                    let payload = serde_json::json!({
                        "surface": "srx-pty",
                        "cycles": cycles,
                        "ops": ops,
                        "passed": true,
                    });
                    println!("{payload}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliAction::Resume {
            session_id,
            group_id,
        }) => {
            return match run_resume(session_id, group_id) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("ERROR: {err}");
                    ExitCode::FAILURE
                }
            };
        }
        Ok(CliAction::Serve { group_id }) => group_id,
        Err(err) => {
            eprintln!("ERROR: {err}");
            return ExitCode::FAILURE;
        }
    };
    #[cfg(unix)]
    match srx_pty_sys::format_socket_path(group_id) {
        Ok(sock) => {
            let payload = serde_json::json!({
                "status": "ready",
                "group_id": group_id,
                "socket": sock.display().to_string(),
            });
            println!("{payload}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
    #[cfg(windows)]
    match srx_pty_sys::format_socket_path(group_id) {
        Ok(sock) => {
            let payload = serde_json::json!({
                "status": "ready",
                "group_id": group_id,
                "pipe": sock.display().to_string(),
            });
            println!("{payload}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CliAction, MAX_SOAK_CYCLES, parse_cli_args, sanitize_err_token};
    use srx_pty::ShellKind;

    #[test]
    fn parses_supported_cli_modes() {
        assert_eq!(parse_cli_args(&["--help"]), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&["-h"]), Ok(CliAction::Help));
        assert_eq!(parse_cli_args(&["--version"]), Ok(CliAction::Version));
        assert_eq!(parse_cli_args(&["-V"]), Ok(CliAction::Version));
        assert_eq!(parse_cli_args(&["--self-test"]), Ok(CliAction::SelfTest));
        assert_eq!(
            parse_cli_args(&["--shell-init", "zsh"]),
            Ok(CliAction::ShellInit(ShellKind::Zsh))
        );
        assert_eq!(
            parse_cli_args(&["--soak-cycles", "10"]),
            Ok(CliAction::SoakCycles(10))
        );
        assert_eq!(parse_cli_args(&["--soak-serve"]), Ok(CliAction::SoakServe));
        assert_eq!(
            parse_cli_args(&[]),
            Ok(CliAction::Serve {
                group_id: "0000000000000000"
            })
        );
        assert_eq!(
            parse_cli_args(&["--group-id", "deadBEEF01"]),
            Ok(CliAction::Serve {
                group_id: "deadBEEF01"
            })
        );
        assert_eq!(
            parse_cli_args(&["--resume", "prov-sess-42"]),
            Ok(CliAction::Resume {
                session_id: "prov-sess-42",
                group_id: "0000000000000000"
            })
        );
        assert_eq!(
            parse_cli_args(&["--resume", "prov_1:a.b", "--group-id", "cafe01"]),
            Ok(CliAction::Resume {
                session_id: "prov_1:a.b",
                group_id: "cafe01"
            })
        );
        assert!(parse_cli_args(&["--resume", ""]).is_err());
        assert!(parse_cli_args(&["--resume", "-bad"]).is_err());
        assert!(parse_cli_args(&["--resume", "bad/slash"]).is_err());
    }

    #[test]
    fn rejects_invalid_group_id_soak_cycles_and_trailing_args() {
        assert!(parse_cli_args(&["--help", "extra"]).is_err());
        assert!(parse_cli_args(&["--group-id", ""]).is_err());
        assert!(parse_cli_args(&["--group-id", "zzzz"]).is_err());
        let too_long = "a".repeat(65);
        assert!(parse_cli_args(&["--group-id", too_long.as_str()]).is_err());
        assert!(parse_cli_args(&["--soak-cycles", "0"]).is_err());
        assert!(parse_cli_args(&["--soak-serve", "1"]).is_err());
        let over_max = (MAX_SOAK_CYCLES + 1).to_string();
        assert!(parse_cli_args(&["--soak-cycles", over_max.as_str()]).is_err());
    }

    #[test]
    fn sanitize_err_token_strips_hangul_filler_control_and_bidi() {
        assert_eq!(
            sanitize_err_token("\x1b[31m\u{202E}sh\u{3164}\u{200B}"),
            "[31msh"
        );
    }
}
