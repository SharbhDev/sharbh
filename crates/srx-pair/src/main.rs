#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! `srx-pair` TLS front entry.

use srx_pair::collect::{collect_lan_web, collect_mobile};
use srx_pair::phone::handle_phone_bytes;
use srx_pair::{
    LAN_BIND, LAN_OPT_IN_REQUIRED, ensure_host_tls, forward_http_to_web, looks_like_http,
    server_config,
};
use std::env;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

const MAX_COLLECT_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("srx-pair: {msg}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let mut lan = false;
    let mut init_only = false;
    let mut bind = LAN_BIND.to_owned();
    let mut state_dir = None;
    let mut collect_web = false;
    let mut collect_phone = false;
    let mut collect_tablet = false;
    let mut peer = None;
    let mut rel_path = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--help" | "-h" => {
                println!("srx-pair binds LAN TLS on 0.0.0.0:7443 only after srx pair lan.");
                println!("LAN browser HTTP forwards to loopback srx-web.");
                println!("Phone frames forward to local srxd.");
                return Ok(());
            }
            "--version" | "-V" => {
                println!("srx-pair {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--lan" => lan = true,
            "--init" => init_only = true,
            "--bind" => {
                bind = args
                    .next()
                    .ok_or_else(|| "missing value for --bind".to_owned())?;
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(
                    args.next()
                        .ok_or_else(|| "missing value for --state-dir".to_owned())?,
                ));
            }
            "--collect-web" => collect_web = true,
            "--collect-phone" => collect_phone = true,
            "--collect-tablet" => collect_tablet = true,
            "--peer" => {
                peer = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --peer".to_owned())?,
                );
            }
            "--path" => {
                rel_path = Some(
                    args.next()
                        .ok_or_else(|| "missing value for --path".to_owned())?,
                );
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if !lan {
        return Err(LAN_OPT_IN_REQUIRED.to_owned());
    }
    let state_dir = state_dir.ok_or_else(|| "srx-pair requires --state-dir".to_owned())?;
    let material = ensure_host_tls(&state_dir)?;
    if init_only {
        println!(
            "srx-pair host cert ready fingerprint={}",
            hex32(&material.cert_sha256)
        );
        return Ok(());
    }
    if collect_web || collect_phone || collect_tablet {
        let peer = peer.ok_or_else(|| "collect requires --peer".to_owned())?;
        let rel = rel_path.unwrap_or_else(|| "src/lan.rs".to_owned());
        if collect_web {
            return collect_lan_web(&peer, &state_dir, &rel);
        }
        let original =
            srx_pair::tls::read_regular_utf8_capped(Path::new(&rel), MAX_COLLECT_SOURCE_BYTES)
                .or_else(|_| {
                    std::env::current_dir()
                        .map(|cwd| cwd.join(&rel))
                        .map_err(|e| e.to_string())
                        .and_then(|p| {
                            srx_pair::tls::read_regular_utf8_capped(&p, MAX_COLLECT_SOURCE_BYTES)
                        })
                })
                .map_err(|e| format!("Cannot read {rel}: {e}"))?;
        let surface = if collect_tablet { "tablet" } else { "phone" };
        return collect_mobile(&peer, &state_dir, surface, &rel, &original);
    }
    let cfg = server_config(&material)?;
    serve(&bind, cfg, state_dir)
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn serve(bind: &str, cfg: Arc<rustls::ServerConfig>, state_dir: PathBuf) -> Result<(), String> {
    let listener = TcpListener::bind(bind).map_err(|e| format!("bind {bind}: {e}"))?;
    let actual = listener
        .local_addr()
        .map_err(|e| format!("listen addr: {e}"))?;
    println!("srx-pair listening on {actual}");
    for incoming in listener.incoming() {
        let mut tcp = incoming.map_err(|e| format!("accept: {e}"))?;
        let cfg = Arc::clone(&cfg);
        let state_dir = state_dir.clone();
        std::thread::spawn(move || {
            if let Err(err) = handle_client(&mut tcp, cfg, &state_dir) {
                eprintln!("srx-pair: {err}");
            }
        });
    }
    Ok(())
}

fn handle_client(
    tcp: &mut std::net::TcpStream,
    cfg: Arc<rustls::ServerConfig>,
    state_dir: &std::path::Path,
) -> Result<(), String> {
    let conn = rustls::ServerConnection::new(cfg).map_err(|e| format!("TLS accept: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let mut buf = vec![0u8; 1024 * 1024];
    let n = tls.read(&mut buf).map_err(|e| format!("TLS read: {e}"))?;
    if n == 0 {
        return Ok(());
    }
    let req = &buf[..n];
    let resp = if looks_like_http(req) {
        forward_http_to_web(req)?
    } else {
        handle_phone_bytes(state_dir, req)?
    };
    tls.write_all(&resp)
        .map_err(|e| format!("TLS write: {e}"))?;
    tls.flush().map_err(|e| format!("TLS flush: {e}"))?;
    tls.conn.send_close_notify();
    tls.flush().map_err(|e| format!("TLS flush: {e}"))?;
    Ok(())
}
