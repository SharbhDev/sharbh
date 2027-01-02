//! LAN TLS daily-loop collectors for browser, phone, and tablet receipts.

use crate::{client_config, host_server_name, load_host_tls};
use srx_mobile::{EditorFrameRequest, EditorFrameResponse, MobileRequest, MobileResponse};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Runs the LAN browser daily loop through pinned TLS and writes hop receipts.
pub fn collect_lan_web(peer: &str, state_dir: &Path, rel_path: &str) -> Result<(), String> {
    let started = Instant::now();
    let trace_id = local_trace_id();
    let paired = tls_http(peer, state_dir, "POST", "/pair/local", "")?;
    if paired.0 != 200 {
        write_hop(state_dir, "web-lan", "open", &trace_id, started, "fail")?;
        return Err("LAN pair failed.".to_owned());
    }
    let token = extract_attr(&paired.1, "name=\"session_token\" value=\"")
        .ok_or_else(|| "LAN pair page has no session token.".to_owned())?;
    let browse = format!(
        "session_token={}&dir=src&file={}",
        url_encode(&token),
        url_encode(rel_path)
    );
    let opened = tls_http(peer, state_dir, "POST", "/workspace/browse", &browse)?;
    if opened.0 != 200 || !opened.1.contains("host_rev") {
        write_hop(state_dir, "web-lan", "open", &trace_id, started, "fail")?;
        return Err("LAN open failed.".to_owned());
    }
    write_hop(state_dir, "web-lan", "open", &trace_id, started, "pass")?;
    let mut host_rev = extract_attr(&opened.1, "name=\"host_rev\" value=\"")
        .ok_or_else(|| "LAN open page has no host_rev.".to_owned())?;
    let edited = "pub fn lan_workday() {}\n// workday receipt edit\n";
    let save_body = format!(
        "session_token={}&dir=src&path={}&host_rev={}&text={}",
        url_encode(&token),
        url_encode(rel_path),
        url_encode(&host_rev),
        url_encode(edited)
    );
    let saved = tls_http(
        peer,
        state_dir,
        "POST",
        "/workspace/editor/save",
        &save_body,
    )?;
    if saved.0 != 200 || !saved.1.contains("save ok") {
        write_hop(state_dir, "web-lan", "save", &trace_id, started, "fail")?;
        return Err(format!("LAN save failed: {}", clip_body(&saved.1)));
    }
    write_hop(state_dir, "web-lan", "edit", &trace_id, started, "pass")?;
    write_hop(state_dir, "web-lan", "save", &trace_id, started, "pass")?;
    host_rev = extract_attr(&saved.1, "name=\"host_rev\" value=\"")
        .ok_or_else(|| "LAN save page has no host_rev.".to_owned())?;
    let review_body = format!(
        "session_token={}&dir=src&path={}&host_rev={}",
        url_encode(&token),
        url_encode(rel_path),
        url_encode(&host_rev)
    );
    let reviewed = tls_http(
        peer,
        state_dir,
        "POST",
        "/workspace/editor/review",
        &review_body,
    )?;
    if reviewed.0 != 200 || !reviewed.1.contains("review ok") {
        write_hop(state_dir, "web-lan", "review", &trace_id, started, "fail")?;
        return Err(format!("LAN review failed: {}", clip_body(&reviewed.1)));
    }
    write_hop(state_dir, "web-lan", "review", &trace_id, started, "pass")?;
    host_rev = extract_attr(&reviewed.1, "name=\"host_rev\" value=\"")
        .ok_or_else(|| "LAN review page has no host_rev.".to_owned())?;
    let undo_body = format!(
        "session_token={}&dir=src&path={}&host_rev={}",
        url_encode(&token),
        url_encode(rel_path),
        url_encode(&host_rev)
    );
    let undone = tls_http(
        peer,
        state_dir,
        "POST",
        "/workspace/editor/undo",
        &undo_body,
    )?;
    if undone.0 != 200 || !undone.1.contains("undo ok") {
        write_hop(state_dir, "web-lan", "undo", &trace_id, started, "fail")?;
        return Err(format!("LAN undo failed: {}", clip_body(&undone.1)));
    }
    write_hop(state_dir, "web-lan", "undo", &trace_id, started, "pass")?;
    host_rev = extract_attr(&undone.1, "name=\"host_rev\" value=\"")
        .ok_or_else(|| "LAN undo page has no host_rev.".to_owned())?;
    let save_again = format!(
        "session_token={}&dir=src&path={}&host_rev={}&text={}",
        url_encode(&token),
        url_encode(rel_path),
        url_encode(&host_rev),
        url_encode(edited)
    );
    let saved_again = tls_http(
        peer,
        state_dir,
        "POST",
        "/workspace/editor/save",
        &save_again,
    )?;
    if saved_again.0 != 200 || !saved_again.1.contains("save ok") {
        write_hop(state_dir, "web-lan", "commit", &trace_id, started, "fail")?;
        return Err(format!(
            "LAN save before commit failed: {}",
            clip_body(&saved_again.1)
        ));
    }
    host_rev = extract_attr(&saved_again.1, "name=\"host_rev\" value=\"")
        .ok_or_else(|| "LAN save page has no host_rev.".to_owned())?;
    let commit_body = format!(
        "session_token={}&dir=src&path={}&host_rev={}&message={}",
        url_encode(&token),
        url_encode(rel_path),
        url_encode(&host_rev),
        url_encode("workday lan receipt")
    );
    let committed = tls_http(
        peer,
        state_dir,
        "POST",
        "/workspace/editor/commit",
        &commit_body,
    )?;
    if committed.0 != 200 || !committed.1.contains("commit ok") {
        write_hop(state_dir, "web-lan", "commit", &trace_id, started, "fail")?;
        return Err(format!("LAN commit failed: {}", clip_body(&committed.1)));
    }
    write_hop(state_dir, "web-lan", "commit", &trace_id, started, "pass")?;
    Ok(())
}

/// Runs a host-backed phone or tablet daily loop through pinned TLS frames.
pub fn collect_mobile(
    peer: &str,
    state_dir: &Path,
    surface: &str,
    rel_path: &str,
    original: &str,
) -> Result<(), String> {
    let started = Instant::now();
    let trace_id = local_trace_id();
    let opened = send_frame(
        peer,
        state_dir,
        EditorFrameRequest::Open {
            path: rel_path.to_owned(),
        },
    )?;
    let (doc_id, base_rev) = ack_rev(opened).inspect_err(|_e| {
        let _ = write_hop(state_dir, surface, "open", &trace_id, started, "fail");
    })?;
    write_hop(state_dir, surface, "open", &trace_id, started, "pass")?;
    let edited = format!("{original}// workday receipt edit\n");
    let applied = send_frame(
        peer,
        state_dir,
        EditorFrameRequest::ApplyOp {
            doc_id,
            base_rev,
            op_bytes: edited.as_bytes().to_vec(),
        },
    )?;
    ack_rev(applied)?;
    write_hop(state_dir, surface, "edit", &trace_id, started, "pass")?;
    Err("Phone review, undo, and commit wait for host revision frames.".to_owned())
}

fn send_frame(
    peer: &str,
    state_dir: &Path,
    frame: EditorFrameRequest,
) -> Result<EditorFrameResponse, String> {
    let payload = postcard::to_allocvec(&MobileRequest::EditorFrame { frame })
        .map_err(|e| format!("encode phone frame: {e}"))?;
    let raw = tls_exchange(peer, state_dir, &payload)?;
    match postcard::from_bytes::<MobileResponse>(&raw) {
        Ok(MobileResponse::EditorFrameReply { response, .. }) => Ok(response),
        Ok(_) => Err("unexpected mobile response".to_owned()),
        Err(e) => Err(format!("decode phone reply: {e}")),
    }
}

fn ack_rev(resp: EditorFrameResponse) -> Result<(String, u64), String> {
    match resp {
        EditorFrameResponse::Ack { doc_id, rev } => Ok((doc_id, rev)),
        EditorFrameResponse::Error { message, .. } => Err(message),
    }
}

fn tls_http(
    peer: &str,
    state_dir: &Path,
    method: &str,
    path: &str,
    body: &str,
) -> Result<(u16, String), String> {
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: {peer}\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {peer}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let raw = tls_exchange(peer, state_dir, req.as_bytes())?;
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("").to_owned();
    Ok((status, body))
}

fn tls_exchange(peer: &str, state_dir: &Path, payload: &[u8]) -> Result<Vec<u8>, String> {
    let material = load_host_tls(state_dir)?;
    let cfg = client_config(material.cert_sha256)?;
    let name = host_server_name()?;
    let tcp = TcpStream::connect(peer).map_err(|e| format!("connect {peer}: {e}"))?;
    let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| format!("TLS client: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(payload)
        .map_err(|e| format!("TLS write: {e}"))?;
    tls.flush().map_err(|e| format!("TLS flush: {e}"))?;
    let mut raw = Vec::new();
    match tls.read_to_end(&mut raw) {
        Ok(_) => Ok(raw),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => Ok(raw),
        Err(e) => Err(format!("TLS read: {e}")),
    }
}

fn extract_attr(html: &str, marker: &str) -> Option<String> {
    let start = html.find(marker)? + marker.len();
    let end = html[start..].find('"')? + start;
    Some(html[start..end].to_owned())
}

fn url_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn clip_body(body: &str) -> String {
    body.chars().take(240).collect()
}

fn local_trace_id() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{nanos:032x}")
}

fn write_hop(
    state_dir: &Path,
    surface: &str,
    hop: &str,
    trace_id: &str,
    started: Instant,
    result: &str,
) -> Result<(), String> {
    let dir = state_dir.join("receipts");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let path = dir.join(format!("{surface}-{stamp}-{hop}.yaml"));
    let body = format!(
        "surface: {surface}\nos: {}\nhop: {hop}\nclass: live\ntrace_id: {trace_id}\nelapsed_ms: {}\nresult: {result}\n",
        std::env::consts::OS,
        started.elapsed().as_millis()
    );
    crate::tls::write_private(&path, body.as_bytes())
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))
}
