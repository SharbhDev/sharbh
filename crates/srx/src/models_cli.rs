//! `srx models pull` locates a local engine or GGUF and records a loopback endpoint.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Loopback ports probed in order for a local AI engine. Every port uses the same checks.
const PROBE_PORTS: &[u16] = &[11434, 8080, 1234, 8000];

/// Connect timeout per probe request. A closed port refuses at once, so the total stays small.
const PROBE_CONNECT_TIMEOUT_MS: u64 = 150;
/// Total deadline for all probe requests to one port, so a slow drip cannot hold the command.
const PROBE_PORT_BUDGET_MS: u64 = 2_000;
/// Maximum bytes read from one probe response (headers plus body).
const MAX_PROBE_RAW_BYTES: usize = 256 * 1024;

const ENDPOINT_FILE: &str = "llm-endpoint.toml";

fn default_state_dir(opt: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = opt {
        return dir;
    }
    crate::default_state_dir()
}

fn weights_dir() -> PathBuf {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("srx/weights");
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join("Library/Application Support/srx/weights");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".local/share/srx/weights");
    }
    std::env::temp_dir().join("srx-weights")
}

fn port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok()
}

/// Performs a bounded HTTP/1.0 `GET` on `127.0.0.1:port` and returns `(status, body)`.
///
/// Connects with a short timeout, then reads until `deadline`. One `deadline` covers every probe
/// request to a port, so a slow-drip service cannot hold the command. Requests `HTTP/1.0` with
/// `Connection: close`, so the body runs to end of stream and no chunked decode is needed.
fn probe_http_get(port: u16, path: &str, deadline: Instant) -> Option<(u16, Vec<u8>)> {
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let connect_to = (deadline - now).min(Duration::from_millis(PROBE_CONNECT_TIMEOUT_MS));
    let mut stream = TcpStream::connect_timeout(&addr, connect_to).ok()?;
    let now = Instant::now();
    if now >= deadline {
        return None;
    }
    stream.set_write_timeout(Some(deadline - now)).ok()?;
    let req = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).ok()?;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if stream.set_read_timeout(Some(deadline - now)).is_err() {
            break;
        }
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_PROBE_RAW_BYTES.saturating_sub(raw.len());
                if remaining == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n.min(remaining)]);
            }
            Err(_) => break,
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(raw.get(..split)?).ok()?;
    let status_line = head.split("\r\n").next()?;
    let rest = status_line
        .strip_prefix("HTTP/1.0 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.1 "))?;
    let code: u16 = rest.split(' ').next()?.parse().ok()?;
    let body = raw.get(split + 4..).unwrap_or(&[]).to_vec();
    Some((code, body))
}

/// Outcome of fingerprinting one loopback port.
enum PortOutcome {
    /// A real local AI engine answered a metadata endpoint.
    Engine,
    /// Ollama answered but has no local model, so it cannot serve yet.
    OllamaNoModel,
    /// No local AI engine on this port.
    NotEngine,
}

/// Fingerprints `127.0.0.1:port` as a real local AI engine, with one set of checks for every port.
///
/// A bare TCP connect accepted any open port before, which let a web page or a non-AI service
/// (Jenkins, Spring Boot, a reverse proxy) record a false endpoint. The checks below accept only a
/// reply whose JSON shape matches a real engine. The order is `GET /api/tags`, then `GET /v1/models`,
/// then the loading case on `GET /health`. The metadata endpoints follow `design/inference.md`.
fn fingerprint_loopback(port: u16) -> PortOutcome {
    let deadline = Instant::now() + Duration::from_millis(PROBE_PORT_BUDGET_MS);

    // 1. Ollama `/api/tags`. A `200` with a `models` array decides this port.
    if let Some((200, body)) = probe_http_get(port, "/api/tags", deadline)
        && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
        && let Some(models) = val.get("models").and_then(|m| m.as_array())
    {
        // Skip remote and cloud-only tags; a local model must remain.
        let has_local = models.iter().any(|m| {
            if m.get("remote_host").is_some_and(|v| !v.is_null()) {
                return false;
            }
            m.get("name")
                .and_then(|v| v.as_str())
                .is_some_and(|n| !n.ends_with(":cloud") && !n.ends_with(":latest-cloud"))
        });
        return if has_local {
            PortOutcome::Engine
        } else {
            PortOutcome::OllamaNoModel
        };
    }

    // 2. OpenAI-style `/v1/models`. Accept a `200` with a `data` array, or a `401`/`403` whose JSON
    //    object carries an `error` or `detail` key (the engine runs but needs an API key). vLLM,
    //    llama-server, and LM Studio send such a body.
    if let Some((status, body)) = probe_http_get(port, "/v1/models", deadline) {
        if status == 200
            && serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .is_some_and(|v| v.get("data").is_some_and(|d| d.is_array()))
        {
            return PortOutcome::Engine;
        }
        if (status == 401 || status == 403)
            && serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .is_some_and(|v| {
                    v.is_object() && (v.get("error").is_some() || v.get("detail").is_some())
                })
        {
            return PortOutcome::Engine;
        }
    }

    // 3. Loading llama-server: `GET /health` returns `503` with an `error` object, such as
    //    `{"error":{"code":503,"message":"Loading model","type":"unavailable_error"}}`.
    //    See `GET /health` in llama.cpp `tools/server/README.md`.
    if let Some((503, body)) = probe_http_get(port, "/health", deadline)
        && serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .is_some_and(|v| v.get("error").is_some_and(|e| e.is_object()))
    {
        return PortOutcome::Engine;
    }

    PortOutcome::NotEngine
}

/// Result of scanning the loopback ports for a local AI engine.
struct LoopbackProbe {
    /// The first port that fingerprints as a real engine, if any.
    engine_port: Option<u16>,
    /// `true` when a scanned port was an Ollama with no local model.
    ollama_without_model: bool,
}

/// Scans `ports` in order for a real local AI engine.
///
/// A non-AI service on an earlier port does not hide an engine on a later port. Records whether a
/// scanned port was an Ollama with no local model, so the caller can give a precise next step.
fn probe_loopback(ports: &[u16]) -> LoopbackProbe {
    let mut ollama_without_model = false;
    for &port in ports {
        match fingerprint_loopback(port) {
            PortOutcome::Engine => {
                return LoopbackProbe {
                    engine_port: Some(port),
                    ollama_without_model,
                };
            }
            PortOutcome::OllamaNoModel => ollama_without_model = true,
            PortOutcome::NotEngine => {}
        }
    }
    LoopbackProbe {
        engine_port: None,
        ollama_without_model,
    }
}

fn write_endpoint(state_dir: &Path, port: u16) -> Result<PathBuf, String> {
    fs::create_dir_all(state_dir).map_err(|e| format!("create state dir: {e}"))?;
    let path = state_dir.join(ENDPOINT_FILE);
    let body = format!("host = \"127.0.0.1\"\nport = {port}\nprotocol = \"openai\"\n");
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&path)
        .map_err(|e| format!("write llm-endpoint.toml: {e}"))?;
    file.write_all(body.as_bytes())
        .map_err(|e| format!("write llm-endpoint.toml: {e}"))?;
    Ok(path)
}

fn find_gguf(from: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = from {
        let meta = fs::symlink_metadata(path).ok()?;
        if meta.file_type().is_file() && !meta.file_type().is_symlink() {
            return Some(path.to_path_buf());
        }
        return None;
    }
    let root = weights_dir();
    let entries = fs::read_dir(&root).ok()?;
    for entry in entries.flatten() {
        let candidate = entry.path().join("model.gguf");
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && meta.file_type().is_file()
            && !meta.file_type().is_symlink()
        {
            return Some(candidate);
        }
    }
    None
}

fn llama_server_bin() -> Option<PathBuf> {
    if let Some(bin) = srx_sys::resolve_helper_bin("llama-server") {
        return Some(bin);
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join("llama-server");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn free_loopback_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("bind loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("read loopback port: {e}"))?
        .port();
    drop(listener);
    if port == 0 {
        return Err("loopback port is zero".to_owned());
    }
    Ok(port)
}

fn spawn_llama_server(bin: &Path, gguf: &Path, port: u16) -> Result<(), String> {
    Command::new(bin)
        .args([
            "--host",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "-m",
            &gguf.to_string_lossy(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn llama-server: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if port_open(port) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("llama-server did not open the loopback port".to_owned())
}

/// Pulls or discovers a local model and writes `llm-endpoint.toml`.
pub fn run_models_pull(
    from: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    json: bool,
) -> Result<(), String> {
    let probe = probe_loopback(PROBE_PORTS);
    if crate::init::is_airgap_env() && from.is_none() && probe.engine_port.is_none() {
        if probe.ollama_without_model {
            return Err(
                "Ollama is running but has no local model, and SRX_AIRGAP=1 forbids a network download. Run `ollama pull <model>` when online, or pass --from <model.gguf>."
                    .to_owned(),
            );
        }
        return Err(
            "SRX_AIRGAP=1 forbids a network model download. Pass --from <model.gguf> or start a loopback engine."
                .to_owned(),
        );
    }
    let state = default_state_dir(state_dir);
    if let Some(port) = probe.engine_port {
        let path = write_endpoint(&state, port)?;
        if json {
            println!(
                "{{\"status\":\"ready\",\"host\":\"127.0.0.1\",\"port\":{port},\"source\":\"loopback\"}}"
            );
        } else {
            println!("Offline Local endpoint ready on 127.0.0.1:{port}");
            println!("Wrote {}", path.display());
        }
        return Ok(());
    }
    let Some(gguf) = find_gguf(from.as_deref()) else {
        if probe.ollama_without_model {
            return Err(
                "Ollama is running but has no local model. Run `ollama pull <model>`, or place a GGUF under the weights directory, or pass --from <model.gguf>."
                    .to_owned(),
            );
        }
        return Err(
            "No local GGUF and no loopback engine. Place a model under the weights directory or pass --from <model.gguf>."
                .to_owned(),
        );
    };
    let Some(bin) = llama_server_bin() else {
        return Err(
            "llama-server is missing. Install a local engine, then rerun `srx models pull`."
                .to_owned(),
        );
    };
    let port = free_loopback_port()?;
    spawn_llama_server(&bin, &gguf, port)?;
    let path = write_endpoint(&state, port)?;
    if json {
        println!(
            "{{\"status\":\"ready\",\"host\":\"127.0.0.1\",\"port\":{port},\"source\":\"gguf\"}}"
        );
    } else {
        println!("Offline Local endpoint ready on 127.0.0.1:{port}");
        println!("Wrote {}", path.display());
    }
    Ok(())
}

fn clear_endpoint(state_dir: &Path) -> Result<bool, String> {
    let path = state_dir.join(ENDPOINT_FILE);
    let existed = path.symlink_metadata().is_ok();
    srx_sys::remove_regular_file_nofollow(&path, "llm endpoint").map_err(|e| e.to_string())?;
    Ok(existed)
}

/// Removes the saved local endpoint file (`llm-endpoint.toml`) so cloud routing applies.
pub fn run_models_clear(state_dir: Option<PathBuf>, json: bool) -> Result<(), String> {
    let state = default_state_dir(state_dir);
    let path = state.join(ENDPOINT_FILE);
    let removed = clear_endpoint(&state)?;
    if json {
        println!(
            "{{\"status\":\"cleared\",\"removed\":{removed},\"path\":{}}}",
            serde_json::to_string(&path.display().to_string()).map_err(|e| e.to_string())?
        );
    } else if removed {
        println!("Cleared saved local endpoint {}", path.display());
    } else {
        println!("No saved local endpoint at {}", path.display());
    }
    Ok(())
}

const MAX_DISCOVERED_MODELS_PER_ENGINE: usize = 64;
const MAX_DISCOVERED_MODEL_CHARS: usize = 128;

/// Models discovered from a live loopback inference engine.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct LocalEngineModels {
    pub endpoint: String,
    pub engine: &'static str,
    pub models: Vec<String>,
}

fn sanitize_model_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_DISCOVERED_MODEL_CHARS
        || trimmed.chars().any(srx_proto::is_invisible_or_control)
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn saved_endpoint_port(state_dir: &Path) -> Option<u16> {
    let path = state_dir.join(ENDPOINT_FILE);
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.len() > 16 * 1024 {
        return None;
    }
    let body = fs::read_to_string(&path).ok()?;
    let mut is_loopback = true;
    let mut port = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("host") {
            let host = rest.trim().trim_start_matches('=').trim().trim_matches('"');
            is_loopback = matches!(host, "127.0.0.1" | "::1" | "localhost");
        } else if let Some(rest) = trimmed.strip_prefix("port") {
            port = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .parse::<u16>()
                .ok();
        }
    }
    if is_loopback { port } else { None }
}

fn discover_local_models_on_ports(ports: &[u16]) -> Vec<LocalEngineModels> {
    let mut found = Vec::new();
    for &port in ports {
        let deadline = Instant::now() + Duration::from_millis(PROBE_PORT_BUDGET_MS);
        let endpoint = format!("http://127.0.0.1:{port}");
        if let Some((200, body)) = probe_http_get(port, "/api/tags", deadline)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
            && let Some(rows) = val.get("models").and_then(|m| m.as_array())
        {
            let models: Vec<String> = rows
                .iter()
                .filter(|m| m.get("remote_host").is_none_or(serde_json::Value::is_null))
                .filter_map(|m| m.get("name").and_then(|v| v.as_str()))
                .filter(|n| !n.ends_with(":cloud") && !n.ends_with(":latest-cloud"))
                .filter_map(sanitize_model_id)
                .take(MAX_DISCOVERED_MODELS_PER_ENGINE)
                .collect();
            if !models.is_empty() {
                found.push(LocalEngineModels {
                    endpoint,
                    engine: "ollama",
                    models,
                });
                continue;
            }
        }
        if let Some((200, body)) = probe_http_get(port, "/v1/models", deadline)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
            && let Some(rows) = val.get("data").and_then(|d| d.as_array())
        {
            let models: Vec<String> = rows
                .iter()
                .filter_map(|m| m.get("id").and_then(|v| v.as_str()))
                .filter_map(sanitize_model_id)
                .take(MAX_DISCOVERED_MODELS_PER_ENGINE)
                .collect();
            if !models.is_empty() {
                found.push(LocalEngineModels {
                    endpoint,
                    engine: "openai-compatible",
                    models,
                });
            }
        }
    }
    found
}

/// Probes saved and default loopback ports for installed local models.
pub(crate) fn discover_local_models(state_dir: Option<&Path>) -> Vec<LocalEngineModels> {
    if std::env::var("SRX_DISABLE_LOOPBACK_PROBE")
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
    {
        return Vec::new();
    }
    let mut ports = Vec::new();
    if let Some(dir) = state_dir
        && let Some(p) = saved_endpoint_port(dir)
        && p > 0
    {
        ports.push(p);
    }
    for &p in PROBE_PORTS {
        if !ports.contains(&p) {
            ports.push(p);
        }
    }
    discover_local_models_on_ports(&ports)
}

#[cfg(test)]
mod tests {
    use super::{LoopbackProbe, PortOutcome, fingerprint_loopback, probe_loopback, write_endpoint};
    use std::fs;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    /// Serves canned HTTP replies on an ephemeral loopback port, routed by request path.
    /// Each `route` is `(path, status, body)`; an unknown path answers `404`. The checks are
    /// port-independent, so an ephemeral port exercises the same logic as `11434`, `8080`, or `8000`.
    fn fake_http(routes: &'static [(&'static str, u16, &'static str)]) -> u16 {
        let listener =
            TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind loopback: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local addr: {e}"))
            .port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else {
                    continue;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req.split_whitespace().nth(1).unwrap_or("");
                let (status, body) = routes
                    .iter()
                    .find(|(p, _, _)| *p == path)
                    .map(|&(_, s, b)| (s, b))
                    .unwrap_or((404, ""));
                let reason = match status {
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    503 => "Service Unavailable",
                    _ => "OK",
                };
                let resp = format!(
                    "HTTP/1.0 {status} {reason}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        port
    }

    /// Serves a partial status line, then stalls far past the port budget on every connection.
    fn slow_drip_http() -> u16 {
        let listener =
            TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind loopback: {e}"));
        let port = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("local addr: {e}"))
            .port();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                let Ok(mut sock) = conn else {
                    continue;
                };
                let _ = sock.write_all(b"HTTP/1.0 2");
                let _ = sock.flush();
                std::thread::sleep(Duration::from_secs(10));
            }
        });
        port
    }

    #[test]
    fn write_endpoint_records_loopback_port() {
        let dir = std::env::temp_dir().join(format!("srx-models-pull-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = write_endpoint(&dir, 18080);
        assert!(path.is_ok());
        if let Ok(path) = path {
            let body = fs::read_to_string(&path);
            assert!(body.is_ok());
            if let Ok(body) = body {
                assert!(body.contains("port = 18080"));
                assert!(body.contains("127.0.0.1"));
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_engines_are_accepted_on_any_port() {
        // Ollama with one local model (decided on /api/tags).
        let p = fake_http(&[("/api/tags", 200, r#"{"models":[{"name":"llama3:8b"}]}"#)]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::Engine));
        // lm-studio / vLLM over /v1/models. An empty data array is still a running engine.
        let p = fake_http(&[("/v1/models", 200, r#"{"data":[]}"#)]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::Engine));
        // A populated data array (any owner).
        let p = fake_http(&[(
            "/v1/models",
            200,
            r#"{"data":[{"id":"m","owned_by":"mlx-lm"}]}"#,
        )]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::Engine));
        // An engine that needs an API key: 401 with a JSON `error` object on /v1/models.
        let p = fake_http(&[(
            "/v1/models",
            401,
            r#"{"error":{"message":"missing api key"}}"#,
        )]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::Engine));
        // FastAPI-style 403 with a `detail` key on /v1/models.
        let p = fake_http(&[("/v1/models", 403, r#"{"detail":"Not authenticated"}"#)]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::Engine));
    }

    #[test]
    fn loading_llama_server_is_accepted_via_health_503() {
        // Real llama.cpp loading body: `error` is an object. Same check runs on every port.
        let p = fake_http(&[(
            "/health",
            503,
            r#"{"error":{"code":503,"message":"Loading model","type":"unavailable_error"}}"#,
        )]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::Engine));
    }

    #[test]
    fn non_ai_services_are_rejected() {
        // Jenkins-like: 403 HTML on every path (Jenkins default port 8080).
        let p = fake_http(&[
            ("/api/tags", 403, "<html>403</html>"),
            ("/v1/models", 403, "<html>403</html>"),
            ("/health", 403, "<html>403</html>"),
        ]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::NotEngine));
        // Spring Boot-like: /health 200 {"status":"UP"} but 404 on the model endpoints.
        let p = fake_http(&[("/health", 200, r#"{"status":"UP"}"#)]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::NotEngine));
        // Reverse-proxy 503 HTML on every path (not a JSON error object).
        let p = fake_http(&[
            ("/api/tags", 503, "<html>503</html>"),
            ("/v1/models", 503, "<html>503</html>"),
            ("/health", 503, "<html>503</html>"),
        ]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::NotEngine));
        // 503 on /health with a non-object `error` (a string) is not a loading llama-server.
        let p = fake_http(&[("/health", 503, r#"{"error":"temporarily down"}"#)]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::NotEngine));
        // 401 HTML (not JSON) on /v1/models is rejected.
        let p = fake_http(&[("/v1/models", 401, "<html>login</html>")]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::NotEngine));
        // A plain web page that answers 200 with HTML on /v1/models.
        let p = fake_http(&[("/v1/models", 200, "<h1>my dev site</h1>")]);
        assert!(matches!(fingerprint_loopback(p), PortOutcome::NotEngine));
        // Nothing listening: refuses at once and returns NotEngine.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("bind: {e}"));
        let dead = listener
            .local_addr()
            .unwrap_or_else(|e| panic!("addr: {e}"))
            .port();
        drop(listener);
        assert!(matches!(fingerprint_loopback(dead), PortOutcome::NotEngine));
    }

    #[test]
    fn ollama_without_local_model_is_reported_not_silently_dropped() {
        // Zero models.
        let p = fake_http(&[("/api/tags", 200, r#"{"models":[]}"#)]);
        assert!(matches!(
            fingerprint_loopback(p),
            PortOutcome::OllamaNoModel
        ));
        // Only a cloud-tagged model (no local model).
        let p = fake_http(&[("/api/tags", 200, r#"{"models":[{"name":"gpt-oss:cloud"}]}"#)]);
        assert!(matches!(
            fingerprint_loopback(p),
            PortOutcome::OllamaNoModel
        ));
    }

    #[test]
    fn slow_drip_service_is_bounded_by_the_port_budget() {
        let port = slow_drip_http();
        let start = Instant::now();
        let outcome = fingerprint_loopback(port);
        let elapsed = start.elapsed();
        assert!(matches!(outcome, PortOutcome::NotEngine));
        assert!(
            elapsed < Duration::from_secs(3),
            "probe must stop near the 2 s port budget, took {elapsed:?}"
        );
    }

    #[test]
    fn engine_on_later_port_wins_over_non_ai_on_earlier_port() {
        // The exact exploit: a non-AI web page on an earlier probe port must not be recorded, and a
        // real engine on a later port must still win.
        let web = fake_http(&[("/v1/models", 200, "<html>hello</html>")]);
        let engine = fake_http(&[("/v1/models", 200, r#"{"data":[{"id":"m"}]}"#)]);
        let probe: LoopbackProbe = probe_loopback(&[web, engine]);
        assert_eq!(probe.engine_port, Some(engine));
        assert!(!probe.ollama_without_model);
    }

    #[test]
    fn scan_remembers_a_model_less_ollama_when_no_engine_is_found() {
        let ollama = fake_http(&[("/api/tags", 200, r#"{"models":[]}"#)]);
        let probe = probe_loopback(&[ollama]);
        assert_eq!(probe.engine_port, None);
        assert!(probe.ollama_without_model);
    }

    #[test]
    fn models_clear_removes_saved_endpoint_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("srx-models-clear-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = write_endpoint(&dir, 11434).unwrap_or_else(|e| panic!("write endpoint: {e}"));
        assert!(path.is_file());
        let first = super::clear_endpoint(&dir).unwrap_or_else(|e| panic!("first clear: {e}"));
        assert!(first);
        assert!(!path.exists());
        let second = super::clear_endpoint(&dir).unwrap_or_else(|e| panic!("second clear: {e}"));
        assert!(!second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discover_local_models_reads_ollama_tags_and_v1_models() {
        let ollama = fake_http(&[(
            "/api/tags",
            200,
            r#"{"models":[{"name":"qwen2.5-coder:14b"},{"name":"gpt-oss:cloud"},{"name":"remote:7b","remote_host":"https://example.com"}]}"#,
        )]);
        let openai = fake_http(&[(
            "/v1/models",
            200,
            r#"{"data":[{"id":"llama-3.3-70b"},{"id":"bad\u0007name"}]}"#,
        )]);
        let found = super::discover_local_models_on_ports(&[ollama, openai]);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].engine, "ollama");
        assert_eq!(found[0].models, vec!["qwen2.5-coder:14b".to_owned()]);
        assert_eq!(found[1].engine, "openai-compatible");
        assert_eq!(found[1].models, vec!["llama-3.3-70b".to_owned()]);
    }
}
