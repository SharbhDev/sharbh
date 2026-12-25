//! Parallel `<150 ms` loopback engine probe with HTTP fingerprinting (`V-LLM-13`).

use crate::{EngineKind, GrammarConstraint, GrammarTier, GrammarValidator, LlmError, RuntimeClass};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

/// Static lookup table mapping every [`EngineKind`] to its grammar enforcement tier
/// without performing cold-load probes (`design/mesh.md`).
pub const fn engine_grammar_capability(kind: EngineKind) -> GrammarTier {
    match kind {
        EngineKind::LlamaServer
        | EngineKind::Vllm
        | EngineKind::Sglang
        | EngineKind::MistralRs
        | EngineKind::LmStudio
        | EngineKind::DockerModelRunner
        | EngineKind::Ktransformers => GrammarTier::JsonSchemaConstrained,
        EngineKind::Ollama
        | EngineKind::MlxLm
        | EngineKind::Omlx
        | EngineKind::VllmMlx
        | EngineKind::Proxy => GrammarTier::JsonSchemaPostValidated,
    }
}

/// Performs single-shot fail-closed grammar validation for post-validated backends
/// (and when explicitly invoked by callers).
pub fn validate_engine_grammar_output(
    kind: EngineKind,
    constraint: &GrammarConstraint,
    payload: &str,
) -> Result<(), LlmError> {
    let _tier = engine_grammar_capability(kind);
    GrammarValidator::validate(constraint, payload)
}

/// Default loopback ports that [`LocalEndpointProbe`] probes in parallel.
pub const DEFAULT_PROBE_PORTS: &[(&str, u16)] = &[
    ("ollama", 11434),
    ("llama-server", 8080),
    ("lm-studio", 1234),
    ("vllm", 8000),
    ("sglang", 30000),
    ("docker-model-runner", 12434),
    ("ktransformers", 10002),
];

/// Maximum probe timeout in milliseconds (`V-LLM-13`).
pub const MAX_PROBE_BUDGET_MS: u64 = 150;
/// Default HTTP timeout in milliseconds for loopback engine calls.
pub const DEFAULT_HTTP_TIMEOUT_MS: u64 = 30_000;
/// Maximum HTTP response body size in bytes (`16 MiB`).
pub const MAX_HTTP_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum size in bytes for HTTP response headers (`64 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
/// Maximum number of HTTP response header lines.
pub const MAX_HTTP_HEADER_COUNT: usize = 128;
/// Maximum custom probe targets accepted by [`LocalEndpointProbe::with_targets`].
pub const MAX_PROBE_TARGETS: usize = 64;

const MAX_PROBE_BODY_BYTES: usize = 256 * 1024;
const MAX_PROBE_CHUNKS: usize = 4_096;
const MAX_PROBE_TARGET_NAME_BYTES: usize = 128;

const fn is_invisible_or_tag(c: char) -> bool {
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
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// One local engine discovered and fingerprinted on loopback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredLocalEngine {
    pub engine: String,
    pub host: String,
    pub port: u16,
    pub latency_ms: u32,
    pub runtime_class: RuntimeClass,
}

/// Parallel loopback probe across local inference runners within `150 ms`.
#[derive(Clone, Debug)]
pub struct LocalEndpointProbe {
    timeout_ms: u64,
    targets: Vec<(String, u16)>,
}

impl Default for LocalEndpointProbe {
    fn default() -> Self {
        Self::new(MAX_PROBE_BUDGET_MS)
    }
}

impl LocalEndpointProbe {
    /// Creates a probe for the standard loopback engine ports (`8080` probed once).
    pub fn new(timeout_ms: u64) -> Self {
        Self {
            timeout_ms: timeout_ms.min(MAX_PROBE_BUDGET_MS),
            targets: DEFAULT_PROBE_PORTS
                .iter()
                .map(|(name, port)| ((*name).to_owned(), *port))
                .collect(),
        }
    }

    /// Creates a probe targeting custom loopback `(engine, port)` entries for tests.
    pub fn with_targets(timeout_ms: u64, targets: Vec<(String, u16)>) -> Self {
        let mut seen = BTreeSet::new();
        let mut filtered = Vec::new();
        for (name, port) in targets {
            if port == 0
                || name.is_empty()
                || name.len() > MAX_PROBE_TARGET_NAME_BYTES
                || name.trim() != name
                || name.chars().any(|c| {
                    c.is_control() || crate::http::is_bidi_override(c) || is_invisible_or_tag(c)
                })
            {
                continue;
            }
            if seen.insert((name.to_ascii_lowercase(), port)) {
                filtered.push((name, port));
                if filtered.len() >= MAX_PROBE_TARGETS {
                    break;
                }
            }
        }
        Self {
            timeout_ms: timeout_ms.min(MAX_PROBE_BUDGET_MS),
            targets: filtered,
        }
    }

    /// Probes all configured loopback ports across `127.0.0.1` and `[::1]` within `timeout_ms`.
    pub async fn probe_all(&self) -> Vec<DiscoveredLocalEngine> {
        let timeout = Duration::from_millis(self.timeout_ms);
        let mut handles = Vec::with_capacity(self.targets.len() * 2);
        for (name, port) in &self.targets {
            for ip in [
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ] {
                let name = name.clone();
                let port = *port;
                handles.push(tokio::spawn(async move {
                    let start = Instant::now();
                    let engine_opt =
                        tokio::time::timeout(timeout, fingerprint_endpoint(ip, port, &name))
                            .await
                            .ok()
                            .flatten();
                    engine_opt.map(|engine| DiscoveredLocalEngine {
                        engine,
                        host: ip.to_string(),
                        port,
                        latency_ms: start.elapsed().as_millis().min(u32::MAX as u128) as u32,
                        runtime_class: RuntimeClass::DiscoveredBestEffort,
                    })
                }));
            }
        }

        let mut raw = Vec::new();
        for handle in handles {
            if let Ok(Some(engine)) = handle.await {
                raw.push(engine);
            }
        }
        // Deduplicate dual-stack listeners per port; IPv4 `127.0.0.1` wins.
        raw.sort_by_key(|e| (e.port, if e.host == "127.0.0.1" { 0u8 } else { 1u8 }));
        let mut seen_ports = BTreeSet::new();
        let mut out = Vec::new();
        for entry in raw {
            if seen_ports.insert(entry.port) {
                out.push(entry);
            }
        }
        out
    }
}

async fn fingerprint_endpoint(ip: IpAddr, port: u16, target_name: &str) -> Option<String> {
    let lower = target_name.to_ascii_lowercase();
    if port == 11434 || lower.contains("ollama") {
        let (status, body) = http_get_bounded(ip, port, "/api/tags").await?;
        if status != 200 {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let models = val.get("models")?.as_array()?;
        let has_local = models.iter().any(|m| {
            if m.get("remote_host").is_some_and(|v| !v.is_null()) {
                return false;
            }
            let Some(name) = m.get("name").and_then(|v| v.as_str()) else {
                return false;
            };
            let lower_name = name.to_ascii_lowercase();
            !lower_name.ends_with(":cloud") && !lower_name.ends_with(":latest-cloud")
        });
        return has_local.then(|| "ollama".to_owned());
    }

    if port == 8080
        || lower.contains("llama")
        || lower.contains("mlx-lm")
        || lower.contains("mlx_lm")
        || lower.contains("ramalama")
    {
        if let Some((status, body)) = http_get_bounded(ip, port, "/health").await
            && status == 200
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
            && val.get("status").is_some()
        {
            return Some("llama-server".to_owned());
        }
        let (status, body) = http_get_bounded(ip, port, "/v1/models").await?;
        if status != 200 {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let data = val.get("data")?.as_array()?;
        return detect_owned_by_runner(data, &["omlx", "vllm-mlx", "mlx-lm", "ramalama"]);
    }

    if port == 1234
        || lower.contains("lm-studio")
        || lower.contains("lmstudio")
        || lower.contains("mistral-rs")
        || lower.contains("mistral.rs")
        || lower.contains("mistralrs")
    {
        let (status, body) = http_get_bounded(ip, port, "/v1/models").await?;
        if status != 200 {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let data = val.get("data")?.as_array()?;
        if detect_owned_by_runner(data, &["mistral.rs", "mistralrs", "mistral-rs"]).is_some()
            || lower.contains("mistral")
        {
            return Some("mistral-rs".to_owned());
        }
        return Some("lm-studio".to_owned());
    }

    if port == 8000 || lower.contains("vllm") || lower.contains("omlx") {
        let (status, body) = http_get_bounded(ip, port, "/v1/models").await?;
        if status != 200 {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let data = val.get("data")?.as_array()?;
        if let Some(runner) = detect_owned_by_runner(data, &["omlx", "vllm-mlx", "mlx-lm"]) {
            return Some(runner);
        }
        if lower.contains("omlx") {
            return Some("omlx".to_owned());
        }
        if lower.contains("vllm-mlx") {
            return Some("vllm-mlx".to_owned());
        }
        return Some("vllm".to_owned());
    }

    if port == 30000 || lower.contains("sglang") {
        let (status, body) = http_get_bounded(ip, port, "/v1/models").await?;
        if status != 200 {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        return val
            .get("data")
            .is_some_and(serde_json::Value::is_array)
            .then(|| "sglang".to_owned());
    }

    if port == 12434
        || lower.contains("docker-model-runner")
        || lower.contains("docker")
        || lower.contains("dmr")
    {
        for path in ["/engines/llama.cpp/v1/models", "/engines/v1/models"] {
            if let Some((status, body)) = http_get_bounded(ip, port, path).await
                && status == 200
                && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body)
                && val.get("data").is_some_and(serde_json::Value::is_array)
            {
                return Some("docker-model-runner".to_owned());
            }
        }
        return None;
    }

    if port == 10002 || lower.contains("ktransformers") {
        let (status, body) = http_get_bounded(ip, port, "/v1/models").await?;
        if status != 200 {
            return None;
        }
        let val: serde_json::Value = serde_json::from_slice(&body).ok()?;
        return val
            .get("data")
            .is_some_and(serde_json::Value::is_array)
            .then(|| "ktransformers".to_owned());
    }

    None
}

fn detect_owned_by_runner(data: &[serde_json::Value], candidates: &[&str]) -> Option<String> {
    for candidate in candidates {
        if data.iter().any(|item| {
            item.get("owned_by")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|owner| owner.eq_ignore_ascii_case(candidate))
        }) {
            return Some((*candidate).to_owned());
        }
    }
    None
}

async fn http_get_bounded(ip: IpAddr, port: u16, path: &str) -> Option<(u16, Vec<u8>)> {
    if !path.starts_with('/') || path.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return None;
    }
    let addr = SocketAddr::new(ip, port);
    let mut stream = TcpStream::connect(addr).await.ok()?;
    let host_hdr = match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    };
    let req = format!("GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.ok()?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let max_raw = MAX_HTTP_HEADER_BYTES.saturating_add(MAX_PROBE_BODY_BYTES);
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        let remaining = max_raw.saturating_sub(raw.len());
        if n > remaining {
            return None;
        }
        raw.extend_from_slice(&chunk[..n]);
    }

    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    if split > MAX_HTTP_HEADER_BYTES {
        return None;
    }
    let head = std::str::from_utf8(&raw[..split]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    if status_line.contains(['\r', '\n']) {
        return None;
    }
    let rest_status = status_line
        .strip_prefix("HTTP/1.0 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.1 "))?;
    let code_str = rest_status.split(' ').next()?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = code_str.parse().ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }

    let mut header_count = 0usize;
    let mut is_chunked = false;
    let mut has_te = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        if line.contains(['\r', '\n']) {
            return None;
        }
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_COUNT {
            return None;
        }
        let (k, v) = line.split_once(':')?;
        if k.is_empty() || k.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return None;
        }
        if v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F) {
            return None;
        }
        let val = v.trim_matches([' ', '\t']);
        if k.eq_ignore_ascii_case("transfer-encoding") {
            if has_te || !val.eq_ignore_ascii_case("chunked") {
                return None;
            }
            has_te = true;
            is_chunked = true;
        } else if k.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let parsed = val.parse::<usize>().ok()?;
            if parsed > MAX_PROBE_BODY_BYTES {
                return None;
            }
            if let Some(prev) = content_length
                && prev != parsed
            {
                return None;
            }
            content_length = Some(parsed);
        }
    }
    if has_te && content_length.is_some() {
        return None;
    }

    let body_bytes = &raw[split + 4..];
    let body = if is_chunked {
        decode_simple_chunked(body_bytes)?
    } else {
        if let Some(cl) = content_length
            && body_bytes.len() != cl
        {
            return None;
        }
        if body_bytes.len() > MAX_PROBE_BODY_BYTES {
            return None;
        }
        body_bytes.to_vec()
    };
    Some((status, body))
}

fn decode_simple_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut chunks = 0usize;
    while pos < data.len() {
        let rel_end = data[pos..].windows(2).position(|w| w == b"\r\n")?;
        let line_end = pos.checked_add(rel_end)?;
        let size_line = std::str::from_utf8(&data[pos..line_end]).ok()?;
        if size_line.contains(['\r', '\n']) {
            return None;
        }
        let size_hex = size_line.split(';').next()?.trim_matches([' ', '\t']);
        if size_hex.is_empty()
            || size_hex.len() > 16
            || !size_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let len = usize::from_str_radix(size_hex, 16).ok()?;
        pos = line_end.checked_add(2)?;
        if len == 0 {
            let tail = &data[pos..];
            if tail == b"\r\n" {
                return Some(out);
            }
            let term = tail.windows(4).position(|w| w == b"\r\n\r\n")?;
            if term + 4 != tail.len() {
                return None;
            }
            let trailer_str = std::str::from_utf8(&tail[..term]).ok()?;
            let mut trailer_count = 0usize;
            for line in trailer_str.split("\r\n") {
                trailer_count += 1;
                if trailer_count > MAX_HTTP_HEADER_COUNT || line.contains(['\r', '\n']) {
                    return None;
                }
                let (tk, tv) = line.split_once(':')?;
                if tk.is_empty()
                    || tk.bytes().any(|b| b <= 0x20 || b == 0x7F)
                    || tv.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7F)
                {
                    return None;
                }
            }
            return Some(out);
        }
        chunks += 1;
        if chunks > MAX_PROBE_CHUNKS || len > MAX_PROBE_BODY_BYTES {
            return None;
        }
        let new_total = out.len().checked_add(len)?;
        if new_total > MAX_PROBE_BODY_BYTES {
            return None;
        }
        let end = pos.checked_add(len)?;
        if end > data.len() {
            return None;
        }
        out.extend_from_slice(&data[pos..end]);
        pos = end;
        if data.get(pos..pos.checked_add(2)?) != Some(b"\r\n") {
            return None;
        }
        pos = pos.checked_add(2)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_targets_rejects_untrimmed_invisible_and_oversized_names() {
        let probe = LocalEndpointProbe::with_targets(
            50,
            vec![
                (" ollama".to_owned(), 11434),
                ("ol\u{200B}lama".to_owned(), 11434),
                ("ol\u{E0001}lama".to_owned(), 11434),
                ("x".repeat(MAX_PROBE_TARGET_NAME_BYTES + 1), 8080),
                ("vllm".to_owned(), 8000),
            ],
        );
        assert_eq!(probe.targets, vec![("vllm".to_owned(), 8000)]);
    }

    #[test]
    fn decode_simple_chunked_rejects_smuggled_trailers_and_unicode_ws() {
        assert_eq!(
            decode_simple_chunked(b"2\r\nhi\r\n0\r\n\r\n"),
            Some(b"hi".to_vec())
        );
        assert_eq!(
            decode_simple_chunked(b"2\r\nhi\r\n0\r\nX-Tag: ok\r\n\r\n"),
            Some(b"hi".to_vec())
        );
        assert!(decode_simple_chunked(b"2\r\nhi\r\n0\r\nGARBAGE\r\n\r\n").is_none());
        assert!(decode_simple_chunked(b"2\r\nhi\r\n0\r\nX-Tag: ok\r\n\r\nEXTRA\r\n\r\n").is_none());
        let nbsp = "2\u{00A0}\r\nhi\r\n0\r\n\r\n";
        assert!(decode_simple_chunked(nbsp.as_bytes()).is_none());
    }
}
