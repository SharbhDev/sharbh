//! `CUJ 1` live chat, steer, verify-before-apply, restore points, and worktree leases.

use crate::{DaemonError, DaemonRuntime};
use serde::Deserialize;
use srx_kernel::{BreakerLedger, CampaignId, MicroUsd, PortLeaseRegistry, TaskId};
use srx_policy::{SecretMatcher, is_protected_path};
use srx_proto::{EgressTier, SessionId, WorktreeCreateReq};
use srx_sandbox::{PinnedAllowRule, ProxyConfig, ProxyMode};
use srx_sys::{OsClock, SystemClock};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const AGENT_TIMEOUT: Duration = Duration::from_secs(120);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_STEER_BYTES: usize = 4_096;
const MAX_CUJ1_SMALL_FILE_BYTES: u64 = 64 * 1024;
const MAX_CUJ1_ARTIFACT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CUJ1_HISTORY_TURNS: usize = 24;
const MAX_CUJ1_HISTORY_BYTES: usize = 64 * 1024;
const CUJ1_STREAM_POLL_INTERVAL: Duration = Duration::from_millis(40);

/// Result of one live `CUJ 1` agent turn, including live streaming telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cuj1TurnOutput {
    pub assistant_text: String,
    pub streamed_live: bool,
    pub ttft_ms: u64,
}

fn is_read_only_agent_mode(mode: &str) -> bool {
    matches!(
        mode.trim().to_ascii_lowercase().as_str(),
        "plan" | "explore"
    )
}

fn write_cuj1_history_file(
    dir: &Path,
    history: &[(String, String)],
) -> Result<Option<PathBuf>, DaemonError> {
    let path = dir.join("history.json");
    if history.is_empty() {
        let _ = srx_sys::remove_regular_file_nofollow(&path, "cuj1 history");
        return Ok(None);
    }
    let matcher = srx_policy::LinearSecretMatcher::new();
    let mut selected = Vec::new();
    let mut used = 2usize; // "[]"
    for (raw_role, raw_content) in history.iter().rev() {
        if selected.len() >= MAX_CUJ1_HISTORY_TURNS {
            break;
        }
        let role = match raw_role.trim().to_ascii_lowercase().as_str() {
            "user" => "user",
            "assistant" => "assistant",
            _ => continue,
        };
        let (scrubbed, _) = matcher.redact(raw_content);
        if scrubbed.trim().is_empty() {
            continue;
        }
        let item = serde_json::json!({ "role": role, "content": scrubbed });
        let item_len = serde_json::to_vec(&item).map_or(usize::MAX, |b| b.len() + 1);
        if used.saturating_add(item_len) > MAX_CUJ1_HISTORY_BYTES {
            break;
        }
        used = used.saturating_add(item_len);
        selected.push(item);
    }
    if selected.is_empty() {
        let _ = srx_sys::remove_regular_file_nofollow(&path, "cuj1 history");
        return Ok(None);
    }
    selected.reverse();
    let bytes = serde_json::to_vec(&selected).map_err(|e| DaemonError::Io(e.to_string()))?;
    write_regular_atomic(&path, &bytes, "cuj1 history")?;
    Ok(Some(path))
}

fn emit_cuj1_text_delta(runtime: &DaemonRuntime, session_id: &str, turn_id: &str, text: &str) {
    if text.is_empty() {
        return;
    }
    let ev = srx_proto::ChatStreamEvent {
        seq: 0,
        session_id: session_id.to_owned(),
        turn_id: turn_id.to_owned(),
        trust_tier: srx_proto::BackendTrustTier::NativeLocal,
        kind: srx_proto::ChatStreamEventKind::TextDelta {
            text: text.to_owned(),
        },
    };
    if let Ok(json) = serde_json::to_string(&ev) {
        let _ = runtime.publish_daemon_event("chat", json);
    }
}

fn publish_stream_deltas(
    runtime: &DaemonRuntime,
    session_id: &str,
    turn_id: &str,
    stream_path: &Path,
    shown: &mut usize,
    started_at: Instant,
    first_token_ms: &mut Option<u64>,
) {
    if let Some(text) =
        srx_sys::read_regular_file_capped(stream_path, 4 * 1024 * 1024, "cuj1-stream")
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
        && text.len() > *shown
        && text.is_char_boundary(*shown)
    {
        let delta = &text[*shown..];
        *shown = text.len();
        if first_token_ms.is_none() {
            *first_token_ms = Some(started_at.elapsed().as_millis() as u64);
        }
        emit_cuj1_text_delta(runtime, session_id, turn_id, delta);
    }
}

#[derive(Debug, Deserialize)]
struct AgentRunJson {
    final_text: String,
}

struct Cuj1State {
    in_flight: BTreeSet<String>,
    steers: BTreeMap<String, Vec<String>>,
}

fn state() -> &'static Mutex<Cuj1State> {
    static STATE: OnceLock<Mutex<Cuj1State>> = OnceLock::new();
    STATE.get_or_init(|| {
        Mutex::new(Cuj1State {
            in_flight: BTreeSet::new(),
            steers: BTreeMap::new(),
        })
    })
}

fn cuj1_dir(state_dir: &Path, session_id: &str) -> PathBuf {
    state_dir.join("cuj1").join(session_id)
}

fn write_regular_atomic(path: &Path, bytes: &[u8], label: &str) -> Result<(), DaemonError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_dir =
        srx_sys::ensure_clean_dir(parent, label).map_err(|e| DaemonError::Io(e.to_string()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| DaemonError::Io(format!("invalid {label} filename")))?;
    srx_sys::OsFs::write_atomic_under(&srx_sys::NativeFs, &parent_dir, name, bytes)
        .map_err(|e| DaemonError::Io(e.to_string()))
}

fn read_utf8_capped(path: &Path, max_bytes: u64, label: &str) -> Result<String, DaemonError> {
    let raw = srx_sys::read_regular_file_capped(path, max_bytes, label)
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    String::from_utf8(raw).map_err(|e| DaemonError::Io(e.to_string()))
}

fn write_flag(path: &Path, body: &str) -> Result<(), DaemonError> {
    write_regular_atomic(path, body.as_bytes(), "cuj1 flag")
}

fn parse_endpoint_port(raw: &str) -> Option<u16> {
    raw.parse::<u16>().ok().filter(|port| *port != 0)
}

fn llm_endpoint_from_env() -> Option<(String, u16, String)> {
    let port = std::env::var("SRX_LLM_PORT")
        .ok()
        .and_then(|raw| parse_endpoint_port(&raw))?;
    let host = std::env::var("SRX_LLM_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    if host != "127.0.0.1" && host != "::1" && host != "localhost" {
        return None;
    }
    let protocol = std::env::var("SRX_LLM_PROTOCOL").unwrap_or_else(|_| "openai".to_owned());
    if protocol != "openai" && protocol != "anthropic" {
        return None;
    }
    Some((host, port, protocol))
}

fn llm_endpoint_from_state(state_dir: &Path) -> Option<(String, u16, String)> {
    let path = state_dir.join("llm-endpoint.toml");
    let meta = fs::symlink_metadata(&path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let body = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "llm endpoint").ok()?;
    let mut host = "127.0.0.1".to_owned();
    let mut port = None;
    let mut protocol = "openai".to_owned();
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("host") {
            host = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("port") {
            port = parse_endpoint_port(rest.trim().trim_start_matches('=').trim());
        } else if let Some(rest) = trimmed.strip_prefix("protocol") {
            protocol = rest
                .trim()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"')
                .to_owned();
        }
    }
    if host != "127.0.0.1" && host != "::1" && host != "localhost" {
        return None;
    }
    Some((host, port?, protocol))
}

fn probe_loopback_engine() -> Option<(String, u16, String)> {
    for port in [11434_u16, 8080, 1234, 8000] {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
            return Some(("127.0.0.1".to_owned(), port, "openai".to_owned()));
        }
    }
    None
}

fn llm_endpoint(state_dir: &Path, offline_mode: bool) -> Option<(String, u16, String)> {
    if let Some(endpoint) = llm_endpoint_from_env() {
        return Some(endpoint);
    }
    if let Some(endpoint) = llm_endpoint_from_state(state_dir) {
        return Some(endpoint);
    }
    if offline_mode {
        return probe_loopback_engine();
    }
    None
}

fn empty_laptop_guidance() -> String {
    "No live inference endpoint. For Cloud API, run `srx auth login` or export a provider API key. For Offline Local, run `srx models pull`.".to_owned()
}

fn env_flag_truthy(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes" | "YES"))
}

fn saved_mode_is_offline(state_dir: &Path) -> bool {
    let path = state_dir.join("onboarding-mode.toml");
    let Ok(body) = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "onboarding mode") else {
        return false;
    };
    body.lines().any(|line| {
        let trimmed = line.trim();
        trimmed == "mode = \"offline\"" || trimmed == "mode=\"offline\""
    })
}

fn user_config_egress_is_airgap(config_path: Option<&Path>) -> bool {
    const MAX_USER_CONFIG_BYTES: u64 = 256 * 1024;
    let resolved = config_path.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.join("srx").join("config.toml"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(|p| p.join(".config").join("srx").join("config.toml"))
            })
    });
    let Some(path) = resolved else {
        return false;
    };
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    if meta.len() > MAX_USER_CONFIG_BYTES {
        return true;
    }
    let Ok(raw) = read_utf8_capped(&path, MAX_USER_CONFIG_BYTES, "user config.toml") else {
        return true;
    };
    match srx_kernel::read_network_egress_tier_from_toml(&raw) {
        Ok(Some(EgressTier::AirgapLocal)) | Err(_) => true,
        Ok(_) => false,
    }
}

enum CredentialSource {
    /// Resolved strictly inside `srx-proxy` via `OsKeychainBrokerResolver` (zero secret bytes in `srxd`).
    KeychainRef(String),
    /// Legacy local `state_dir/byok/<ENV>` file fallback.
    VaultSecret {
        slot: &'static str,
        secret: zeroize::Zeroizing<String>,
    },
}

struct VaultCredential {
    source: CredentialSource,
    upstream_host: &'static str,
    upstream_base: &'static str,
    protocol: &'static str,
}

impl VaultCredential {
    fn slot(&self) -> &str {
        match &self.source {
            CredentialSource::KeychainRef(uri) => uri.as_str(),
            CredentialSource::VaultSecret { slot, .. } => slot,
        }
    }
}

fn provider_route(
    env_key: &str,
) -> Option<(&'static str, &'static str, &'static str, &'static str)> {
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    if keys.get(1).copied() == Some(env_key) {
        return Some((
            "keychain://sharbh/anthropic",
            "api.anthropic.com",
            "https://api.anthropic.com",
            "anthropic",
        ));
    }
    if keys.first().copied() == Some(env_key) {
        return Some((
            "keychain://sharbh/openai",
            "api.openai.com",
            "https://api.openai.com",
            "openai",
        ));
    }
    None
}

fn credential_from_secret(env_key: &str, secret: String) -> Option<VaultCredential> {
    let (slot, host, base, protocol) = provider_route(env_key)?;
    if secret.is_empty() || secret.chars().any(srx_proto::is_invisible_or_control) {
        return None;
    }
    Some(VaultCredential {
        source: CredentialSource::VaultSecret {
            slot,
            secret: zeroize::Zeroizing::new(secret),
        },
        upstream_host: host,
        upstream_base: base,
        protocol,
    })
}

fn read_vault_credential(state_dir: &Path) -> Option<VaultCredential> {
    let vault = state_dir.join("byok");
    let vault_meta = fs::symlink_metadata(&vault).ok()?;
    if vault_meta.file_type().is_symlink() || !vault_meta.is_dir() {
        return None;
    }
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    let ordered = [keys.get(1).copied(), keys.first().copied()];
    for env_key in ordered.into_iter().flatten() {
        if provider_route(env_key).is_none() {
            continue;
        }
        let path = vault.join(env_key);
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if (meta.permissions().mode() & 0o002) != 0 {
                continue;
            }
        }
        let Ok(secret) = read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "vault credential")
        else {
            continue;
        };
        let secret = secret.trim().to_owned();
        if let Some(cred) = credential_from_secret(env_key, secret) {
            return Some(cred);
        }
    }
    None
}

fn provider_env_for_name(provider: &str) -> Option<&'static str> {
    let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
    match provider {
        "openai" => keys.first().copied(),
        "anthropic" => keys.get(1).copied(),
        _ => None,
    }
}

fn keychain_credential_from_ref(env_key: &str, auth_kind: &str) -> Option<VaultCredential> {
    let (_default_slot, host, base, protocol) = provider_route(env_key)?;
    let (service, account) = srx_sandbox_sys::parse_os_keyring_ref(auth_kind)?;
    let is_safe_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.trim() == s
            && !s.chars().any(|c| {
                srx_proto::is_invisible_or_control(c)
                    || c.is_whitespace()
                    || matches!(c, '/' | '\\' | '?' | '#' | '@')
            })
    };
    if !is_safe_part(&service) || !is_safe_part(&account) {
        return None;
    }
    let canonical_uri = format!("keychain://{service}/{account}");
    Some(VaultCredential {
        source: CredentialSource::KeychainRef(canonical_uri),
        upstream_host: host,
        upstream_base: base,
        protocol,
    })
}

fn read_keyring_credential(runtime: &DaemonRuntime) -> Option<VaultCredential> {
    let rows = {
        let db = runtime.kernel_db.lock().ok()?;
        db.list_llm_account_refs().ok()?
    };
    for row in rows {
        let Some(env_key) = provider_env_for_name(&row.provider) else {
            continue;
        };
        if let Some(cred) = keychain_credential_from_ref(env_key, &row.auth_kind) {
            return Some(cred);
        }
    }
    None
}

fn read_cloud_credential(runtime: &DaemonRuntime) -> Option<VaultCredential> {
    read_vault_credential(&runtime.config.state_dir).or_else(|| read_keyring_credential(runtime))
}

struct CloudProxyGuard {
    child: Child,
    port: u16,
    upstream_host: String,
    protocol: String,
    receipt_seed_hex: String,
}

impl Drop for CloudProxyGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_private_file(path: &Path, body: &str) -> Result<(), DaemonError> {
    write_flag(path, body)
}

fn spawn_cloud_proxy(
    state_dir: &Path,
    cred: &VaultCredential,
) -> Result<CloudProxyGuard, DaemonError> {
    let Some(proxy_bin) = locate_helper("srx-proxy") else {
        return Err(DaemonError::Io(
            "srx-proxy helper is missing. Build with `cargo build -p srx-sandbox --features proxy --bin srx-proxy`.".to_owned(),
        ));
    };
    let dir = state_dir.join("cuj1");
    srx_sys::ensure_clean_dir(&dir, "cuj1 state dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
    if seed == [0u8; 32] {
        seed[0] = 1;
    }
    let pubkey = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    let mut session_bytes = [0u8; 16];
    getrandom::fill(&mut session_bytes)
        .map_err(|e| DaemonError::Io(format!("CSPRNG failed: {e}")))?;
    if session_bytes == [0u8; 16] {
        session_bytes[0] = 1;
    }
    let cfg = ProxyConfig {
        session_id: SessionId(session_bytes),
        mode: ProxyMode::ScopedReverseProxy,
        egress_tier: EgressTier::InternetRelay,
        allowlist: vec![PinnedAllowRule {
            scheme: "https".to_owned(),
            host: cred.upstream_host.to_owned(),
            path_prefix: "/v1/".to_owned(),
            credential_slot: cred.slot().to_owned(),
            account_handle_header: None,
            require_cedar_permit: false,
            max_redirects: 0,
        }],
        deny_private_ranges: true,
        max_body_bytes: 1024 * 1024,
    };
    let cfg_path = dir.join("proxy-config.json");
    let cfg_json = serde_json::json!({
        "proxy": cfg,
        "upstream_base_url": cred.upstream_base,
        "byok_inference_only": true,
    })
    .to_string();
    write_private_file(&cfg_path, &cfg_json)?;
    let broker_payload = match &cred.source {
        CredentialSource::KeychainRef(_) => None,
        CredentialSource::VaultSecret { slot, secret } => Some(zeroize::Zeroizing::new(
            serde_json::json!({ *slot: secret.as_str() }).to_string(),
        )),
    };
    let mut cmd = Command::new(&proxy_bin);
    cmd.env_clear()
        .args([
            "--receipt-pubkey-hex",
            &hex_encode(&pubkey),
            "--config-json",
        ])
        .arg(&cfg_path);
    if broker_payload.is_some() {
        cmd.arg("--broker-stdin-json").stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    for key in ["PATH", "HOME", "TMPDIR", "LANG"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| DaemonError::Io(format!("spawn srx-proxy: {e}")))?;
    if let Some(broker) = broker_payload
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(broker.as_bytes())
            .map_err(|e| DaemonError::Io(format!("write proxy broker FD: {e}")))?;
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| DaemonError::Io("srx-proxy stdout missing".to_owned()))?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(result);
    });
    let line = match rx.recv_timeout(Duration::from_secs(5)) {
        Ok(Ok(line)) if !line.trim().is_empty() => line,
        Ok(Ok(_)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DaemonError::Io(
                "srx-proxy exited before listen_addr".to_owned(),
            ));
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DaemonError::Io(format!("read srx-proxy listen_addr: {e}")));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(DaemonError::Io(
                "srx-proxy listen_addr timed out".to_owned(),
            ));
        }
    };
    let parsed: serde_json::Value = serde_json::from_str(line.trim())
        .map_err(|e| DaemonError::Io(format!("parse srx-proxy listen_addr: {e}")))?;
    let listen = parsed["listen_addr"]
        .as_str()
        .ok_or_else(|| DaemonError::Io("srx-proxy listen_addr missing".to_owned()))?;
    let port = listen
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<u16>().ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| DaemonError::Io("srx-proxy listen_addr port invalid".to_owned()))?;
    Ok(CloudProxyGuard {
        child,
        port,
        upstream_host: cred.upstream_host.to_owned(),
        protocol: cred.protocol.to_owned(),
        receipt_seed_hex: hex_encode(&seed),
    })
}

fn locate_helper(name: &str) -> Option<PathBuf> {
    srx_sys::resolve_helper_bin(name)
}

fn git_output(root: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Slug prefix of the temporary worktree that isolates one chat turn.
const TURN_WORKTREE_PREFIX: &str = "cuj1-";
/// Number of hexadecimal nonce characters after [`TURN_WORKTREE_PREFIX`].
const TURN_WORKTREE_NONCE_LEN: usize = 12;

/// Returns `true` when `path` is a temporary chat-turn worktree directly under `worktrees_dir`.
fn is_turn_worktree(worktrees_dir: &Path, path: &Path) -> bool {
    path.parent() == Some(worktrees_dir)
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|slug| slug.strip_prefix(TURN_WORKTREE_PREFIX))
            .is_some_and(|nonce| {
                nonce.len() == TURN_WORKTREE_NONCE_LEN
                    && nonce.bytes().all(|b| b.is_ascii_hexdigit())
            })
}

/// Reaps dead worktree leases and unlinks leaked chat-turn worktrees.
///
/// Earlier versions also recorded leases for user worktrees. Those leases are released here, but
/// their directories stay, because they can hold uncommitted work.
pub fn reap_worktree_leases(runtime: &DaemonRuntime) {
    let now_ns = SystemClock.now_ns();
    let report = {
        let Ok(db) = runtime.kernel_db.lock() else {
            return;
        };
        db.reap_dead_worktree_leases(now_ns, |pid| {
            if pid == 0 {
                return None;
            }
            let alive = Command::new("kill")
                .args(["-0", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
            if alive { Some(1) } else { None }
        })
    };
    let Ok(report) = report else {
        return;
    };
    for path in report.reaped_paths {
        let p = PathBuf::from(&path);
        if is_turn_worktree(&runtime.orch.worktrees_dir, &p) && p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        }
    }
}

/// Records a lease for a temporary chat-turn worktree, so that a later start can reap it.
///
/// Do not call this for a user worktree. A lease marks a directory that `srxd` can delete.
fn acquire_lease(runtime: &DaemonRuntime, worktree_path: &str) {
    let mut lease_id = [0u8; 16];
    lease_id.copy_from_slice(uuid::Uuid::now_v7().as_bytes());
    if lease_id == [0u8; 16] {
        lease_id[0] = 1;
    }
    let now_ns = SystemClock.now_ns();
    if let Ok(db) = runtime.kernel_db.lock() {
        let _ = db.acquire_worktree_lease(lease_id, std::process::id(), 1, worktree_path, now_ns);
    }
}

impl DaemonRuntime {
    /// Returns `true` when `session_id` already has a live `CUJ 1` turn.
    pub fn cuj1_turn_in_flight(&self, session_id: &str) -> bool {
        state()
            .lock()
            .ok()
            .is_some_and(|g| g.in_flight.contains(session_id))
    }

    /// Records a mid-run steer and writes the steer file for `srx-agent`.
    pub fn cuj1_push_steer(&self, session_id: &str, text: &str) -> Result<(), DaemonError> {
        let bounded: String = text.chars().take(MAX_STEER_BYTES).collect();
        {
            let mut guard = state()
                .lock()
                .map_err(|_| DaemonError::Store("cuj1 state lock poisoned".to_owned()))?;
            guard
                .steers
                .entry(session_id.to_owned())
                .or_default()
                .push(bounded.clone());
        }
        let dir = cuj1_dir(&self.config.state_dir, session_id);
        write_flag(&dir.join("steer.txt"), &bounded)?;
        Ok(())
    }

    /// Marks a session turn as cancelled so `srx-agent` and quick-check can stop.
    pub fn cuj1_request_cancel(&self, session_id: &str) -> Result<(), DaemonError> {
        let dir = cuj1_dir(&self.config.state_dir, session_id);
        write_flag(&dir.join("cancel"), "1")?;
        write_flag(&dir.join("skip-verify"), "1")?;
        Ok(())
    }

    /// Runs the live `CUJ 1` turn: isolate, infer, stream `0x00CE` deltas, verify, restore, apply.
    pub fn cuj1_run_live_turn(
        &self,
        session_id: &str,
        prompt: &str,
        model_id: &str,
        agent_mode: &str,
        history: &[(String, String)],
        turn_id: &str,
    ) -> Result<Cuj1TurnOutput, DaemonError> {
        {
            let mut guard = state()
                .lock()
                .map_err(|_| DaemonError::Store("cuj1 state lock poisoned".to_owned()))?;
            guard.in_flight.insert(session_id.to_owned());
        }
        let result = self
            .cuj1_run_live_turn_inner(session_id, prompt, model_id, agent_mode, history, turn_id);
        if let Ok(mut guard) = state().lock() {
            guard.in_flight.remove(session_id);
            guard.steers.remove(session_id);
        }
        result
    }

    fn cuj1_run_live_turn_inner(
        &self,
        session_id: &str,
        prompt: &str,
        model_id: &str,
        agent_mode: &str,
        history: &[(String, String)],
        turn_id: &str,
    ) -> Result<Cuj1TurnOutput, DaemonError> {
        let dir = cuj1_dir(&self.config.state_dir, session_id);
        srx_sys::ensure_clean_dir(&dir, "cuj1 session dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("steer.txt"), "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("cancel"), "cuj1 control flag");
        let _ =
            srx_sys::remove_regular_file_nofollow(&dir.join("skip-verify"), "cuj1 control flag");
        let _ = srx_sys::remove_regular_file_nofollow(&dir.join("stream.txt"), "cuj1 control flag");
        write_flag(&dir.join("bucket"), "active")?;
        if let Err(reason) = self.cuj1_check_budget(session_id) {
            write_flag(&dir.join("bucket"), "blocked")?;
            return Ok(Cuj1TurnOutput {
                assistant_text: reason,
                streamed_live: false,
                ttft_ms: 0,
            });
        }

        let Some(agent_bin) = locate_helper("srx-agent") else {
            return Ok(Cuj1TurnOutput {
                assistant_text:
                    "srx-agent helper is missing. Rebuild the 21-crate CUJ 1 core and retry."
                        .to_owned(),
                streamed_live: false,
                ttft_ms: 0,
            });
        };
        let airgap = env_flag_truthy("SRX_AIRGAP");
        let offline_mode = saved_mode_is_offline(&self.config.state_dir)
            || airgap
            || user_config_egress_is_airgap(None);
        let mut cloud_proxy = None;
        let (host, port, protocol) = if let Some(endpoint) =
            llm_endpoint(&self.config.state_dir, offline_mode)
        {
            endpoint
        } else if !offline_mode {
            if let Some(cred) = read_cloud_credential(self) {
                match spawn_cloud_proxy(&self.config.state_dir, &cred) {
                    Ok(guard) => {
                        let endpoint = ("127.0.0.1".to_owned(), guard.port, guard.protocol.clone());
                        cloud_proxy = Some(guard);
                        endpoint
                    }
                    Err(err) => {
                        return Ok(Cuj1TurnOutput {
                            assistant_text: format!("Cloud API proxy failed to start: {err}"),
                            streamed_live: false,
                            ttft_ms: 0,
                        });
                    }
                }
            } else {
                return Ok(Cuj1TurnOutput {
                    assistant_text: empty_laptop_guidance(),
                    streamed_live: false,
                    ttft_ms: 0,
                });
            }
        } else {
            return Ok(Cuj1TurnOutput {
                assistant_text: empty_laptop_guidance(),
                streamed_live: false,
                ttft_ms: 0,
            });
        };

        let workspace = &self.config.workspace_root;
        let mut run_root = workspace.clone();
        let mut isolated = false;
        if workspace.join(".git").exists() {
            let nonce = uuid::Uuid::now_v7().simple().to_string();
            let nonce = &nonce[..TURN_WORKTREE_NONCE_LEN.min(nonce.len())];
            let slug = format!("{TURN_WORKTREE_PREFIX}{nonce}");
            if self
                .orch
                .worktree_create(&WorktreeCreateReq {
                    slug: slug.clone(),
                    branch: Some(format!("task/{slug}")),
                    base_ref: Some("HEAD".to_owned()),
                    cow_seed: true,
                })
                .is_ok()
            {
                let wt = self.orch.worktrees_dir.join(&slug);
                acquire_lease(self, &wt.to_string_lossy());
                if let Ok(rec) = self
                    .orch
                    .worktree_list()
                    .map(|rows| rows.into_iter().find(|row| row.slug == slug))
                    && let Some(rec) = rec
                {
                    let _ = self.orch.set_worktree_owner(&rec.id, session_id);
                    bind_worktree_isolation(self, &rec.id);
                }
                run_root = wt;
                isolated = true;
            }
        }

        let steer_path = dir.join("steer.txt");
        let cancel_path = dir.join("cancel");
        let stream_path = dir.join("stream.txt");
        let history_file = write_cuj1_history_file(&dir, history)?;
        let mut args = vec![
            "run".to_owned(),
            "--workspace".to_owned(),
            run_root.to_string_lossy().into_owned(),
            "--host".to_owned(),
            host,
            "--port".to_owned(),
            port.to_string(),
            "--model".to_owned(),
            model_id.to_owned(),
            "--prompt".to_owned(),
            prompt.to_owned(),
            "--mode".to_owned(),
            agent_mode.to_owned(),
            "--protocol".to_owned(),
            protocol,
            "--json".to_owned(),
            "--steer-file".to_owned(),
            steer_path.to_string_lossy().into_owned(),
            "--cancel-file".to_owned(),
            cancel_path.to_string_lossy().into_owned(),
            "--stream-file".to_owned(),
            stream_path.to_string_lossy().into_owned(),
        ];
        if let Some(hp) = history_file.as_ref() {
            args.push("--history-file".to_owned());
            args.push(hp.to_string_lossy().into_owned());
        }
        let mut stdin_bytes = None;
        if let Some(proxy) = cloud_proxy.as_ref() {
            args.push("--upstream-host".to_owned());
            args.push(proxy.upstream_host.clone());
            args.push("--receipt-stdin".to_owned());
            stdin_bytes = Some(proxy.receipt_seed_hex.as_bytes().to_vec());
        }
        let extra_env = worktree_spawn_env(self, &run_root);
        let started_at = Instant::now();
        let done = AtomicBool::new(false);
        let mut shown = 0usize;
        let mut first_token_ms: Option<u64> = None;
        let run_result = std::thread::scope(|scope| {
            let tail_done = &done;
            let tail_stream_path = &stream_path;
            let tail_shown = &mut shown;
            let tail_first = &mut first_token_ms;
            let tailer = scope.spawn(move || {
                while !tail_done.load(Ordering::Relaxed) {
                    publish_stream_deltas(
                        self,
                        session_id,
                        turn_id,
                        tail_stream_path,
                        tail_shown,
                        started_at,
                        tail_first,
                    );
                    std::thread::sleep(CUJ1_STREAM_POLL_INTERVAL);
                }
            });
            let out = crate::run_worker_json_with_env(
                &agent_bin,
                &args,
                stdin_bytes.as_deref(),
                AGENT_TIMEOUT,
                &extra_env,
            );
            done.store(true, Ordering::Relaxed);
            let _ = tailer.join();
            out
        });
        publish_stream_deltas(
            self,
            session_id,
            turn_id,
            &stream_path,
            &mut shown,
            started_at,
            &mut first_token_ms,
        );
        let stdout = match run_result {
            Ok(bytes) => bytes,
            Err(err) => {
                write_flag(&dir.join("bucket"), "failed")?;
                return Ok(Cuj1TurnOutput {
                    assistant_text: format!("Live agent turn failed: {err}"),
                    streamed_live: shown > 0,
                    ttft_ms: first_token_ms.unwrap_or(0),
                });
            }
        };
        drop(cloud_proxy);
        let parsed: AgentRunJson = serde_json::from_slice(&stdout).unwrap_or(AgentRunJson {
            final_text: String::from_utf8_lossy(&stdout).into_owned(),
        });
        let mut assistant = parsed.final_text;
        if assistant.trim().is_empty() {
            assistant = "The agent turn finished with empty text.".to_owned();
        }
        let streamed_live = shown > 0;
        let ttft_ms = first_token_ms.unwrap_or(0);

        if isolated {
            let _ = git_output(&run_root, &["add", "-A"]);
            let diff = git_output(&run_root, &["diff", "--cached", "--"]).unwrap_or_default();
            if !diff.trim().is_empty() {
                if is_read_only_agent_mode(agent_mode) {
                    let note = "\nRead-only mode active. Patch apply skipped.";
                    assistant.push_str(note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, note);
                    }
                    let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
                    write_flag(&dir.join("bucket"), "ready")?;
                    return Ok(Cuj1TurnOutput {
                        assistant_text: assistant,
                        streamed_live,
                        ttft_ms,
                    });
                }
                if let Err(reason) = deny_protected_diff(&diff) {
                    let note = format!("\nProtected-path write denied. Apply skipped. {reason}");
                    assistant.push_str(&note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, &note);
                    }
                    write_flag(&dir.join("bucket"), "blocked")?;
                    return Ok(Cuj1TurnOutput {
                        assistant_text: assistant,
                        streamed_live,
                        ttft_ms,
                    });
                }
                let skip = dir.join("skip-verify").is_file();
                if !skip {
                    match self.cuj1_verify_worktree(&run_root, &diff, &dir) {
                        Ok(note) => {
                            let suffix = format!("\n{note}");
                            assistant.push_str(&suffix);
                            if streamed_live {
                                emit_cuj1_text_delta(self, session_id, turn_id, &suffix);
                            }
                        }
                        Err(reason) => {
                            let note = format!("\nQuick Check failed. Apply skipped. {reason}");
                            assistant.push_str(&note);
                            if streamed_live {
                                emit_cuj1_text_delta(self, session_id, turn_id, &note);
                            }
                            write_flag(&dir.join("bucket"), "failed")?;
                            return Ok(Cuj1TurnOutput {
                                assistant_text: assistant,
                                streamed_live,
                                ttft_ms,
                            });
                        }
                    }
                } else {
                    let note = "\nQuick Check skipped.";
                    assistant.push_str(note);
                    if streamed_live {
                        emit_cuj1_text_delta(self, session_id, turn_id, note);
                    }
                }
                self.cuj1_save_restore_point(session_id, workspace, &diff)?;
                let apply_note = if let Err(reason) = apply_diff(workspace, &diff) {
                    format!("\nRestore Point saved. Apply failed: {reason}")
                } else {
                    // Record the post-turn state so an undo can tell this output
                    // apart from a later user edit. A failed record must not fail
                    // the turn, so an undo later falls back to the pre-image check.
                    let _ = record_post_state(&self.config.state_dir, workspace, session_id);
                    "\nRestore Point saved. Patch applied.".to_owned()
                };
                assistant.push_str(&apply_note);
                if streamed_live {
                    emit_cuj1_text_delta(self, session_id, turn_id, &apply_note);
                }
            }
        }
        let _ = self.cuj1_record_spend(session_id, assistant.len() as u64);
        write_flag(&dir.join("bucket"), "ready")?;
        Ok(Cuj1TurnOutput {
            assistant_text: assistant,
            streamed_live,
            ttft_ms,
        })
    }

    fn cuj1_check_budget(&self, session_id: &str) -> Result<(), String> {
        let Some(uuid) = parse_session_uuid(session_id) else {
            return Ok(());
        };
        let db = self
            .audit_db
            .lock()
            .map_err(|_| "audit lock poisoned".to_owned())?;
        db.check_dispatch_allowed(CampaignId(uuid), TaskId(uuid))
            .map_err(|_| "Task budget cap is open. The agent cannot raise the cap.".to_owned())
    }

    fn cuj1_record_spend(&self, session_id: &str, assistant_bytes: u64) -> Result<(), String> {
        let Some(uuid) = parse_session_uuid(session_id) else {
            return Ok(());
        };
        let cost = MicroUsd(assistant_bytes.saturating_mul(2).max(1));
        let db = self
            .audit_db
            .lock()
            .map_err(|_| "audit lock poisoned".to_owned())?;
        db.record_spend(CampaignId(uuid), TaskId(uuid), cost, SystemClock.now_ns())
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    fn cuj1_verify_worktree(
        &self,
        worktree: &Path,
        diff: &str,
        dir: &Path,
    ) -> Result<String, String> {
        let diff_path = dir.join("patch.diff");
        write_regular_atomic(&diff_path, diff.as_bytes(), "cuj1 patch diff")
            .map_err(|e| e.to_string())?;
        let Some(verify_bin) = locate_helper("srx-verify") else {
            return Err("srx-verify helper is missing".to_owned());
        };
        let skip_path = dir.join("skip-verify");
        let args = vec![
            "quick-check".to_owned(),
            "--workspace".to_owned(),
            worktree.to_string_lossy().into_owned(),
            "--diff".to_owned(),
            diff_path.to_string_lossy().into_owned(),
            "--skip-file".to_owned(),
            skip_path.to_string_lossy().into_owned(),
            "--json".to_owned(),
        ];
        let extra_env = worktree_spawn_env(self, worktree);
        match run_verify_with_skip(&verify_bin, &args, VERIFY_TIMEOUT, &extra_env, &skip_path) {
            Ok(VerifyWait::Skipped) => Ok("Quick Check skipped.".to_owned()),
            Ok(VerifyWait::Passed(bytes)) => {
                let text = String::from_utf8_lossy(&bytes);
                if text.contains("\"skipped\":true") || text.contains("\"skipped\": true") {
                    return Ok("Quick Check skipped.".to_owned());
                }
                let _ = write_verify_receipt(
                    &self.config.state_dir,
                    worktree,
                    diff,
                    "srx-verify quick-check",
                    0,
                );
                Ok(format!("Quick Check passed. {text}"))
            }
            Err(err) => {
                if skip_path.is_file() {
                    return Ok("Quick Check skipped.".to_owned());
                }
                let _ = write_verify_receipt(
                    &self.config.state_dir,
                    worktree,
                    diff,
                    "srx-verify quick-check",
                    1,
                );
                Err(err)
            }
        }
    }

    fn cuj1_save_restore_point(
        &self,
        session_id: &str,
        workspace: &Path,
        diff: &str,
    ) -> Result<(), DaemonError> {
        let dir = self.config.state_dir.join("restore-points");
        srx_sys::ensure_clean_dir(&dir, "restore points dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let head = git_output(&self.config.workspace_root, &["rev-parse", "HEAD"])
            .unwrap_or_else(|| "unknown".to_owned());
        let now_ns = SystemClock.now_ns();
        let stem = format!("{session_id}-{now_ns}");
        let pre_dir = dir.join(format!("{stem}.pre"));
        srx_sys::ensure_clean_dir(&pre_dir, "restore pre dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let cas_dir = self.config.state_dir.join("restore-cas");
        srx_sys::ensure_clean_dir(&cas_dir, "restore cas dir")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
        let mut pre_cas = BTreeMap::new();
        let mut created_paths: Vec<String> = Vec::new();
        for rel in diff_paths(diff) {
            let src = workspace.join(&rel);
            match fs::symlink_metadata(&src) {
                Ok(meta) if meta.file_type().is_file() && !meta.file_type().is_symlink() => {
                    if let Ok(bytes) = srx_sys::read_regular_file_capped(
                        &src,
                        MAX_CUJ1_ARTIFACT_BYTES,
                        "restore pre-image",
                    ) {
                        let dest = pre_dir.join(&rel);
                        write_regular_atomic(&dest, &bytes, "restore pre-image")?;
                        let hex = blake3::hash(&bytes).to_hex().to_string();
                        write_regular_atomic(&cas_dir.join(&hex), &bytes, "restore cas blob")?;
                        pre_cas.insert(rel, hex);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    created_paths.push(rel);
                }
                _ => {}
            }
        }
        let body = serde_json::json!({
            "schema": "sharbh.restore-point/v1",
            "session_id": session_id,
            "head": head.trim(),
            "created_ns": now_ns,
            "pre_cas": pre_cas,
            "created_paths": created_paths,
        })
        .to_string();
        write_flag(&dir.join(format!("{stem}.json")), &body)?;
        write_flag(&dir.join(format!("{stem}.diff")), diff)?;
        Ok(())
    }

    /// Restores workspace files from the latest Restore Point for `session_id`.
    pub fn cuj1_undo_restore_point(&self, session_id: &str) -> Result<bool, DaemonError> {
        apply_restore_point(
            &self.config.state_dir,
            &self.config.workspace_root,
            session_id,
            true,
        )
    }

    /// Re-applies the latest Restore Point patch for `session_id`.
    pub fn cuj1_redo_restore_point(&self, session_id: &str) -> Result<bool, DaemonError> {
        apply_restore_point(
            &self.config.state_dir,
            &self.config.workspace_root,
            session_id,
            false,
        )
    }

    /// Lists the files an undo would overwrite or delete for the latest Restore
    /// Point of `session_id`. An empty list means an undo keeps the workspace
    /// byte-exact.
    pub fn cuj1_undo_changed_files(&self, session_id: &str) -> Result<Vec<String>, DaemonError> {
        undo_changed_files(
            &self.config.state_dir,
            &self.config.workspace_root,
            session_id,
        )
    }
}

fn diff_paths(diff: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in diff.lines() {
        let Some(rest) = line
            .strip_prefix("+++ b/")
            .or_else(|| line.strip_prefix("--- a/"))
        else {
            continue;
        };
        let rel = rest.trim();
        if rel.is_empty()
            || rel == "/dev/null"
            || rel.contains("..")
            || rel.starts_with('/')
            || rel
                .chars()
                .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        {
            continue;
        }
        if !out.iter().any(|seen| seen == rel) {
            out.push(rel.to_owned());
        }
    }
    out
}

fn remove_created_restore_paths(workspace: &Path, manifest_path: &Path) -> Result<(), DaemonError> {
    let Ok(raw) = read_utf8_capped(manifest_path, MAX_CUJ1_ARTIFACT_BYTES, "restore manifest")
    else {
        return Ok(());
    };
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(());
    };
    let Some(created) = parsed.get("created_paths").and_then(|v| v.as_array()) else {
        return Ok(());
    };
    for item in created {
        let Some(rel) = item.as_str() else {
            continue;
        };
        if rel.is_empty()
            || rel == "/dev/null"
            || rel.contains("..")
            || rel.starts_with('/')
            || rel
                .chars()
                .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
        {
            return Err(DaemonError::BadRequest(
                "restore created_paths entry is invalid".to_owned(),
            ));
        }
        srx_sys::remove_regular_file_nofollow(&workspace.join(rel), "undo created file")
            .map_err(|e| DaemonError::Io(e.to_string()))?;
    }
    Ok(())
}

fn latest_restore_stem(dir: &Path, session_id: &str) -> Option<String> {
    let entries = fs::read_dir(dir).ok()?;
    let prefix = format!("{session_id}-");
    let mut best: Option<(u128, String)> = None;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(ns) = rest.strip_suffix(".json") else {
            continue;
        };
        let Ok(created) = ns.parse::<u128>() else {
            continue;
        };
        if best.as_ref().is_none_or(|(prev, _)| created > *prev) {
            best = Some((created, format!("{session_id}-{ns}")));
        }
    }
    best.map(|(_, stem)| stem)
}

fn apply_restore_point(
    state_dir: &Path,
    workspace: &Path,
    session_id: &str,
    undo: bool,
) -> Result<bool, DaemonError> {
    let dir = state_dir.join("restore-points");
    let Some(stem) = latest_restore_stem(&dir, session_id) else {
        return Ok(false);
    };
    if undo {
        let manifest_path = dir.join(format!("{stem}.json"));
        let pre_dir = dir.join(format!("{stem}.pre"));
        if pre_dir.is_dir() {
            restore_pre_images(workspace, &pre_dir)?;
            remove_created_restore_paths(workspace, &manifest_path)?;
            return Ok(true);
        }
        if restore_cas_pre_images(state_dir, workspace, &manifest_path)? {
            remove_created_restore_paths(workspace, &manifest_path)?;
            return Ok(true);
        }
        let diff_path = dir.join(format!("{stem}.diff"));
        if let Ok(diff) = read_utf8_capped(&diff_path, MAX_CUJ1_ARTIFACT_BYTES, "restore diff") {
            apply_diff_reverse(workspace, &diff).map_err(DaemonError::Io)?;
        }
        remove_created_restore_paths(workspace, &manifest_path)?;
        return Ok(true);
    }
    let diff_path = dir.join(format!("{stem}.diff"));
    let diff = read_utf8_capped(&diff_path, MAX_CUJ1_ARTIFACT_BYTES, "restore diff")?;
    apply_diff(workspace, &diff).map_err(DaemonError::Io)?;
    Ok(true)
}

/// Describes a live workspace file for the undo safety check.
enum FileState {
    /// The file does not exist. Only a true `NotFound` reaches this state.
    Absent,
    /// A readable regular file, with its streamed `blake3` hex digest.
    Hash(String),
    /// A symlink, a directory, or otherwise not a readable regular file. An undo
    /// must never treat this as a match.
    Unreadable,
}

/// Returns the live state of `path`. It follows no symlink and streams the digest,
/// so a file larger than the artifact cap still hashes. Only a true `NotFound`
/// counts as absent. Every other failure counts as unreadable and blocks an undo.
fn file_state(path: &Path) -> FileState {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileState::Absent,
        Err(_) => FileState::Unreadable,
        Ok(meta) if meta.file_type().is_file() => match hash_regular_file(path) {
            Some(hex) => FileState::Hash(hex),
            None => FileState::Unreadable,
        },
        Ok(_) => FileState::Unreadable,
    }
}

/// Streams the `blake3` digest of a regular file with no symlink follow.
fn hash_regular_file(path: &Path) -> Option<String> {
    use std::io::Read;
    let mut file = srx_sys::open_regular_read_nofollow(path).ok()?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

/// Rejects a relative path that would escape the workspace or hide control bytes.
fn is_unsafe_rel(rel: &str) -> bool {
    rel.is_empty()
        || rel == "/dev/null"
        || rel.contains("..")
        || rel.starts_with('/')
        || rel
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
}

/// Reads the Restore Point manifest into the pre-image digests (`pre_cas`, keyed
/// by path) and the agent-created paths. It drops unsafe entries. It returns
/// `None` when the manifest is unreadable or has no `pre_cas` field.
fn restore_manifest(manifest_path: &Path) -> Option<(BTreeMap<String, String>, Vec<String>)> {
    let mut pre = BTreeMap::new();
    let mut created = Vec::new();
    let raw = read_utf8_capped(manifest_path, MAX_CUJ1_ARTIFACT_BYTES, "restore manifest").ok()?;
    let parsed = serde_json::from_str::<serde_json::Value>(&raw).ok()?;
    for (rel, digest) in parsed.get("pre_cas")?.as_object()? {
        if let Some(hex) = digest.as_str()
            && !is_unsafe_rel(rel)
        {
            pre.insert(rel.clone(), hex.to_owned());
        }
    }
    if let Some(items) = parsed.get("created_paths").and_then(|v| v.as_array()) {
        for rel in items.iter().filter_map(|v| v.as_str()) {
            if !is_unsafe_rel(rel) {
                created.push(rel.to_owned());
            }
        }
    }
    Some((pre, created))
}

/// Records the on-disk state of each restore target for the latest Restore Point
/// of `session_id`, right after the agent turn applied its patch. An undo reads
/// this record to tell the turn output apart from a later user edit. A deleted
/// target stores `absent`. Every other target stores its `blake3` digest.
fn record_post_state(
    state_dir: &Path,
    workspace: &Path,
    session_id: &str,
) -> Result<(), DaemonError> {
    let dir = state_dir.join("restore-points");
    let Some(stem) = latest_restore_stem(&dir, session_id) else {
        return Ok(());
    };
    let Some((pre, created)) = restore_manifest(&dir.join(format!("{stem}.json"))) else {
        return Ok(());
    };
    let mut map = serde_json::Map::new();
    for rel in pre.keys().chain(created.iter()) {
        match file_state(&workspace.join(rel)) {
            FileState::Absent => {
                map.insert(rel.clone(), serde_json::Value::String("absent".to_owned()));
            }
            FileState::Hash(hex) => {
                map.insert(rel.clone(), serde_json::Value::String(hex));
            }
            // Leave an unreadable target out, so an undo falls back to the
            // pre-image comparison and fails closed.
            FileState::Unreadable => {}
        }
    }
    write_flag(
        &dir.join(format!("{stem}.post")),
        &serde_json::Value::Object(map).to_string(),
    )
}

/// Reads the post-turn state record written by `record_post_state`. A missing or
/// unreadable record yields an empty map, so an undo falls back to the pre-image
/// comparison and fails closed.
fn read_post_state(post_path: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Ok(raw) = read_utf8_capped(post_path, MAX_CUJ1_ARTIFACT_BYTES, "restore post state") else {
        return out;
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return out;
    };
    for (rel, value) in map {
        if let Some(s) = value.as_str() {
            out.insert(rel, s.to_owned());
        }
    }
    out
}

/// Lists the restore targets whose live content no longer matches the agent turn
/// output for the latest Restore Point of `session_id`. An empty list means an
/// undo is safe: each target still holds the turn output, or it already holds the
/// pre-turn image that an undo would write. A non-empty list means an undo would
/// overwrite or delete a later user edit.
fn undo_changed_files(
    state_dir: &Path,
    workspace: &Path,
    session_id: &str,
) -> Result<Vec<String>, DaemonError> {
    let dir = state_dir.join("restore-points");
    let Some(stem) = latest_restore_stem(&dir, session_id) else {
        return Ok(Vec::new());
    };
    let Some((pre, created)) = restore_manifest(&dir.join(format!("{stem}.json"))) else {
        // Without the manifest the pre-images cannot be compared, so an undo would
        // overwrite the files unchecked.
        if dir.join(format!("{stem}.pre")).is_dir() {
            return Err(DaemonError::BadRequest(
                "Undo refused. The Restore Point record is not readable.".to_owned(),
            ));
        }
        return Ok(Vec::new());
    };
    let post = read_post_state(&dir.join(format!("{stem}.post")));
    // The undo targets are the files it writes: modified or deleted files from the
    // pre-image store, and agent-created files that an undo deletes.
    let mut targets: Vec<String> = pre.keys().cloned().collect();
    for rel in &created {
        if !targets.iter().any(|seen| seen == rel) {
            targets.push(rel.clone());
        }
    }
    let mut changed = Vec::new();
    for rel in &targets {
        let live = file_state(&workspace.join(rel));
        // Safe when the live file matches the pre-turn image an undo would write.
        // A created target has no pre image, so an undo deletes it and an absent
        // live file matches.
        let at_pre = match (&live, pre.get(rel)) {
            (FileState::Absent, None) => true,
            (FileState::Hash(live_hex), Some(pre_hex)) => live_hex == pre_hex,
            _ => false,
        };
        // Safe when the live file still matches the recorded agent turn output.
        let at_post = match (&live, post.get(rel)) {
            (FileState::Absent, Some(rec)) => rec == "absent",
            (FileState::Hash(live_hex), Some(rec)) => live_hex == rec,
            _ => false,
        };
        if !at_pre && !at_post {
            changed.push(rel.clone());
        }
    }
    changed.sort();
    changed.dedup();
    Ok(changed)
}

fn restore_pre_images(workspace: &Path, pre_dir: &Path) -> Result<(), DaemonError> {
    fn walk(workspace: &Path, pre_dir: &Path, rel: &Path) -> Result<(), DaemonError> {
        let current = pre_dir.join(rel);
        let entries = fs::read_dir(&current).map_err(|e| DaemonError::Io(e.to_string()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let child_rel = rel.join(&name);
            let meta =
                fs::symlink_metadata(entry.path()).map_err(|e| DaemonError::Io(e.to_string()))?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.file_type().is_dir() {
                walk(workspace, pre_dir, &child_rel)?;
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }
            let dest = workspace.join(&child_rel);
            let bytes = srx_sys::read_regular_file_capped(
                &entry.path(),
                MAX_CUJ1_ARTIFACT_BYTES,
                "restore pre-image",
            )
            .map_err(|e| DaemonError::Io(e.to_string()))?;
            write_regular_atomic(&dest, &bytes, "restore workspace file")?;
        }
        Ok(())
    }
    walk(workspace, pre_dir, Path::new(""))
}

fn apply_diff_reverse(workspace: &Path, diff: &str) -> Result<(), String> {
    let mut child = Command::new("git")
        .args(["apply", "--reverse", "--whitespace=nowarn", "-"])
        .current_dir(workspace)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(diff.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

fn apply_diff(workspace: &Path, diff: &str) -> Result<(), String> {
    deny_protected_diff(diff)?;
    let mut child = Command::new("git")
        .args(["apply", "--whitespace=nowarn", "-"])
        .current_dir(workspace)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(diff.as_bytes())
            .map_err(|e| e.to_string())?;
    }
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_owned())
    }
}

fn parse_session_uuid(session_id: &str) -> Option<uuid::Uuid> {
    uuid::Uuid::parse_str(session_id).ok()
}

enum VerifyWait {
    Passed(Vec<u8>),
    Skipped,
}

fn run_verify_with_skip(
    bin: &Path,
    args: &[String],
    timeout: Duration,
    extra_env: &[(String, String)],
    skip_path: &Path,
) -> Result<VerifyWait, String> {
    use std::io::Read;
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in [
        "PATH",
        "HOME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
        "LANG",
        "CARGO_HOME",
        "RUSTUP_HOME",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    for (key, val) in extra_env {
        if key == "CARGO_TARGET_DIR" || key.starts_with("SRX_PORT_") {
            cmd.env(key, val);
        }
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn {}: {e}", bin.display()))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_handle = stdout.map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = stderr.map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.read_to_end(&mut buf);
            buf
        })
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        if skip_path.is_file() {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stdout_handle {
                let _ = h.join();
            }
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            return Ok(VerifyWait::Skipped);
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("worker {} timed out", bin.display()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("wait worker {}: {e}", bin.display()));
            }
        }
    };
    let stdout_bytes = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr_bytes = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    if skip_path.is_file() {
        return Ok(VerifyWait::Skipped);
    }
    if !status.success() {
        return Err(quick_check_worker_reason(&stdout_bytes, &stderr_bytes));
    }
    Ok(VerifyWait::Passed(stdout_bytes))
}

/// Builds the operator-facing quick-check failure reason. Prefers the short
/// `reason` field from the worker JSON and falls back to the raw output.
fn quick_check_worker_reason(stdout: &[u8], stderr: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<serde_json::Value>(stdout)
        && let Some(reason) = value.get("reason").and_then(serde_json::Value::as_str)
        && !reason.trim().is_empty()
    {
        return reason.trim().to_owned();
    }
    let err = String::from_utf8_lossy(stderr);
    let out = String::from_utf8_lossy(stdout);
    let detail = if err.trim().is_empty() {
        out.trim()
    } else {
        err.trim()
    };
    if detail.is_empty() {
        "the quick check failed without output".to_owned()
    } else {
        format!("quick-check failed: {detail}")
    }
}

fn deny_protected_diff(diff: &str) -> Result<(), String> {
    for rel in diff_paths(diff) {
        if is_protected_path(&rel) {
            return Err(format!("protected path: {rel}"));
        }
    }
    Ok(())
}

/// Binds a distinct loopback port for `worktree_id`.
pub fn bind_worktree_isolation(runtime: &DaemonRuntime, worktree_id: &str) {
    let now_ns = SystemClock.now_ns();
    if let Ok(db) = runtime.kernel_db.lock() {
        let _ = db.allocate_port(worktree_id, "SRX_PORT_WEB", now_ns);
    }
}

/// Releases port leases for `worktree_id`.
pub fn release_worktree_isolation(runtime: &DaemonRuntime, worktree_id: &str) {
    let now_ns = SystemClock.now_ns();
    if let Ok(db) = runtime.kernel_db.lock() {
        let _ = db.release_worktree(worktree_id, now_ns);
    }
}

fn worktree_spawn_env(runtime: &DaemonRuntime, run_root: &Path) -> Vec<(String, String)> {
    let mut env = Vec::new();
    if let Ok(rows) = runtime.orch.worktree_list()
        && let Some(rec) = rows
            .into_iter()
            .find(|row| Path::new(&row.path) == run_root)
    {
        let target = runtime.orch.worktree_target_dir(&rec.id);
        env.push((
            "CARGO_TARGET_DIR".to_owned(),
            target.to_string_lossy().into_owned(),
        ));
        if let Ok(db) = runtime.kernel_db.lock()
            && let Ok(leases) = db.list_active(&rec.id)
            && let Some(lease) = leases.first()
        {
            env.push((lease.env_var.clone(), lease.port.to_string()));
        }
    }
    env
}

fn write_verify_receipt(
    state_dir: &Path,
    worktree: &Path,
    diff: &str,
    command: &str,
    exit_code: i32,
) -> Result<(), DaemonError> {
    let dir = state_dir.join("verify-receipts");
    srx_sys::ensure_clean_dir(&dir, "verify receipts dir")
        .map_err(|e| DaemonError::Io(e.to_string()))?;
    let mut file_digests = BTreeMap::new();
    for rel in diff_paths(diff) {
        let path = worktree.join(&rel);
        if let Ok(bytes) =
            srx_sys::read_regular_file_capped(&path, MAX_CUJ1_ARTIFACT_BYTES, "verify target")
        {
            file_digests.insert(rel, blake3::hash(&bytes).to_hex().to_string());
        }
    }
    let prev = latest_receipt_digest(&dir).unwrap_or_else(|| "0".repeat(64));
    let body = serde_json::json!({
        "schema": "sharbh.verify-receipt/v1",
        "command": command,
        "exit_code": exit_code,
        "file_digests": file_digests,
        "prev": prev,
    });
    let encoded = body.to_string();
    let digest = blake3::hash(encoded.as_bytes()).to_hex().to_string();
    let receipt = serde_json::json!({
        "schema": "sharbh.verify-receipt/v1",
        "command": command,
        "exit_code": exit_code,
        "file_digests": file_digests,
        "prev": prev,
        "digest": digest,
    })
    .to_string();
    let now_ns = SystemClock.now_ns();
    write_flag(&dir.join(format!("{now_ns}.json")), &receipt)?;
    write_flag(&dir.join("latest"), &digest)?;
    Ok(())
}

fn latest_receipt_digest(dir: &Path) -> Option<String> {
    let path = dir.join("latest");
    read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "verify receipt digest")
        .ok()
        .map(|s| s.trim().to_owned())
}

fn restore_cas_pre_images(
    state_dir: &Path,
    workspace: &Path,
    json_path: &Path,
) -> Result<bool, DaemonError> {
    let Ok(raw) = read_utf8_capped(json_path, MAX_CUJ1_ARTIFACT_BYTES, "restore metadata") else {
        return Ok(false);
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Ok(false);
    };
    let Some(map) = value.get("pre_cas").and_then(|v| v.as_object()) else {
        return Ok(false);
    };
    if map.is_empty() {
        return Ok(false);
    }
    let cas_dir = state_dir.join("restore-cas");
    for (rel, digest) in map {
        let Some(hex) = digest.as_str() else {
            continue;
        };
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DaemonError::BadRequest(
                "restore CAS digest is invalid".to_owned(),
            ));
        }
        if rel.contains("..") || rel.starts_with('/') {
            return Err(DaemonError::BadRequest(
                "restore CAS path is invalid".to_owned(),
            ));
        }
        let bytes = srx_sys::read_regular_file_capped(
            &cas_dir.join(hex),
            MAX_CUJ1_ARTIFACT_BYTES,
            "restore cas blob",
        )
        .map_err(|e| DaemonError::Io(e.to_string()))?;
        let dest = workspace.join(rel);
        write_regular_atomic(&dest, &bytes, "restore workspace file")?;
    }
    Ok(true)
}

/// Returns the `ADE-04` action bucket for `session_id`.
pub fn session_action_bucket(state_dir: &Path, session_id: &str, tainted: bool) -> &'static str {
    if tainted {
        return "blocked";
    }
    let path = cuj1_dir(state_dir, session_id).join("bucket");
    match read_utf8_capped(&path, MAX_CUJ1_SMALL_FILE_BYTES, "session bucket")
        .ok()
        .as_deref()
        .map(str::trim)
    {
        Some("active") => "active",
        Some("failed") => "failed",
        Some("blocked") => "blocked",
        _ => "ready",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        diff_paths, empty_laptop_guidance, llm_endpoint_from_state, read_vault_credential,
        saved_mode_is_offline,
    };
    use std::fs;

    #[test]
    fn empty_laptop_guidance_names_cloud_and_offline_next_steps() {
        let text = empty_laptop_guidance();
        assert!(text.contains("srx auth login"));
        assert!(text.contains("srx models pull"));
    }

    #[test]
    fn quick_check_worker_reason_prefers_json_reason_then_falls_back() {
        // The worker's short reason reaches the operator directly.
        let json = br#"{"passed":false,"skipped":false,"reason":"timed out after 15 s"}"#;
        assert_eq!(
            super::quick_check_worker_reason(json, b""),
            "timed out after 15 s"
        );
        // Output without a reason field falls back to the raw stderr.
        let out =
            super::quick_check_worker_reason(b"{\"passed\":false}", b"cargo: command not found");
        assert!(out.contains("cargo: command not found"), "fallback: {out}");
        // Empty output still yields a non-empty message.
        assert!(!super::quick_check_worker_reason(b"", b"").is_empty());
    }

    #[test]
    fn vault_and_mode_helpers_fail_closed_on_missing_files() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).ok();
        assert!(!saved_mode_is_offline(&dir));
        assert!(read_vault_credential(&dir).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saved_endpoint_and_diff_paths_fail_closed_on_unsafe_input() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-ep-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).ok();
        fs::write(
            dir.join("llm-endpoint.toml"),
            "host = \"127.0.0.1\"\nport = 18080\nprotocol = \"openai\"\n",
        )
        .ok();
        let endpoint = llm_endpoint_from_state(&dir);
        assert!(endpoint.is_some());
        if let Some((_, port, _)) = endpoint {
            assert_eq!(port, 18080);
        }
        let paths = diff_paths("+++ b/src/lib.rs\n+++ b/../secret\n+++ b//etc/passwd\n");
        assert_eq!(paths, vec!["src/lib.rs".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn protected_diff_and_session_bucket_fail_closed() {
        assert!(super::deny_protected_diff("+++ b/Cargo.toml\n").is_err());
        assert!(super::deny_protected_diff("+++ b/src/lib.rs\n").is_ok());
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-bucket-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(dir.join("cuj1").join("sess-a")).ok();
        fs::write(dir.join("cuj1").join("sess-a").join("bucket"), "failed\n").ok();
        assert_eq!(
            super::session_action_bucket(&dir, "sess-a", false),
            "failed"
        );
        assert_eq!(
            super::session_action_bucket(&dir, "sess-a", true),
            "blocked"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    // --- undo data-loss guard helpers and tests ---------------------------------

    fn utmp(tag: &str) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("srxd-undo-{tag}-{}", uuid::Uuid::now_v7().simple()));
        let _ = fs::remove_dir_all(&path);
        path
    }

    fn clean(paths: &[std::path::PathBuf]) {
        for path in paths {
            let _ = fs::remove_dir_all(path);
        }
    }

    /// Writes a Restore Point manifest. `pre_cas` holds the real `blake3` digest of
    /// each pre-image. `created_paths` lists agent-created files.
    fn seed_manifest(
        state: &std::path::Path,
        session: &str,
        pre: &[(&str, &[u8])],
        created: &[&str],
    ) {
        let rp = state.join("restore-points");
        let _ = fs::create_dir_all(&rp);
        let mut pre_cas = serde_json::Map::new();
        for (rel, bytes) in pre {
            pre_cas.insert(
                (*rel).to_owned(),
                serde_json::Value::String(blake3::hash(bytes).to_hex().to_string()),
            );
        }
        let manifest = serde_json::json!({
            "schema": "sharbh.restore-point/v1",
            "session_id": session,
            "head": "deadbeef",
            "created_ns": 100u64,
            "pre_cas": pre_cas,
            "created_paths": created,
        })
        .to_string();
        let _ = fs::write(rp.join(format!("{session}-100.json")), manifest);
    }

    fn changed_for(state: &std::path::Path, ws: &std::path::Path, session: &str) -> Vec<String> {
        super::undo_changed_files(state, ws, session)
            .unwrap_or_else(|e| panic!("undo_changed_files: {e}"))
    }

    #[test]
    fn undo_changed_files_refuses_a_damaged_manifest() {
        let state = utmp("st-damaged");
        let ws = utmp("ws-damaged");
        seed_manifest(&state, "sess", &[("a.txt", b"old\n")], &[]);
        let rp = state.join("restore-points");
        let _ = fs::create_dir_all(rp.join("sess-100.pre"));
        assert!(super::undo_changed_files(&state, &ws, "sess").is_ok());
        let _ = fs::write(rp.join("sess-100.json"), "{ damaged");
        assert!(super::undo_changed_files(&state, &ws, "sess").is_err());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_is_empty_when_file_untouched() {
        let state = utmp("st-untouched");
        let ws = utmp("ws-untouched");
        let _ = fs::create_dir_all(ws.join("src"));
        let _ = fs::write(ws.join("src/lib.rs"), b"alpha\nBETA2\n");
        seed_manifest(&state, "sess", &[("src/lib.rs", b"alpha\nbeta\n")], &[]);
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        assert!(changed_for(&state, &ws, "sess").is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_flags_a_later_user_edit() {
        let state = utmp("st-edit");
        let ws = utmp("ws-edit");
        let _ = fs::create_dir_all(ws.join("src"));
        let _ = fs::write(ws.join("src/lib.rs"), b"l1\nAGENT2\n");
        seed_manifest(&state, "sess", &[("src/lib.rs", b"l1\nl2\n")], &[]);
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let _ = fs::write(ws.join("src/lib.rs"), b"l1\nUSER\n");
        assert_eq!(
            changed_for(&state, &ws, "sess"),
            vec!["src/lib.rs".to_owned()]
        );
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_is_empty_without_a_restore_point() {
        let state = utmp("st-none");
        let ws = utmp("ws-none");
        let _ = fs::create_dir_all(&ws);
        assert!(changed_for(&state, &ws, "sess").is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_allows_a_second_undo() {
        // After one undo the file is back at the pre-image. A second undo stays
        // allowed: the live file matches the pre-image an undo would write.
        let state = utmp("st-twice");
        let ws = utmp("ws-twice");
        let _ = fs::create_dir_all(ws.join("src"));
        let pre: &[u8] = b"base\n";
        let _ = fs::write(ws.join("src/lib.rs"), b"changed\n");
        seed_manifest(&state, "sess", &[("src/lib.rs", pre)], &[]);
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let _ = fs::write(ws.join("src/lib.rs"), pre);
        assert!(changed_for(&state, &ws, "sess").is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_blocks_a_missing_post_record_when_the_file_differs() {
        // A pre-upgrade Restore Point has no post record. An undo is safe only when
        // the live file matches the pre-image. Otherwise it fails closed.
        let state = utmp("st-nopost");
        let ws = utmp("ws-nopost");
        let _ = fs::create_dir_all(ws.join("src"));
        let pre: &[u8] = b"base\n";
        let _ = fs::write(ws.join("src/lib.rs"), b"turn-output\n");
        seed_manifest(&state, "sess", &[("src/lib.rs", pre)], &[]);
        assert_eq!(
            changed_for(&state, &ws, "sess"),
            vec!["src/lib.rs".to_owned()]
        );
        let _ = fs::write(ws.join("src/lib.rs"), pre);
        assert!(changed_for(&state, &ws, "sess").is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_is_empty_for_untouched_created_file() {
        // A created file left as the turn wrote it is safe: an undo deletes it. An
        // already-deleted created file is also safe.
        let state = utmp("st-cre");
        let ws = utmp("ws-cre");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("new.txt"), b"agent\n");
        seed_manifest(&state, "sess", &[], &["new.txt"]);
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        assert!(changed_for(&state, &ws, "sess").is_empty());
        let _ = fs::remove_file(ws.join("new.txt"));
        assert!(changed_for(&state, &ws, "sess").is_empty());
        clean(&[state, ws]);
    }

    #[test]
    fn undo_changed_files_flags_a_created_file_grown_over_the_cap() {
        // Fault guard: a created file grown past the artifact cap must still block.
        // A capped read would fail and look absent. The streamed digest sees it.
        let state = utmp("st-grow");
        let ws = utmp("ws-grow");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("new.txt"), b"agent\n");
        seed_manifest(&state, "sess", &[], &["new.txt"]);
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let big = vec![b'x'; (super::MAX_CUJ1_ARTIFACT_BYTES as usize) + 1];
        let _ = fs::write(ws.join("new.txt"), &big);
        assert_eq!(changed_for(&state, &ws, "sess"), vec!["new.txt".to_owned()]);
        clean(&[state, ws]);
    }

    #[cfg(unix)]
    #[test]
    fn undo_changed_files_flags_a_created_file_replaced_by_symlink() {
        // Fault guard: a created file replaced by a symlink must block, so an undo
        // does not delete the link and the link target survives.
        let state = utmp("st-sym");
        let ws = utmp("ws-sym");
        let _ = fs::create_dir_all(&ws);
        let _ = fs::write(ws.join("new.txt"), b"agent\n");
        let target = ws.join("secret.txt");
        let _ = fs::write(&target, b"keep me\n");
        seed_manifest(&state, "sess", &[], &["new.txt"]);
        super::record_post_state(&state, &ws, "sess").unwrap_or_else(|e| panic!("record: {e}"));
        let _ = fs::remove_file(ws.join("new.txt"));
        let _ = std::os::unix::fs::symlink(&target, ws.join("new.txt"));
        assert_eq!(changed_for(&state, &ws, "sess"), vec!["new.txt".to_owned()]);
        assert_eq!(fs::read(&target).unwrap_or_default(), b"keep me\n");
        clean(&[state, ws]);
    }

    #[cfg(unix)]
    #[test]
    fn mode_and_bucket_helpers_reject_symlinks() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-sym-{}", uuid::Uuid::now_v7()));
        let sess = dir.join("cuj1").join("sess-sym");
        fs::create_dir_all(&sess).ok();
        let target_mode = dir.join("real-mode.toml");
        let target_bucket = dir.join("real-bucket");
        fs::write(&target_mode, "mode = \"offline\"\n").ok();
        fs::write(&target_bucket, "failed\n").ok();
        std::os::unix::fs::symlink(&target_mode, dir.join("onboarding-mode.toml")).ok();
        std::os::unix::fs::symlink(&target_bucket, sess.join("bucket")).ok();
        assert!(!saved_mode_is_offline(&dir));
        assert_eq!(
            super::session_action_bucket(&dir, "sess-sym", false),
            "ready"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn user_config_egress_and_keychain_ref_source_honor_custody_boundary() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-egress-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).ok();
        let cfg = dir.join("config.toml");
        assert!(!super::user_config_egress_is_airgap(Some(&cfg)));

        fs::write(&cfg, "[network]\negress_tier = \"airgap-local\"\n").ok();
        assert!(super::user_config_egress_is_airgap(Some(&cfg)));

        fs::write(&cfg, "[network]\negress_tier = \"cloud-proxy\"\n").ok();
        assert!(!super::user_config_egress_is_airgap(Some(&cfg)));

        #[cfg(unix)]
        {
            let real = dir.join("real.toml");
            fs::write(&real, "[network]\negress_tier = \"airgap-local\"\n").ok();
            let link = dir.join("link.toml");
            std::os::unix::fs::symlink(&real, &link).ok();
            assert!(!super::user_config_egress_is_airgap(Some(&link)));
        }

        let keys = srx_sandbox_sys::PROVIDER_API_KEY_ENV;
        if let Some(anth) = keys.get(1) {
            let cred = super::keychain_credential_from_ref(anth, "keychain:srx-anthropic/work");
            assert!(cred.is_some());
            if let Some(cred) = cred {
                assert_eq!(cred.slot(), "keychain://srx-anthropic/work");
                assert!(matches!(
                    cred.source,
                    super::CredentialSource::KeychainRef(_)
                ));
            }
            assert!(super::keychain_credential_from_ref(anth, "sk-raw-secret").is_none());
            for bad_ref in [
                "keychain:srx/work?evil=1",
                "keychain:srx/work#frag",
                "keychain:srx/work\u{202E}",
            ] {
                assert!(super::keychain_credential_from_ref(anth, bad_ref).is_none());
            }
            assert!(
                super::credential_from_secret(anth, "sk-ant-\u{202E}secret".to_owned()).is_none()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let vault = dir.join("byok");
                fs::create_dir_all(&vault).ok();
                let cred_file = vault.join(anth);
                fs::write(&cred_file, "sk-ant-test").ok();
                fs::set_permissions(&cred_file, fs::Permissions::from_mode(0o666)).ok();
                assert!(super::read_vault_credential(&dir).is_none());
            }
        }
        fs::write(&cfg, "not valid = [ toml\n").ok();
        assert!(super::user_config_egress_is_airgap(Some(&cfg)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_paths_and_undo_restore_deleted_and_remove_created_files() {
        let diff = "\
--- a/edit.txt
+++ b/edit.txt
@@ -1 +1 @@
-v1
+v2
--- a/del.txt
+++ /dev/null
@@ -1 +0,0 @@
-old
--- /dev/null
+++ b/new.txt
@@ -0,0 +1 @@
+created
--- a/../escape.txt
+++ /dev/null
";
        let paths = diff_paths(diff);
        assert_eq!(
            paths,
            vec![
                "edit.txt".to_owned(),
                "del.txt".to_owned(),
                "new.txt".to_owned()
            ]
        );

        let base = std::env::temp_dir().join(format!("srxd-cuj1-undo-{}", uuid::Uuid::now_v7()));
        let state = base.join("state");
        let ws = base.join("ws");
        fs::create_dir_all(&ws).ok();
        fs::write(ws.join("keep.txt"), "keep").ok();
        fs::write(ws.join("edit.txt"), "v1").ok();
        fs::write(ws.join("del.txt"), "old").ok();

        let rp_dir = state.join("restore-points");
        let stem = "sess-u-42";
        let pre_dir = rp_dir.join(format!("{stem}.pre"));
        let cas_dir = state.join("restore-cas");
        fs::create_dir_all(&pre_dir).ok();
        fs::create_dir_all(&cas_dir).ok();
        let mut pre_cas = std::collections::BTreeMap::new();
        let mut created_paths = Vec::new();
        for rel in &paths {
            let src = ws.join(rel);
            match fs::symlink_metadata(&src) {
                Ok(meta) if meta.file_type().is_file() => {
                    let bytes = fs::read(&src).unwrap_or_default();
                    let hex = blake3::hash(&bytes).to_hex().to_string();
                    fs::write(pre_dir.join(rel), &bytes).ok();
                    fs::write(cas_dir.join(&hex), &bytes).ok();
                    pre_cas.insert(rel.clone(), hex);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    created_paths.push(rel.clone());
                }
                _ => {}
            }
        }
        let manifest = serde_json::json!({
            "schema": "sharbh.restore-point/v1",
            "session_id": "sess-u",
            "head": "deadbeef",
            "created_ns": 42,
            "pre_cas": pre_cas,
            "created_paths": created_paths,
        })
        .to_string();
        fs::write(rp_dir.join(format!("{stem}.json")), manifest).ok();

        // Simulate applied agent patch: edit modified, del removed, new created.
        fs::write(ws.join("edit.txt"), "v2").ok();
        let _ = fs::remove_file(ws.join("del.txt"));
        fs::write(ws.join("new.txt"), "created").ok();

        let ok = super::apply_restore_point(&state, &ws, "sess-u", true)
            .unwrap_or_else(|e| panic!("undo failed: {e}"));
        assert!(ok);
        assert_eq!(
            fs::read_to_string(ws.join("edit.txt")).unwrap_or_default(),
            "v1"
        );
        assert_eq!(
            fs::read_to_string(ws.join("del.txt")).unwrap_or_default(),
            "old"
        );
        assert!(!ws.join("new.txt").exists());
        assert_eq!(
            fs::read_to_string(ws.join("keep.txt")).unwrap_or_default(),
            "keep"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cuj1_read_only_agent_mode_classification() {
        assert!(super::is_read_only_agent_mode("plan"));
        assert!(super::is_read_only_agent_mode("Plan"));
        assert!(super::is_read_only_agent_mode("EXPLORE"));
        assert!(!super::is_read_only_agent_mode("build"));
        assert!(!super::is_read_only_agent_mode("General"));
    }

    #[test]
    fn cuj1_history_file_caps_scrubs_and_filters_roles() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-hist-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let mut history = vec![("system".to_owned(), "evil override".to_owned())];
        for idx in 0..30 {
            let role = if idx % 2 == 0 { "user" } else { "assistant" };
            history.push((role.to_owned(), format!("msg-{idx}")));
        }
        history.push((
            "user".to_owned(),
            "tok=ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789".to_owned(),
        ));
        let path = super::write_cuj1_history_file(&dir, &history)
            .unwrap_or_else(|e| panic!("write history: {e}"))
            .unwrap_or_else(|| panic!("expected history.json"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read history: {e}"));
        assert!(!raw.contains("evil override"));
        assert!(!raw.contains("ghp_"));
        assert!(raw.contains("msg-29"));
        let parsed: Vec<serde_json::Value> =
            serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse history: {e}"));
        assert_eq!(parsed.len(), super::MAX_CUJ1_HISTORY_TURNS);

        let cleared = super::write_cuj1_history_file(&dir, &[])
            .unwrap_or_else(|e| panic!("clear history: {e}"));
        assert!(cleared.is_none());
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cuj1_publish_stream_deltas_emits_incremental_chat_events_and_ttft() {
        let dir = std::env::temp_dir().join(format!("srxd-cuj1-stream-{}", uuid::Uuid::now_v7()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).ok();
        let rt =
            crate::DaemonRuntime::open(crate::DaemonConfig::zero_config(dir.clone(), dir.clone()))
                .unwrap_or_else(|e| panic!("runtime: {e}"));
        let stream_path = dir.join("stream.txt");
        let started = std::time::Instant::now();
        let mut shown = 0usize;
        let mut first_ms = None;

        fs::write(&stream_path, "Hel").ok();
        super::publish_stream_deltas(
            &rt,
            "sess-1",
            "turn-2",
            &stream_path,
            &mut shown,
            started,
            &mut first_ms,
        );
        assert_eq!(shown, 3);
        assert!(first_ms.is_some());

        fs::write(&stream_path, "Hello world").ok();
        super::publish_stream_deltas(
            &rt,
            "sess-1",
            "turn-2",
            &stream_path,
            &mut shown,
            started,
            &mut first_ms,
        );
        assert_eq!(shown, 11);

        let (backlog, _rx, _resync) = rt.subscribe_daemon_events(0, &["chat".to_owned()]);
        let mut texts = Vec::new();
        for frame in backlog {
            if let Ok(ev) = serde_json::from_str::<srx_proto::ChatStreamEvent>(&frame.payload_json)
                && let srx_proto::ChatStreamEventKind::TextDelta { text } = ev.kind
            {
                assert_eq!(ev.session_id, "sess-1");
                assert_eq!(ev.turn_id, "turn-2");
                texts.push(text);
            }
        }
        assert_eq!(texts, vec!["Hel".to_owned(), "lo world".to_owned()]);
        let _ = fs::remove_dir_all(&dir);
    }
}
