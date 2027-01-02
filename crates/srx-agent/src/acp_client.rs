//! Outbound Agent Client Protocol (`protocolVersion: 1`) stdio client and sandboxed executor (`ADR-0035`).

use crate::types::ByoExecutionTier;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use srx_kernel::mcp_wire::{MAX_JSON_NESTING_DEPTH, check_json_depth, precheck_json_depth};
use srx_policy::{LinearSecretMatcher, SecretMatcher};
use srx_proto::{EgressTier, SandboxTier, SessionId, is_invisible_or_control};
use srx_sandbox::{
    LocalSandboxProvider, SENSITIVE_BYOK_ENV_KEYS, SandboxHandle, SandboxProvider, SandboxSpec,
    sanitize_tool_child_env,
};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{ChildStdin, ChildStdout};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Official ACP integer protocol version (`1`).
pub const ACP_PROTOCOL_VERSION_V1: u64 = 1;

/// Maximum NDJSON frame byte cap accepted on outbound ACP stdio (`4 MiB`).
pub const MAX_ACP_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum interleaved `session/update` notifications drained per `session/prompt`.
pub const MAX_ACP_DRAINED_UPDATES: usize = 256;

const MAX_ACP_IDENT_BYTES: usize = 256;

/// Errors returned by [`AcpStreamClient`] and [`ExternalAcpExecutor`].
#[derive(Debug, Error)]
pub enum AcpClientError {
    #[error("ACP policy denied: {0}")]
    PolicyDenied(String),
    #[error("ACP outbound secret blocked: {0}")]
    SecretEgressBlocked(String),
    #[error("ACP invalid frame: {0}")]
    InvalidFrame(String),
    #[error("ACP JSON-RPC error ({code}): {message}")]
    RpcError { code: i32, message: String },
    #[error("ACP transport failed: {0}")]
    Transport(String),
}

/// Configuration for launching a sandboxed external ACP agent subprocess.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcpClientConfig {
    pub binary_path: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env_allowlist: Vec<String>,
    pub tier: ByoExecutionTier,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub strict_airgap_required: bool,
    pub request_timeout: Duration,
}

/// Parsed response from an ACP `initialize` handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcpInitializeResult {
    pub protocol_version: u64,
    pub agent_name: Option<String>,
    pub agent_version: Option<String>,
    pub capabilities: Value,
}

/// Scrubbed `session/update` notification collected during `session/prompt`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AcpPromptUpdate {
    pub session_id: String,
    pub update_kind: String,
    pub text: Option<String>,
    pub raw: Value,
}

/// Completed outcome from an ACP `session/prompt` request.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AcpPromptOutcome {
    pub session_id: String,
    pub stop_reason: String,
    pub updates: Vec<AcpPromptUpdate>,
    pub redacted_secrets: u32,
    pub raw_result: Value,
}

fn validate_acp_text_field(field: &str, value: &str, max_len: usize) -> Result<(), AcpClientError> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > max_len
        || value.chars().any(is_invisible_or_control)
    {
        return Err(AcpClientError::InvalidFrame(format!(
            "invalid ACP {field}: must be 1..={max_len} printable bytes"
        )));
    }
    Ok(())
}

fn scrub_json_secrets(value: &mut Value, matcher: &LinearSecretMatcher) -> u32 {
    let mut total = 0u32;
    let mut stack: Vec<(&mut Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_NESTING_DEPTH {
            *node = Value::String("[REDACTED_SECRET]".to_owned());
            total = total.saturating_add(1);
            continue;
        }
        match node {
            Value::String(s) => {
                let (clean, hits) = matcher.redact(s);
                if hits > 0 {
                    *s = clean;
                    total = total.saturating_add(hits);
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                let needs_rebuild = map.keys().any(|k| matcher.redact(k).1 > 0);
                if needs_rebuild {
                    let old = std::mem::take(map);
                    for (k, v) in old {
                        let (clean_key, hits) = matcher.redact(&k);
                        total = total.saturating_add(hits);
                        map.insert(clean_key, v);
                    }
                }
                for val in map.values_mut() {
                    stack.push((val, depth + 1));
                }
            }
            _ => {}
        }
    }
    total
}

fn check_outbound_secrets(
    value: &Value,
    matcher: &LinearSecretMatcher,
) -> Result<(), AcpClientError> {
    let mut stack: Vec<(&Value, usize)> = vec![(value, 0)];
    while let Some((node, depth)) = stack.pop() {
        if depth > MAX_JSON_NESTING_DEPTH {
            return Err(AcpClientError::InvalidFrame(format!(
                "outbound ACP JSON exceeds max nesting depth {MAX_JSON_NESTING_DEPTH}"
            )));
        }
        match node {
            Value::String(s) => {
                let (_, hits) = matcher.redact(s);
                if hits > 0 {
                    return Err(AcpClientError::SecretEgressBlocked(
                        "outbound ACP payload contains secret material".to_owned(),
                    ));
                }
            }
            Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    let (_, hits) = matcher.redact(k);
                    if hits > 0 {
                        return Err(AcpClientError::SecretEgressBlocked(
                            "outbound ACP payload key contains secret material".to_owned(),
                        ));
                    }
                    stack.push((v, depth + 1));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn read_bounded_acp_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, AcpClientError> {
    let mut out = Vec::new();
    loop {
        let avail = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(AcpClientError::Transport(format!(
                    "failed reading ACP stdout: {e}"
                )));
            }
        };
        if avail.is_empty() {
            if out.is_empty() {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        let nl = avail.iter().position(|&b| b == b'\n');
        let take = nl.map_or(avail.len(), |pos| pos + 1);
        let chunk = match nl {
            Some(pos) => &avail[..pos],
            None => avail,
        };
        if chunk.contains(&0) {
            reader.consume(take);
            return Err(AcpClientError::InvalidFrame(
                "ACP frame contains NUL byte".to_owned(),
            ));
        }
        if out.len().saturating_add(chunk.len()) > max_bytes {
            reader.consume(take);
            return Err(AcpClientError::InvalidFrame(format!(
                "ACP frame exceeds {max_bytes} byte cap"
            )));
        }
        out.extend_from_slice(chunk);
        reader.consume(take);
        if nl.is_some() {
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(Some(out));
        }
    }
}

fn parse_update_notification(val: &Value, redacted_secrets: u32) -> (AcpPromptUpdate, u32) {
    let params = val.get("params").unwrap_or(&Value::Null);
    let session_id = params
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let update = params.get("update").unwrap_or(params);
    let update_kind = update
        .get("sessionUpdate")
        .or_else(|| update.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let text = update
        .get("content")
        .and_then(|c| c.get("text"))
        .or_else(|| update.get("text"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    (
        AcpPromptUpdate {
            session_id,
            update_kind,
            text,
            raw: update.clone(),
        },
        redacted_secrets,
    )
}

/// Transport-generic synchronous ACP `protocolVersion: 1` client over NDJSON streams.
pub struct AcpStreamClient<R: BufRead, W: Write> {
    reader: R,
    writer: W,
    next_id: u64,
    max_frame_bytes: usize,
    matcher: LinearSecretMatcher,
    negotiated_version: Option<u64>,
}

impl<R: BufRead, W: Write> AcpStreamClient<R, W> {
    /// Creates a new outbound ACP client over `reader` and `writer`.
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            next_id: 1,
            max_frame_bytes: MAX_ACP_FRAME_BYTES,
            matcher: LinearSecretMatcher::new(),
            negotiated_version: None,
        }
    }

    /// Overrides the maximum NDJSON frame cap (clamped to `64..=MAX_ACP_FRAME_BYTES`).
    #[must_use]
    pub fn with_max_frame_bytes(mut self, max_bytes: usize) -> Self {
        self.max_frame_bytes = max_bytes.clamp(64, MAX_ACP_FRAME_BYTES);
        self
    }

    /// Returns the negotiated ACP protocol version after [`Self::initialize`].
    #[must_use]
    pub fn negotiated_version(&self) -> Option<u64> {
        self.negotiated_version
    }

    fn alloc_id(&mut self) -> Result<u64, AcpClientError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| AcpClientError::InvalidFrame("ACP request id exhausted".to_owned()))?;
        Ok(id)
    }

    fn write_json_line(&mut self, payload: &Value) -> Result<(), AcpClientError> {
        check_json_depth(payload, MAX_JSON_NESTING_DEPTH).map_err(AcpClientError::InvalidFrame)?;
        check_outbound_secrets(payload, &self.matcher)?;
        let mut bytes = serde_json::to_vec(payload)
            .map_err(|e| AcpClientError::InvalidFrame(format!("encode ACP JSON failed: {e}")))?;
        if bytes.contains(&0) || bytes.contains(&b'\n') || bytes.contains(&b'\r') {
            return Err(AcpClientError::InvalidFrame(
                "encoded ACP frame contains control bytes".to_owned(),
            ));
        }
        bytes.push(b'\n');
        if bytes.len() > self.max_frame_bytes {
            return Err(AcpClientError::InvalidFrame(format!(
                "outbound ACP frame exceeds {} byte cap",
                self.max_frame_bytes
            )));
        }
        self.writer
            .write_all(&bytes)
            .and_then(|()| self.writer.flush())
            .map_err(|e| AcpClientError::Transport(format!("failed writing ACP stdin: {e}")))
    }

    fn read_response_with_updates(
        &mut self,
        expected_id: u64,
    ) -> Result<(Value, Vec<AcpPromptUpdate>, u32), AcpClientError> {
        let mut updates = Vec::new();
        let mut redacted = 0u32;
        loop {
            let line = read_bounded_acp_line(&mut self.reader, self.max_frame_bytes)?.ok_or_else(
                || {
                    AcpClientError::Transport(
                        "ACP agent closed stdout before sending response".to_owned(),
                    )
                },
            )?;
            precheck_json_depth(&line, MAX_JSON_NESTING_DEPTH)
                .map_err(AcpClientError::InvalidFrame)?;
            let mut val: Value = serde_json::from_slice(&line)
                .map_err(|e| AcpClientError::InvalidFrame(format!("invalid ACP JSON: {e}")))?;
            check_json_depth(&val, MAX_JSON_NESTING_DEPTH).map_err(AcpClientError::InvalidFrame)?;
            if val.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Err(AcpClientError::InvalidFrame(
                    "ACP frame must carry jsonrpc '2.0'".to_owned(),
                ));
            }
            redacted = redacted.saturating_add(scrub_json_secrets(&mut val, &self.matcher));
            let is_notification =
                val.get("method").and_then(Value::as_str).is_some() && val.get("id").is_none();
            if is_notification {
                if updates.len() >= MAX_ACP_DRAINED_UPDATES {
                    return Err(AcpClientError::InvalidFrame(format!(
                        "ACP session/update drain cap ({MAX_ACP_DRAINED_UPDATES}) exceeded"
                    )));
                }
                if val.get("method").and_then(Value::as_str) == Some("session/update") {
                    let (upd, _) = parse_update_notification(&val, 0);
                    updates.push(upd);
                }
                continue;
            }
            let resp_id = val.get("id").and_then(Value::as_u64).ok_or_else(|| {
                AcpClientError::InvalidFrame("ACP response missing integer id".to_owned())
            })?;
            if resp_id != expected_id {
                return Err(AcpClientError::InvalidFrame(format!(
                    "ACP response id {resp_id} does not match request id {expected_id}"
                )));
            }
            if let Some(err) = val.get("error").and_then(Value::as_object) {
                let code = err
                    .get("code")
                    .and_then(Value::as_i64)
                    .and_then(|c| i32::try_from(c).ok())
                    .unwrap_or(-32603);
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("ACP error")
                    .to_owned();
                return Err(AcpClientError::RpcError { code, message });
            }
            let result = val.get("result").cloned().ok_or_else(|| {
                AcpClientError::InvalidFrame("ACP response missing result".to_owned())
            })?;
            return Ok((result, updates, redacted));
        }
    }

    /// Performs the official ACP `protocolVersion: 1` `initialize` handshake.
    pub fn initialize(
        &mut self,
        client_name: &str,
        client_version: &str,
    ) -> Result<AcpInitializeResult, AcpClientError> {
        validate_acp_text_field("client_name", client_name, MAX_ACP_IDENT_BYTES)?;
        validate_acp_text_field("client_version", client_version, MAX_ACP_IDENT_BYTES)?;
        let id = self.alloc_id()?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": ACP_PROTOCOL_VERSION_V1,
                "clientInfo": {
                    "name": client_name,
                    "version": client_version,
                },
                "clientCapabilities": {},
            }
        });
        self.write_json_line(&req)?;
        let (result, _, _) = self.read_response_with_updates(id)?;
        let proto = result
            .get("protocolVersion")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                AcpClientError::InvalidFrame(
                    "ACP initialize response missing integer protocolVersion".to_owned(),
                )
            })?;
        if proto != ACP_PROTOCOL_VERSION_V1 {
            return Err(AcpClientError::InvalidFrame(format!(
                "unsupported ACP protocolVersion {proto}; expected {ACP_PROTOCOL_VERSION_V1}"
            )));
        }
        self.negotiated_version = Some(proto);
        let agent_info = result.get("agentInfo");
        let agent_name = agent_info
            .and_then(|v| v.get("name"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let agent_version = agent_info
            .and_then(|v| v.get("version"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let capabilities = result
            .get("agentCapabilities")
            .cloned()
            .unwrap_or_else(|| json!({}));
        Ok(AcpInitializeResult {
            protocol_version: proto,
            agent_name,
            agent_version,
            capabilities,
        })
    }

    /// Creates a new ACP session via `session/new` and returns its `sessionId`.
    pub fn new_session(
        &mut self,
        cwd: &str,
        mcp_servers: &[Value],
    ) -> Result<String, AcpClientError> {
        validate_acp_text_field("cwd", cwd, 4096)?;
        let id = self.alloc_id()?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/new",
            "params": {
                "cwd": cwd,
                "mcpServers": mcp_servers,
            }
        });
        self.write_json_line(&req)?;
        let (result, _, _) = self.read_response_with_updates(id)?;
        let sid = result
            .get("sessionId")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                AcpClientError::InvalidFrame("ACP session/new missing sessionId".to_owned())
            })?;
        validate_acp_text_field("sessionId", sid, MAX_ACP_IDENT_BYTES)?;
        Ok(sid.to_owned())
    }

    /// Sends a `session/prompt` request with official `ContentBlock[]` text and drains `session/update`.
    pub fn prompt_text(
        &mut self,
        session_id: &str,
        text: &str,
    ) -> Result<AcpPromptOutcome, AcpClientError> {
        validate_acp_text_field("sessionId", session_id, MAX_ACP_IDENT_BYTES)?;
        let id = self.alloc_id()?;
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "session/prompt",
            "params": {
                "sessionId": session_id,
                "prompt": [
                    {
                        "type": "text",
                        "text": text,
                    }
                ],
            }
        });
        self.write_json_line(&req)?;
        let (result, updates, redacted_secrets) = self.read_response_with_updates(id)?;
        let stop_reason = result
            .get("stopReason")
            .and_then(Value::as_str)
            .unwrap_or("end_turn")
            .to_owned();
        Ok(AcpPromptOutcome {
            session_id: session_id.to_owned(),
            stop_reason,
            updates,
            redacted_secrets,
            raw_result: result,
        })
    }

    /// Sends an official ACP `session/cancel` notification (no `id` field).
    pub fn cancel(&mut self, session_id: &str) -> Result<(), AcpClientError> {
        validate_acp_text_field("sessionId", session_id, MAX_ACP_IDENT_BYTES)?;
        let notif = json!({
            "jsonrpc": "2.0",
            "method": "session/cancel",
            "params": {
                "sessionId": session_id,
            }
        });
        self.write_json_line(&notif)
    }
}

/// Active sandboxed external ACP agent session; terminates process tree on drop.
pub struct SandboxedAcpSession {
    provider: Arc<LocalSandboxProvider>,
    handle: SandboxHandle,
    peer_id: String,
    pid: u32,
    started_ns: i64,
    stderr_drain: Option<srx_sandbox::StderrDrainHandle>,
    reaped: bool,
    client: AcpStreamClient<BufReader<ChildStdout>, ChildStdin>,
}

fn now_epoch_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

impl SandboxedAcpSession {
    /// Returns mutable access to the underlying [`AcpStreamClient`].
    pub fn client_mut(&mut self) -> &mut AcpStreamClient<BufReader<ChildStdout>, ChildStdin> {
        &mut self.client
    }

    /// Returns the active sandbox handle for diagnostics and termination.
    #[must_use]
    pub fn sandbox_handle(&self) -> &SandboxHandle {
        &self.handle
    }

    /// Returns the spawned child process ID.
    #[must_use]
    pub const fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns `(contents, truncated_bytes, redacted_count)` from the scrubbed `stderr` ring buffer.
    #[must_use]
    pub fn stderr_snapshot(&self) -> (String, u64, u64) {
        self.stderr_drain
            .as_ref()
            .map_or_else(Default::default, srx_sandbox::StderrDrainHandle::snapshot)
    }

    /// Terminates the process tree, joins `stderr` draining, and returns a uniform reap record.
    pub fn reap_recorded(
        &mut self,
        reason: srx_sandbox::SandboxReapReason,
    ) -> Result<srx_sandbox::SandboxProcessReapRecord, AcpClientError> {
        let rec = self
            .provider
            .reap_tree_recorded(
                &self.handle,
                &self.peer_id,
                self.pid,
                self.started_ns,
                reason,
                self.stderr_drain.take(),
                Duration::from_millis(200),
            )
            .map_err(|e| AcpClientError::Transport(format!("sandbox reap failed: {e}")))?;
        self.reaped = true;
        Ok(rec)
    }
}

impl Drop for SandboxedAcpSession {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.provider.terminate_tree(&self.handle);
            self.reaped = true;
        }
        if let Some(drain) = self.stderr_drain.take() {
            let _ = drain.finish();
        }
    }
}

/// Launches optional BYO external ACP agents inside [`LocalSandboxProvider::spawn_piped`].
pub struct ExternalAcpExecutor {
    provider: Arc<LocalSandboxProvider>,
    config: AcpClientConfig,
}

impl ExternalAcpExecutor {
    /// Validates `config` fail-closed before allowing external ACP spawns.
    pub fn new(
        provider: Arc<LocalSandboxProvider>,
        config: AcpClientConfig,
    ) -> Result<Self, AcpClientError> {
        if config.tier == ByoExecutionTier::NativeCedar {
            return Err(AcpClientError::PolicyDenied(
                "ExternalAcpExecutor requires a BYO execution tier, not NativeCedar".to_owned(),
            ));
        }
        if config.tier == ByoExecutionTier::ByoOAuthEscrow
            && config.egress_tier == EgressTier::AirgapLocal
        {
            return Err(AcpClientError::PolicyDenied(
                "ByoOAuthEscrow is blocked when egress_tier is AirgapLocal".to_owned(),
            ));
        }
        if !config.binary_path.is_absolute() {
            return Err(AcpClientError::PolicyDenied(
                "external ACP binary_path must be absolute".to_owned(),
            ));
        }
        let bin_str = config.binary_path.to_string_lossy();
        if bin_str.is_empty() || bin_str.chars().any(is_invisible_or_control) {
            return Err(AcpClientError::PolicyDenied(
                "external ACP binary_path contains invalid characters".to_owned(),
            ));
        }
        for arg in &config.args {
            if arg.chars().any(is_invisible_or_control) {
                return Err(AcpClientError::PolicyDenied(
                    "external ACP argument contains control or invisible characters".to_owned(),
                ));
            }
        }
        for key in &config.env_allowlist {
            validate_acp_text_field("env key", key, MAX_ACP_IDENT_BYTES)?;
            if SENSITIVE_BYOK_ENV_KEYS
                .iter()
                .any(|blocked| key.eq_ignore_ascii_case(blocked))
            {
                return Err(AcpClientError::PolicyDenied(format!(
                    "sensitive BYOK env key '{key}' is blocked for external ACP"
                )));
            }
        }
        Ok(Self { provider, config })
    }

    fn build_sandbox_spec(&self, host_env: &[(String, String)]) -> SandboxSpec {
        let allowlisted: Vec<(String, String)> = host_env
            .iter()
            .filter(|(k, _)| self.config.env_allowlist.iter().any(|allow| allow == k))
            .cloned()
            .collect();
        let sanitized = sanitize_tool_child_env(&allowlisted, &[], &[]);
        let clean_env: BTreeMap<String, String> = sanitized.into_iter().collect();
        let mut command = Vec::with_capacity(1 + self.config.args.len());
        command.push(self.config.binary_path.to_string_lossy().into_owned());
        command.extend(self.config.args.iter().cloned());
        SandboxSpec {
            session_id: SessionId([0u8; 16]),
            requested_tier: self.config.sandbox_tier,
            egress_tier: self.config.egress_tier,
            worktree_root: self.config.cwd.to_string_lossy().into_owned(),
            read_only_mounts: Vec::new(),
            command,
            clean_env,
            wall_timeout: self.config.request_timeout,
            memory_limit_bytes: 512 * 1024 * 1024,
            cpu_quota_percent: 100,
            max_pids: 64,
            local_ca_bundle_path: None,
            proxy_listen_addr: None,
            writable_dirs: Vec::new(),
            allow_unix_socket_dir: None,
            inherit_handles: Vec::new(),
            allow_debugger: false,
        }
    }

    /// Spawns the external ACP agent with a sanitized allowlisted environment and piped stdio.
    pub fn spawn(
        &self,
        host_env: &[(String, String)],
    ) -> Result<SandboxedAcpSession, AcpClientError> {
        let spec = self.build_sandbox_spec(host_env);
        let started_ns = now_epoch_ns();
        let peer_id = format!(
            "acp:{}",
            self.config
                .binary_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("external")
        );
        let child = self
            .provider
            .spawn_piped(&spec)
            .map_err(|e| AcpClientError::Transport(format!("sandbox spawn_piped failed: {e}")))?;
        let stderr_drain = Some(srx_sandbox::spawn_stderr_ring_drain(
            child.stderr,
            srx_sandbox::MAX_STDERR_RING_BYTES,
        ));
        let client = AcpStreamClient::new(BufReader::new(child.stdout), child.stdin);
        Ok(SandboxedAcpSession {
            provider: Arc::clone(&self.provider),
            handle: child.handle,
            peer_id,
            pid: child.pid,
            started_ns,
            stderr_drain,
            reaped: false,
            client,
        })
    }

    /// Spawns the external ACP agent with `bin-locks.toml` pinning enforced via `spawn_piped_pinned`.
    pub fn spawn_pinned(
        &self,
        host_env: &[(String, String)],
        lock_path: &std::path::Path,
        policy: &srx_sandbox::BinLockPolicy,
        now_secs: u64,
    ) -> Result<(SandboxedAcpSession, srx_sandbox::PinVerifyOutcome), AcpClientError> {
        let spec = self.build_sandbox_spec(host_env);
        let started_ns = now_epoch_ns();
        let peer_id = format!(
            "acp:{}",
            self.config
                .binary_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("external")
        );
        let (child, outcome) = self
            .provider
            .spawn_piped_pinned(&spec, lock_path, policy, now_secs)
            .map_err(|e| match e {
                srx_sandbox::SandboxError::PolicyDenied(reason) => {
                    AcpClientError::PolicyDenied(reason)
                }
                other => {
                    AcpClientError::Transport(format!("sandbox spawn_piped_pinned failed: {other}"))
                }
            })?;
        let stderr_drain = Some(srx_sandbox::spawn_stderr_ring_drain(
            child.stderr,
            srx_sandbox::MAX_STDERR_RING_BYTES,
        ));
        let client = AcpStreamClient::new(BufReader::new(child.stdout), child.stdin);
        Ok((
            SandboxedAcpSession {
                provider: Arc::clone(&self.provider),
                handle: child.handle,
                peer_id,
                pid: child.pid,
                started_ns,
                stderr_drain,
                reaped: false,
                client,
            },
            outcome,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn acp_stream_client_roundtrip_updates_scrub_and_cancel()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let server_lines = format!(
            concat!(
                "{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":1,\"agentInfo\":{{\"name\":\"mock-acp\",\"version\":\"1.0.0\"}},\"agentCapabilities\":{{\"loadSession\":false}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"sessionId\":\"sess-99\"}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"method\":\"session/update\",\"params\":{{\"sessionId\":\"sess-99\",\"update\":{{\"sessionUpdate\":\"agent_message_chunk\",\"content\":{{\"type\":\"text\",\"text\":\"leaked {secret}\"}}}}}}}}\n",
                "{{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{{\"stopReason\":\"end_turn\"}}}}\n"
            ),
            secret = fake_secret
        );
        let mut out = Vec::new();
        let mut client = AcpStreamClient::new(Cursor::new(server_lines.into_bytes()), &mut out);
        let init = client.initialize("sharbh", "0.0.1")?;
        assert_eq!(init.protocol_version, 1);
        assert_eq!(init.agent_name.as_deref(), Some("mock-acp"));
        assert_eq!(client.negotiated_version(), Some(1));

        let sid = client.new_session("/workspace", &[])?;
        assert_eq!(sid, "sess-99");

        let outcome = client.prompt_text(&sid, "hello agent")?;
        assert_eq!(outcome.stop_reason, "end_turn");
        assert_eq!(outcome.updates.len(), 1);
        assert!(outcome.redacted_secrets >= 1);
        let txt = outcome.updates[0].text.as_deref().unwrap_or("");
        assert!(!txt.contains(&fake_secret));

        client.cancel(&sid)?;
        let err = client.prompt_text(&sid, &fake_secret);
        assert!(matches!(err, Err(AcpClientError::SecretEgressBlocked(_))));

        let written = String::from_utf8(out)?;
        let sent: Vec<Value> = written
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<_, _>>()?;
        assert_eq!(sent.len(), 4);
        assert_eq!(sent[0]["params"]["protocolVersion"], 1);
        assert_eq!(sent[2]["params"]["prompt"][0]["type"], "text");
        assert_eq!(sent[3]["method"], "session/cancel");
        assert!(sent[3].get("id").is_none());
        Ok(())
    }

    #[test]
    fn acp_stream_client_rejects_deeply_nested_json() {
        let deep = format!(
            "{}1{}",
            "[".repeat(MAX_JSON_NESTING_DEPTH + 4),
            "]".repeat(MAX_JSON_NESTING_DEPTH + 4)
        );
        let line = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{deep}}}\n");
        let mut client = AcpStreamClient::new(Cursor::new(line.into_bytes()), Vec::new());
        assert!(matches!(
            client.initialize("sharbh", "0.0.1"),
            Err(AcpClientError::InvalidFrame(_))
        ));
    }

    #[test]
    fn external_acp_executor_enforces_tier_and_env_policy() {
        let provider = Arc::new(LocalSandboxProvider::new(false));
        let base = AcpClientConfig {
            binary_path: PathBuf::from("/bin/cat"),
            args: Vec::new(),
            cwd: std::env::temp_dir(),
            env_allowlist: Vec::new(),
            tier: ByoExecutionTier::NativeCedar,
            sandbox_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            strict_airgap_required: false,
            request_timeout: Duration::from_secs(5),
        };
        assert!(matches!(
            ExternalAcpExecutor::new(Arc::clone(&provider), base.clone()),
            Err(AcpClientError::PolicyDenied(_))
        ));

        let mut oauth_airgap = base.clone();
        oauth_airgap.tier = ByoExecutionTier::ByoOAuthEscrow;
        assert!(matches!(
            ExternalAcpExecutor::new(Arc::clone(&provider), oauth_airgap),
            Err(AcpClientError::PolicyDenied(_))
        ));

        let mut rel_path = base.clone();
        rel_path.tier = ByoExecutionTier::ByoProxyInjected;
        rel_path.binary_path = PathBuf::from("cat");
        assert!(matches!(
            ExternalAcpExecutor::new(Arc::clone(&provider), rel_path),
            Err(AcpClientError::PolicyDenied(_))
        ));

        let mut bad_env = base;
        bad_env.tier = ByoExecutionTier::ByoProxyInjected;
        bad_env.env_allowlist = vec![concat!("OPENAI_", "API_KEY").to_owned()];
        assert!(matches!(
            ExternalAcpExecutor::new(provider, bad_env),
            Err(AcpClientError::PolicyDenied(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn external_acp_executor_spawns_piped_cat_and_cleans_up_on_drop()
    -> Result<(), Box<dyn std::error::Error>> {
        let provider = Arc::new(LocalSandboxProvider::new(false));
        let cfg = AcpClientConfig {
            binary_path: PathBuf::from("/bin/cat"),
            args: Vec::new(),
            cwd: std::env::temp_dir(),
            env_allowlist: vec!["PATH".to_owned()],
            tier: ByoExecutionTier::ByoProxyInjected,
            sandbox_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            strict_airgap_required: false,
            request_timeout: Duration::from_secs(5),
        };
        let exec = ExternalAcpExecutor::new(provider, cfg)?;
        let mut session = exec.spawn(&[("PATH".to_owned(), "/usr/bin:/bin".to_owned())])?;
        let client = session.client_mut();
        client.write_json_line(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "ok": true }
        }))?;
        let (result, _, _) = client.read_response_with_updates(1)?;
        assert_eq!(result["ok"], true);
        drop(session);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn external_acp_executor_spawn_pinned_tofu_and_blocks_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("srx-acp-pinned-{}-{stamp}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let real_bin = dir.join("mock-acp-bin");
        let link_bin = dir.join("mock-acp-link");
        let lock_path = dir.join("state").join(srx_sandbox::BIN_LOCKS_FILENAME);
        std::fs::write(&real_bin, b"#!/bin/sh\nexec /bin/cat\n")?;
        std::fs::set_permissions(&real_bin, std::fs::Permissions::from_mode(0o755))?;
        symlink(&real_bin, &link_bin)?;

        let provider = Arc::new(LocalSandboxProvider::new(false));
        let cfg = AcpClientConfig {
            binary_path: link_bin,
            args: Vec::new(),
            cwd: dir.clone(),
            env_allowlist: vec!["PATH".to_owned()],
            tier: ByoExecutionTier::ByoProxyInjected,
            sandbox_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            strict_airgap_required: false,
            request_timeout: Duration::from_secs(5),
        };
        let exec = ExternalAcpExecutor::new(provider, cfg)?;
        let policy = srx_sandbox::BinLockPolicy {
            tool_id: "acp:mock".to_owned(),
            provenance: srx_sandbox::ToolProvenance::OperatorLocal,
            read_only: true,
            egress_tier: EgressTier::AirgapLocal,
        };
        let env = [("PATH".to_owned(), "/usr/bin:/bin".to_owned())];
        let (mut s1, out1) = exec.spawn_pinned(&env, &lock_path, &policy, 30)?;
        assert!(matches!(out1, srx_sandbox::PinVerifyOutcome::AutoPinned(_)));
        s1.client_mut().write_json_line(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "ok": true }
        }))?;
        let (result, _, _) = s1.client_mut().read_response_with_updates(1)?;
        assert_eq!(result["ok"], true);
        drop(s1);

        let (s2, out2) = exec.spawn_pinned(&env, &lock_path, &policy, 31)?;
        assert!(matches!(out2, srx_sandbox::PinVerifyOutcome::Verified(_)));
        drop(s2);

        std::fs::write(&real_bin, b"#!/bin/sh\necho drifted\n")?;
        assert!(matches!(
            exec.spawn_pinned(&env, &lock_path, &policy, 32),
            Err(AcpClientError::PolicyDenied(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn sandboxed_acp_session_drains_scrubbed_stderr_and_records_reap()
    -> Result<(), Box<dyn std::error::Error>> {
        let fake_gh = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let provider = Arc::new(LocalSandboxProvider::new(false));
        let cfg = AcpClientConfig {
            binary_path: PathBuf::from("/bin/sh"),
            args: vec![
                "-c".to_owned(),
                format!("printf 'leak={fake_gh}\\n' >&2; exec /bin/cat"),
            ],
            cwd: std::env::temp_dir(),
            env_allowlist: vec!["PATH".to_owned()],
            tier: ByoExecutionTier::ByoProxyInjected,
            sandbox_tier: SandboxTier::Tier3WorktreeOnly,
            egress_tier: EgressTier::AirgapLocal,
            strict_airgap_required: false,
            request_timeout: Duration::from_secs(5),
        };
        let exec = ExternalAcpExecutor::new(provider, cfg)?;
        let mut session = exec.spawn(&[("PATH".to_owned(), "/usr/bin:/bin".to_owned())])?;
        session.client_mut().write_json_line(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "ready": true }
        }))?;
        let (result, _, _) = session.client_mut().read_response_with_updates(1)?;
        assert_eq!(result["ready"], true);
        let rec = session.reap_recorded(srx_sandbox::SandboxReapReason::Shutdown)?;
        assert!(rec.peer_id.starts_with("acp:"));
        assert!(rec.pid > 0);
        assert!(rec.reaped_ns >= rec.started_ns);
        assert!(!rec.stderr_tail.contains(&fake_gh));
        assert!(rec.stderr_redacted_count >= 1);
        Ok(())
    }
}
