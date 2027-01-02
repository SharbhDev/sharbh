//! Centralized shared-process MCP manager with pool partitions, explicit grants, and reap checks (`FF-035`).

use crate::McpScopePolicy;
use crate::policy::{
    McpCallAuthRequest, McpError, McpPromptEntry, McpRouter, McpServerSpec, McpToolOutput,
    McpTransport, ToolStub, compute_schema_digest, is_blocked_mcp_env_key, scrub_mcp_text,
    validate_launcher,
};
use crate::remote::{ReceiptSigner, RemoteMcpTransport};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use srx_policy::verify_session_tier_override;
use srx_proto::{
    ActionRisk, ContentDigest, EgressTier, SandboxTier, SessionId, SessionTierOverride, TrustRank,
};
use srx_sandbox::{
    PinnedAllowRule, SandboxProvider, SandboxSpec, StreamingSecretScrubber, match_pinned_allowlist,
    parse_and_check_host_ip, scrub_child_env,
};
use srx_sys::{ConfinedDir, OsClock};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Default TTL applied to linear permits inside `McpManager::invoke_tool` (30 seconds).
pub const DEFAULT_LINEAR_PERMIT_TTL_NS: i64 = 30_000_000_000;

/// Maximum count of diagnostic bytes kept from a managed child `stderr` stream.
pub const MAX_STDERR_RING_BYTES: usize = 16 * 1024;

/// Maximum binary size checked for a pinned stdio launcher on disk (256 MiB).
const MAX_LAUNCHER_BINARY_BYTES: u64 = 256 * 1024 * 1024;

/// Pinned HTTP MCP endpoint that routes only through the host loopback proxy (`V-21`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteMcpEndpoint {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_prefix: String,
    pub proxy_listen_addr: String,
    pub allow_rule: PinnedAllowRule,
}

/// Transport mode configured for a managed MCP server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum McpTransportKind {
    Stdio,
    StreamableHttp(Box<RemoteMcpEndpoint>),
}

/// Launch and confinement configuration for one managed MCP server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedServerConfig {
    pub spec: McpServerSpec,
    pub transport: McpTransportKind,
    pub worktree_root: String,
    pub read_only_mounts: Vec<String>,
    pub requested_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub require_binary_digest: bool,
    pub verify_binary_on_disk: bool,
    pub tier3_override: Option<SessionTierOverride>,
    pub wall_timeout: Duration,
    pub memory_limit_bytes: u64,
    pub cpu_quota_percent: u32,
    pub max_pids: u32,
}

/// Lifecycle state of one managed pool instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerLifecycleState {
    Registered,
    Running,
    Idle { since_ns: i64 },
    Quarantined,
    Stopped,
    Reaped,
}

/// Reason the manager reaped a server process tree (`K-INV-18`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReapReason {
    IdleTimeout,
    OrphanNoSessions,
    ExplicitShutdown,
    ManagerDrop,
    Quarantined,
}

/// Explicit per-session, per-tool authorization grant pinned to schema and fingerprint (`FF-035`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolGrant {
    pub session_id: SessionId,
    pub server_id: String,
    pub tool_name: String,
    pub schema_digest: ContentDigest,
    pub tool_fingerprint: ContentDigest,
    pub max_risk: ActionRisk,
    pub granted_ns: i64,
    pub expires_ns: Option<i64>,
}

/// Partition key that stops shared processes across worktrees, tiers, and taint states (`FF-035`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ServerPoolKey {
    pub server_id: String,
    pub binary_sha256: Option<[u8; 32]>,
    pub canonical_worktree_root: String,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub tainted_partition: bool,
}

/// Public snapshot of one managed pool instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedServerRecord {
    pub pool_key: ServerPoolKey,
    pub server_id: String,
    pub transport: McpTransportKind,
    pub state: ServerLifecycleState,
    pub sandbox_handle: Option<srx_sandbox::SandboxHandle>,
    pub started_ns: Option<i64>,
    pub attached_sessions: BTreeSet<[u8; 16]>,
    pub scrubbed_env_keys: Vec<String>,
}

/// Audit record written when the manager reaps a process tree (`K-INV-18`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessReapRecord {
    pub server_id: String,
    pub instance_id: String,
    pub started_ns: i64,
    pub reaped_ns: i64,
    pub reason: ReapReason,
}

/// Bounded ring buffer that holds secret-scrubbed `stderr` bytes from a child server.
#[derive(Default)]
pub struct StderrRingBuffer {
    buf: VecDeque<u8>,
    max_bytes: usize,
    stream: StreamingSecretScrubber,
    truncated_bytes: u64,
    redacted_count: u64,
}

impl std::fmt::Debug for StderrRingBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StderrRingBuffer")
            .field("len", &self.buf.len())
            .field("max_bytes", &self.max_bytes)
            .field("truncated_bytes", &self.truncated_bytes)
            .field("redacted_count", &self.redacted_count)
            .finish()
    }
}

impl StderrRingBuffer {
    /// Creates a ring buffer capped at `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            max_bytes: max_bytes.max(64),
            stream: StreamingSecretScrubber::new(),
            truncated_bytes: 0,
            redacted_count: 0,
        }
    }

    /// Redacts and appends one diagnostic slice, and removes the oldest bytes past the cap.
    pub fn push_scrubbed(&mut self, text: &str) {
        let (clean, found) = scrub_mcp_text(text);
        self.redacted_count = self.redacted_count.saturating_add(found as u64);
        let split_found = matches!(
            self.stream.push_chunk(text.as_bytes()),
            srx_policy::ScrubStatus::SecretFound { .. }
        );
        // If a secret spans across chunk boundaries, redact the entire tail window.
        let to_store = if split_found && clean == text {
            self.redacted_count = self.redacted_count.saturating_add(1);
            self.buf.clear();
            "[REDACTED:ENCODED_SECRET]"
        } else {
            clean.as_str()
        };
        for &b in to_store.as_bytes() {
            if self.buf.len() >= self.max_bytes {
                self.buf.pop_front();
                self.truncated_bytes = self.truncated_bytes.saturating_add(1);
            }
            self.buf.push_back(b);
        }
    }

    /// Returns the buffered scrubbed UTF-8 text.
    pub fn contents(&self) -> String {
        let bytes: Vec<u8> = self.buf.iter().copied().collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Returns total evicted bytes dropped past `max_bytes`.
    #[must_use]
    pub const fn truncated_bytes(&self) -> u64 {
        self.truncated_bytes
    }

    /// Returns total secret redactions applied.
    #[must_use]
    pub const fn redacted_count(&self) -> u64 {
        self.redacted_count
    }
}

/// Validates an HTTP MCP endpoint against `AirgapLocal`, SSRF, port, and encoding rules (`V-21`).
pub fn validate_remote_endpoint(
    server_id: &str,
    ep: &RemoteMcpEndpoint,
    egress_tier: EgressTier,
) -> Result<(), McpError> {
    if egress_tier == EgressTier::AirgapLocal {
        return Err(McpError::AirgapBlocked {
            server_id: server_id.to_owned(),
            reason: "remote HTTP MCP is denied in AirgapLocal".to_owned(),
        });
    }
    if ep.port == 0 {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "remote MCP port must be explicit and non-zero".to_owned(),
        });
    }
    if !ep.scheme.eq_ignore_ascii_case("https") {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "remote MCP endpoint must use https".to_owned(),
        });
    }
    let proxy_addr: SocketAddr =
        ep.proxy_listen_addr
            .parse()
            .map_err(|_| McpError::RemoteEndpointBlocked {
                server_id: server_id.to_owned(),
                reason: "proxy_listen_addr is not a valid socket address".to_owned(),
            })?;
    if !proxy_addr.ip().is_loopback() || proxy_addr.port() == 0 {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "proxy_listen_addr must be loopback with a non-zero port".to_owned(),
        });
    }
    if !ep.path_prefix.starts_with('/') || has_bad_remote_path(&ep.path_prefix) {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "remote MCP path_prefix contains unsafe segments or encoding".to_owned(),
        });
    }
    let host = ep.host.trim();
    if host.is_empty()
        || host != ep.host
        || !host.is_ascii()
        || host.ends_with('.')
        || host.contains('@')
        || host.contains('%')
        || host.contains('/')
        || host.contains('\\')
        || host.contains('?')
        || host.contains('#')
        || host.contains(';')
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "remote MCP host contains invalid characters".to_owned(),
        });
    }
    // Reject embedded ports or non-IPv6 literals in bracketed hosts (require explicit `ep.port`).
    if host.starts_with('[') {
        let Some(ipv6_literal) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return Err(McpError::RemoteEndpointBlocked {
                server_id: server_id.to_owned(),
                reason: "malformed bracketed IPv6 host".to_owned(),
            });
        };
        if ipv6_literal.parse::<Ipv6Addr>().is_err() {
            return Err(McpError::RemoteEndpointBlocked {
                server_id: server_id.to_owned(),
                reason: "bracketed host must be a valid IPv6 literal".to_owned(),
            });
        }
    } else if host.contains(':') || host.contains('[') || host.contains(']') {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "unbracketed colon, brackets, or embedded port in host is blocked".to_owned(),
        });
    }
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "localhost"
        || lower_host.ends_with(".localhost")
        || lower_host.ends_with(".local")
        || lower_host.ends_with(".internal")
        || lower_host == "metadata.google.internal"
    {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "local or internal metadata hostname is blocked".to_owned(),
        });
    }
    if is_non_canonical_numeric_ipv4(host) {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "non-canonical IPv4 numeric literal is blocked".to_owned(),
        });
    }
    let unwrapped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = unwrapped.parse::<IpAddr>()
        && is_extra_blocked_ip(ip)
    {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "IP address falls inside a blocked reserved range".to_owned(),
        });
    }
    if let Err(err) = parse_and_check_host_ip(unwrapped, egress_tier, false) {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: err.to_string(),
        });
    }
    if match_pinned_allowlist(
        &ep.scheme,
        host,
        &ep.path_prefix,
        std::slice::from_ref(&ep.allow_rule),
    )
    .is_none()
    {
        return Err(McpError::RemoteEndpointBlocked {
            server_id: server_id.to_owned(),
            reason: "endpoint does not match pinned allow rule".to_owned(),
        });
    }
    Ok(())
}

fn has_bad_remote_path(path: &str) -> bool {
    if !path.is_ascii() {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains('\\')
        || lower.contains('?')
        || lower.contains('#')
        || lower.contains(';')
        || lower.contains("//")
        || lower.contains("%00")
        || lower.contains("%0d")
        || lower.contains("%0a")
        || lower.contains("%25")
        || lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("/./")
        || lower.ends_with("/.")
        || lower.contains('\0')
        || lower.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return true;
    }
    lower.split('/').any(|seg| seg == ".." || seg == ".")
}

fn is_non_canonical_numeric_ipv4(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.contains(':') || host.contains('[') {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() {
        return false;
    }
    let all_numeric = parts.iter().all(|p| {
        !p.is_empty()
            && (p.starts_with("0x") || p.starts_with("0X") || p.bytes().all(|b| b.is_ascii_digit()))
    });
    if !all_numeric {
        return false;
    }
    if parts.len() != 4 {
        return true;
    }
    parts
        .iter()
        .any(|p| p.starts_with("0x") || p.starts_with("0X") || (p.len() > 1 && p.starts_with('0')))
}

fn is_extra_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 192 && o[1] == 88 && o[2] == 99
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && (s[1] & 0xfe00) == 0)
                || is_6to4_relay(v6)
        }
    }
}

fn is_6to4_relay(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x2002 && (s[1] == 0xc058 && (s[2] >> 8) == 0x63)
}

fn canonicalize_worktree_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        std::fs::canonicalize(trimmed)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| trimmed.to_owned())
    }
}

struct ManagedPoolInternal {
    record: ManagedServerRecord,
    stderr_ring: StderrRingBuffer,
}

type GrantKey = ([u8; 16], String, String);
type GrantTable = BTreeMap<GrantKey, ToolGrant>;

/// Centralized shared-process MCP manager (`FF-035`, `K-INV-18`, `V-21`, `V-AGT-08/11/14`).
pub struct McpManager {
    router: Mutex<McpRouter>,
    sandbox: Box<dyn SandboxProvider>,
    clock: Box<dyn OsClock>,
    receipt_verifying_key: [u8; 32],
    configs: Mutex<BTreeMap<String, ManagedServerConfig>>,
    pools: Mutex<BTreeMap<ServerPoolKey, ManagedPoolInternal>>,
    grants: Mutex<GrantTable>,
    quarantined_tools: Mutex<BTreeMap<String, BTreeSet<String>>>,
    next_request_id: AtomicU64,
}

impl McpManager {
    /// Creates a manager that holds `router`, `sandbox`, and `clock`.
    pub fn new(
        router: McpRouter,
        sandbox: Box<dyn SandboxProvider>,
        clock: Box<dyn OsClock>,
        receipt_verifying_key: [u8; 32],
    ) -> Self {
        Self {
            router: Mutex::new(router),
            sandbox,
            clock,
            receipt_verifying_key,
            configs: Mutex::new(BTreeMap::new()),
            pools: Mutex::new(BTreeMap::new()),
            grants: Mutex::new(BTreeMap::new()),
            quarantined_tools: Mutex::new(BTreeMap::new()),
            next_request_id: AtomicU64::new(1),
        }
    }

    /// Creates a manager backed by the baseline `CedarPolicyEngine`.
    pub fn with_default_policy(
        sandbox: Box<dyn SandboxProvider>,
        clock: Box<dyn OsClock>,
        receipt_verifying_key: [u8; 32],
    ) -> Result<Self, McpError> {
        let router = McpRouter::with_default_policy(receipt_verifying_key)?;
        Ok(Self::new(router, sandbox, clock, receipt_verifying_key))
    }

    /// Allocates the next unique request identifier for JSON-RPC.
    pub fn alloc_request_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::SeqCst)
    }

    /// Returns total count of single-hop policy checks recorded by the router.
    pub fn policy_eval_count(&self) -> u64 {
        self.router
            .lock()
            .map(|r| r.policy_eval_count())
            .unwrap_or(0)
    }

    /// Registers a managed MCP server after it validates launcher or remote-endpoint invariants.
    ///
    /// A re-registration revokes the server grants and reaps each active pool of that server.
    /// The next attach spawns the new configuration.
    ///
    /// # Errors
    /// Returns the first reap error after it quarantines each pool that did not stop. The new
    /// configuration stays stored, so a retry reaps the remaining pools.
    pub fn register_managed_server(&self, cfg: ManagedServerConfig) -> Result<(), McpError> {
        let server_id = cfg.spec.server_id.clone();
        match &cfg.transport {
            McpTransportKind::Stdio => {
                validate_launcher(&cfg.spec)?;
                if cfg.require_binary_digest {
                    match cfg.spec.expected_sha256 {
                        None => {
                            return Err(McpError::BinaryNotPinned {
                                server_id,
                                reason: "stdio MCP server requires expected_sha256".to_owned(),
                            });
                        }
                        Some(d) if d.0 == [0u8; 32] => {
                            return Err(McpError::BinaryNotPinned {
                                server_id,
                                reason: "expected_sha256 digest must not be all-zero".to_owned(),
                            });
                        }
                        Some(_) => {}
                    }
                }
                if cfg.requested_tier == SandboxTier::Tier3WorktreeOnly
                    && cfg.tier3_override.is_none()
                {
                    return Err(McpError::UnsandboxedSpawnBlocked {
                        server_id,
                        reason: "Tier3WorktreeOnly requires a verified SessionTierOverride"
                            .to_owned(),
                    });
                }
            }
            McpTransportKind::StreamableHttp(ep) => {
                validate_remote_endpoint(&server_id, ep, cfg.egress_tier)?;
            }
        }

        let spec = cfg.spec.clone();
        let overwritten = {
            let mut router = self.lock_router()?;
            let exists = router.server_spec(&server_id).is_some();
            router.register_server(spec)?;
            exists
        };
        {
            // Store the new config before the reap so no attach after the reap spawns the old spec.
            let mut configs = self.lock_configs()?;
            configs.insert(server_id.clone(), cfg);
        }
        if overwritten {
            // A re-registration replaces the launch spec, so the old process tree must stop.
            // Revoke grants, drop the stale drift set, and reap each active pool (`K-INV-18`).
            // A `Quarantined` state here had no exit: `grant_tool` lifts a quarantine only
            // through the drift set that this branch removes.
            if let Ok(mut g) = self.grants.lock() {
                g.retain(|(_, sid, _), _| sid != &server_id);
            }
            if let Ok(mut qt) = self.quarantined_tools.lock() {
                qt.remove(&server_id);
            }
            let targets: Vec<(ServerPoolKey, i64)> = {
                let pools = self.lock_pools()?;
                pools
                    .iter()
                    .filter(|(key, pool)| {
                        key.server_id == server_id
                            && matches!(
                                pool.record.state,
                                ServerLifecycleState::Running
                                    | ServerLifecycleState::Idle { .. }
                                    | ServerLifecycleState::Quarantined
                            )
                    })
                    .map(|(key, pool)| (key.clone(), pool.record.started_ns.unwrap_or(0)))
                    .collect()
            };
            let mut first_err = None;
            for (key, started_ns) in targets {
                if let Err(err) =
                    self.reap_server_internal(&key, started_ns, ReapReason::ExplicitShutdown, false)
                {
                    // Fail closed: keep a pool that did not stop out of service until a later
                    // reap or re-registration terminates it. Continue so one failure does not
                    // leave a sibling pool of the old spec in service.
                    if let Ok(mut pools) = self.pools.lock()
                        && let Some(pool) = pools.get_mut(&key)
                    {
                        pool.record.state = ServerLifecycleState::Quarantined;
                    }
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
            if let Some(err) = first_err {
                return Err(err);
            }
        }
        Ok(())
    }

    /// Registers a tool and revokes active grants when a stored tool fingerprint drifts.
    pub fn register_tool(
        &self,
        server_id: &str,
        name: impl Into<String>,
        summary_stub: impl Into<String>,
        schema_json: impl Into<String>,
        action_risk: ActionRisk,
    ) -> Result<ToolStub, McpError> {
        let name = name.into();
        let (stub, drifted) = {
            let mut router = self.lock_router()?;
            router.register_tool_checked(
                server_id,
                &name,
                summary_stub,
                schema_json,
                action_risk,
            )?
        };
        if drifted {
            let mut grants = self.lock_grants()?;
            grants.retain(|(_, sid, tname), _| !(sid == server_id && tname == &name));
            drop(grants);
            let mut qt = self.lock_quarantined_tools()?;
            qt.entry(server_id.to_owned()).or_default().insert(name);
            drop(qt);
            let mut pools = self.lock_pools()?;
            for pool in pools.values_mut() {
                if pool.record.server_id == server_id
                    && matches!(
                        pool.record.state,
                        ServerLifecycleState::Running | ServerLifecycleState::Idle { .. }
                    )
                {
                    pool.record.state = ServerLifecycleState::Quarantined;
                }
            }
        }
        Ok(stub)
    }

    /// Returns the canonical fingerprint for a registered tool.
    pub fn tool_fingerprint(&self, server_id: &str, tool_name: &str) -> Option<ContentDigest> {
        self.router
            .lock()
            .ok()
            .and_then(|r| r.tool_fingerprint(server_id, tool_name))
    }

    /// Grants explicit per-session permission for one tool pinned to schema and fingerprint.
    pub fn grant_tool(&self, grant: ToolGrant) -> Result<(), McpError> {
        {
            let router = self.lock_router()?;
            let entry = router
                .tool_entry(&grant.server_id, &grant.tool_name)
                .ok_or_else(|| McpError::ToolNotFound {
                    server_id: grant.server_id.clone(),
                    tool_name: grant.tool_name.clone(),
                })?;
            if entry.stub.schema_digest != grant.schema_digest {
                return Err(McpError::SchemaDigestMismatch {
                    server_id: grant.server_id,
                    tool_name: grant.tool_name,
                });
            }
            if router.tool_fingerprint(&grant.server_id, &grant.tool_name)
                != Some(grant.tool_fingerprint)
            {
                return Err(McpError::ToolRugPullDetected {
                    server_id: grant.server_id,
                    tool_name: grant.tool_name,
                });
            }
        }
        let server_id = grant.server_id.clone();
        let tool_name = grant.tool_name.clone();
        let key = (grant.session_id.0, server_id.clone(), tool_name.clone());
        let mut grants = self.lock_grants()?;
        grants.insert(key, grant);
        drop(grants);

        // Clear quarantine only once every drifted tool on this server is explicitly re-granted.
        let all_cleared = {
            let mut qt = self.lock_quarantined_tools()?;
            if let Some(set) = qt.get_mut(&server_id) {
                set.remove(&tool_name);
                if set.is_empty() {
                    qt.remove(&server_id);
                    true
                } else {
                    false
                }
            } else {
                false
            }
        };
        if all_cleared {
            let now_ns = self.clock.now_ns();
            let mut pools = self.lock_pools()?;
            for pool in pools.values_mut() {
                if pool.record.server_id == server_id
                    && pool.record.state == ServerLifecycleState::Quarantined
                {
                    pool.record.state = if pool.record.attached_sessions.is_empty() {
                        ServerLifecycleState::Idle { since_ns: now_ns }
                    } else {
                        ServerLifecycleState::Running
                    };
                }
            }
        }
        Ok(())
    }

    /// Revokes an explicit per-tool grant and invalidates active linear permits.
    pub fn revoke_tool_grant(
        &self,
        session_id: SessionId,
        server_id: &str,
        tool_name: &str,
    ) -> bool {
        let removed = self
            .grants
            .lock()
            .map(|mut g| {
                g.remove(&(session_id.0, server_id.to_owned(), tool_name.to_owned()))
                    .is_some()
            })
            .unwrap_or(false);
        if removed && let Ok(r) = self.router.lock() {
            r.bump_grant_epoch();
        }
        removed
    }

    /// Attaches a session to an active pool instance that matches, or starts a confined one (`FF-035`).
    pub fn attach_and_start_server(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        tainted_partition: bool,
        host_env: &BTreeMap<String, String>,
    ) -> Result<ManagedServerRecord, McpError> {
        if !scope.allows_server(server_id) {
            return Err(McpError::ServerOutOfScope {
                server_id: server_id.to_owned(),
            });
        }
        let cfg = {
            let configs = self.lock_configs()?;
            configs
                .get(server_id)
                .cloned()
                .ok_or_else(|| McpError::ServerNotFound {
                    server_id: server_id.to_owned(),
                })?
        };
        if cfg.requested_tier == SandboxTier::Tier3WorktreeOnly {
            let Some(ov) = &cfg.tier3_override else {
                return Err(McpError::UnsandboxedSpawnBlocked {
                    server_id: server_id.to_owned(),
                    reason: "Tier3WorktreeOnly requires a verified SessionTierOverride".to_owned(),
                });
            };
            verify_session_tier_override(
                ov,
                &self.receipt_verifying_key,
                scope.session_id,
                self.clock.now_ns(),
            )
            .map_err(|e| McpError::UnsandboxedSpawnBlocked {
                server_id: server_id.to_owned(),
                reason: e.to_string(),
            })?;
        }
        let pool_key = ServerPoolKey {
            server_id: server_id.to_owned(),
            binary_sha256: cfg.spec.expected_sha256.map(|d| d.0),
            canonical_worktree_root: canonicalize_worktree_key(&cfg.worktree_root),
            sandbox_tier: cfg.requested_tier,
            egress_tier: cfg.egress_tier,
            tainted_partition,
        };

        {
            let mut pools = self.lock_pools()?;
            if let Some(existing) = pools.get_mut(&pool_key) {
                if existing.record.state == ServerLifecycleState::Quarantined {
                    return Err(McpError::ServerQuarantined {
                        server_id: server_id.to_owned(),
                    });
                }
                if matches!(
                    existing.record.state,
                    ServerLifecycleState::Running | ServerLifecycleState::Idle { .. }
                ) {
                    existing.record.attached_sessions.insert(scope.session_id.0);
                    existing.record.state = ServerLifecycleState::Running;
                    return Ok(existing.record.clone());
                }
            }
        }

        let (sandbox_handle, scrubbed_env_keys) = match &cfg.transport {
            McpTransportKind::Stdio => {
                validate_launcher(&cfg.spec)?;
                if cfg.verify_binary_on_disk {
                    verify_pinned_binary_on_disk(&cfg)?;
                }
                let caps = self.sandbox.probe_capabilities();
                if caps.tier > cfg.requested_tier {
                    return Err(McpError::SandboxDowngradeBlocked {
                        server_id: server_id.to_owned(),
                        requested: cfg.requested_tier,
                        actual: caps.tier,
                    });
                }
                let clean_env = build_scrubbed_env(&cfg.spec.env_allowlist, host_env)?;
                let scrubbed_keys: Vec<String> = clean_env.keys().cloned().collect();
                let mut command = Vec::with_capacity(1 + cfg.spec.args.len());
                command.push(cfg.spec.binary_path.clone());
                command.extend(cfg.spec.args.iter().cloned());
                let spec = SandboxSpec {
                    session_id: scope.session_id,
                    requested_tier: cfg.requested_tier,
                    egress_tier: cfg.egress_tier,
                    worktree_root: pool_key.canonical_worktree_root.clone(),
                    read_only_mounts: cfg.read_only_mounts.clone(),
                    command,
                    clean_env,
                    wall_timeout: cfg.wall_timeout,
                    memory_limit_bytes: cfg.memory_limit_bytes,
                    cpu_quota_percent: cfg.cpu_quota_percent,
                    max_pids: cfg.max_pids,
                    local_ca_bundle_path: None,
                    proxy_listen_addr: None,
                    writable_dirs: Vec::new(),
                    allow_unix_socket_dir: None,
                    inherit_handles: Vec::new(),
                    allow_debugger: false,
                };
                let handle = self
                    .sandbox
                    .spawn(&spec)
                    .map_err(|e| McpError::SandboxFailed {
                        detail: e.to_string(),
                    })?;
                if handle.tier_used > cfg.requested_tier {
                    let _ = self.sandbox.terminate_tree(&handle);
                    return Err(McpError::SandboxDowngradeBlocked {
                        server_id: server_id.to_owned(),
                        requested: cfg.requested_tier,
                        actual: handle.tier_used,
                    });
                }
                (Some(handle), scrubbed_keys)
            }
            McpTransportKind::StreamableHttp(ep) => {
                validate_remote_endpoint(server_id, ep, cfg.egress_tier)?;
                (None, Vec::new())
            }
        };

        let now_ns = self.clock.now_ns();
        let mut pools = match self.lock_pools() {
            Ok(g) => g,
            Err(err) => {
                if let Some(handle) = sandbox_handle {
                    let _ = self.sandbox.terminate_tree(&handle);
                }
                return Err(err);
            }
        };
        // Avoid double-spawn race: if another caller registered the same pool concurrently,
        // stop our redundant handle and attach to the existing pool instead.
        if let Some(existing) = pools.get_mut(&pool_key)
            && matches!(
                existing.record.state,
                ServerLifecycleState::Running | ServerLifecycleState::Idle { .. }
            )
        {
            if let Some(handle) = sandbox_handle {
                let _ = self.sandbox.terminate_tree(&handle);
            }
            existing.record.attached_sessions.insert(scope.session_id.0);
            existing.record.state = ServerLifecycleState::Running;
            return Ok(existing.record.clone());
        }

        let mut attached_sessions = BTreeSet::new();
        attached_sessions.insert(scope.session_id.0);
        let record = ManagedServerRecord {
            pool_key: pool_key.clone(),
            server_id: server_id.to_owned(),
            transport: cfg.transport,
            state: ServerLifecycleState::Running,
            sandbox_handle,
            started_ns: Some(now_ns),
            attached_sessions,
            scrubbed_env_keys,
        };
        pools.insert(
            pool_key,
            ManagedPoolInternal {
                record: record.clone(),
                stderr_ring: StderrRingBuffer::new(MAX_STDERR_RING_BYTES),
            },
        );
        Ok(record)
    }

    /// Appends secret-scrubbed `stderr` bytes to the ring buffer for one pool.
    pub fn record_stderr(&self, pool_key: &ServerPoolKey, text: &str) {
        if let Ok(mut pools) = self.pools.lock()
            && let Some(pool) = pools.get_mut(pool_key)
        {
            pool.stderr_ring.push_scrubbed(text);
        }
    }

    /// Reads buffered secret-scrubbed `stderr` diagnostics for one pool instance.
    pub fn stderr_tail(&self, pool_key: &ServerPoolKey) -> Option<String> {
        self.pools
            .lock()
            .ok()
            .and_then(|p| p.get(pool_key).map(|m| m.stderr_ring.contents()))
    }

    /// Detaches `session_id` from all pools and marks empty pools as `Idle`.
    pub fn detach_session(&self, session_id: SessionId) -> Vec<ServerPoolKey> {
        let now_ns = self.clock.now_ns();
        let mut newly_idle = Vec::new();
        if let Ok(mut pools) = self.pools.lock() {
            for (key, pool) in pools.iter_mut() {
                if pool.record.attached_sessions.remove(&session_id.0)
                    && pool.record.attached_sessions.is_empty()
                    && pool.record.state == ServerLifecycleState::Running
                {
                    pool.record.state = ServerLifecycleState::Idle { since_ns: now_ns };
                    newly_idle.push(key.clone());
                }
            }
        }
        newly_idle
    }

    /// Searches tool stubs across allowed servers.
    pub fn mcp_search(
        &self,
        scope: &McpScopePolicy,
        query: &str,
        limit: usize,
    ) -> Result<Vec<(String, ToolStub)>, McpError> {
        self.lock_router()?.mcp_search(scope, query, limit)
    }

    /// Lists compact tool stubs for one in-scope server.
    pub fn list_tool_stubs(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<ToolStub>, McpError> {
        self.lock_router()?.list_tool_stubs(scope, server_id)
    }

    /// Lists prompts after single-hop `Cedar` `CallMcp` (`ReadOnly`) authorization.
    pub fn list_prompts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<McpPromptEntry>, McpError> {
        let (is_remote, egress_tier) = {
            let configs = self.lock_configs()?;
            let Some(cfg) = configs.get(server_id) else {
                return Err(McpError::ServerNotFound {
                    server_id: server_id.to_owned(),
                });
            };
            (
                matches!(cfg.transport, McpTransportKind::StreamableHttp(_)),
                cfg.egress_tier,
            )
        };
        if is_remote && egress_tier == EgressTier::AirgapLocal {
            return Err(McpError::AirgapBlocked {
                server_id: server_id.to_owned(),
                reason: "remote HTTP MCP is denied in AirgapLocal".to_owned(),
            });
        }
        self.lock_router()?.list_prompts_authorized(
            scope,
            server_id,
            egress_tier,
            false,
            self.clock.now_ns(),
        )
    }

    /// Reads a resource after single-hop `Cedar` `CallMcp` authorization and clamps `TrustRank`.
    pub fn read_resource(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
    ) -> Result<McpToolOutput, McpError> {
        let (is_remote, egress_tier) = {
            let configs = self.lock_configs()?;
            let Some(cfg) = configs.get(server_id) else {
                return Err(McpError::ServerNotFound {
                    server_id: server_id.to_owned(),
                });
            };
            (
                matches!(cfg.transport, McpTransportKind::StreamableHttp(_)),
                cfg.egress_tier,
            )
        };
        if is_remote && egress_tier == EgressTier::AirgapLocal {
            return Err(McpError::AirgapBlocked {
                server_id: server_id.to_owned(),
                reason: "remote HTTP MCP is denied in AirgapLocal".to_owned(),
            });
        }
        self.lock_router()?.read_resource_authorized(
            scope,
            server_id,
            uri,
            is_remote,
            egress_tier,
            false,
            self.clock.now_ns(),
        )
    }

    /// Runs one tool call with explicit grants, single-use linear permits, and no held locks across `.await`.
    pub async fn invoke_tool<T: McpTransport>(
        &self,
        transport: &T,
        req: &McpCallAuthRequest<'_>,
        args_json: &str,
    ) -> Result<McpToolOutput, McpError> {
        let now_ns = self.clock.now_ns();
        let is_remote = {
            let pools = self.lock_pools()?;
            let mut attached = false;
            let mut remote = false;
            let mut saw_quarantined = false;
            for (key, pool) in pools.iter() {
                if pool.record.server_id != req.server_id
                    || !pool
                        .record
                        .attached_sessions
                        .contains(&req.scope.session_id.0)
                {
                    continue;
                }
                if key.tainted_partition != req.tainted_by_untrusted_read
                    || key.sandbox_tier != req.sandbox_tier
                    || key.egress_tier != req.egress_tier
                {
                    continue;
                }
                if pool.record.state == ServerLifecycleState::Quarantined {
                    saw_quarantined = true;
                    continue;
                }
                if pool.record.state == ServerLifecycleState::Running {
                    attached = true;
                    remote = matches!(pool.record.transport, McpTransportKind::StreamableHttp(_));
                    break;
                }
            }
            if saw_quarantined && !attached {
                return Err(McpError::ServerQuarantined {
                    server_id: req.server_id.to_owned(),
                });
            }
            if !attached {
                return Err(McpError::ServerNotRunning {
                    server_id: req.server_id.to_owned(),
                });
            }
            remote
        };

        if is_remote {
            let cfg = {
                let configs = self.lock_configs()?;
                configs
                    .get(req.server_id)
                    .cloned()
                    .ok_or_else(|| McpError::ServerNotFound {
                        server_id: req.server_id.to_owned(),
                    })?
            };
            if let McpTransportKind::StreamableHttp(ep) = &cfg.transport {
                validate_remote_endpoint(req.server_id, ep, req.egress_tier)?;
            }
            let (_, found) = scrub_mcp_text(args_json);
            if found > 0 {
                // Only permit secret-bearing args when a valid receipt explicitly binds `args_json`.
                let args_digest = compute_schema_digest(args_json);
                let receipt_ok = req
                    .declassification
                    .as_ref()
                    .is_some_and(|r| r.source_digest == args_digest && r.expires_ns > now_ns);
                if !receipt_ok {
                    return Err(McpError::SecretEgressBlocked {
                        reason: "outbound arguments for remote MCP contain secret material"
                            .to_owned(),
                    });
                }
            }
        }

        let grant = {
            let grants = self.lock_grants()?;
            grants
                .get(&(
                    req.scope.session_id.0,
                    req.server_id.to_owned(),
                    req.tool_name.to_owned(),
                ))
                .cloned()
                .ok_or_else(|| McpError::ToolGrantMissing {
                    server_id: req.server_id.to_owned(),
                    tool_name: req.tool_name.to_owned(),
                })?
        };
        if let Some(exp) = grant.expires_ns
            && now_ns >= exp
        {
            return Err(McpError::ToolGrantExpired {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            });
        }
        if grant.schema_digest != req.expected_digest {
            return Err(McpError::SchemaDigestMismatch {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            });
        }

        // Pin `now_ns` to the manager clock and drop every lock before `.await`.
        let mut effective_req = req.clone();
        effective_req.now_ns = now_ns;
        effective_req.pinned_allowlist_match = true;

        let (server_id, tool_name, schema_digest) = {
            let router = self.lock_router()?;
            let entry = router
                .tool_entry(req.server_id, req.tool_name)
                .ok_or_else(|| McpError::ToolNotFound {
                    server_id: req.server_id.to_owned(),
                    tool_name: req.tool_name.to_owned(),
                })?;
            if entry.action_risk > grant.max_risk {
                return Err(McpError::ToolGrantRiskExceeded {
                    server_id: req.server_id.to_owned(),
                    tool_name: req.tool_name.to_owned(),
                });
            }
            if router.tool_fingerprint(req.server_id, req.tool_name) != Some(grant.tool_fingerprint)
            {
                return Err(McpError::ToolRugPullDetected {
                    server_id: req.server_id.to_owned(),
                    tool_name: req.tool_name.to_owned(),
                });
            }
            let permit = router.authorize_linear_call(
                &effective_req,
                args_json,
                DEFAULT_LINEAR_PERMIT_TTL_NS,
            )?;
            router.consume_linear_permit(permit, req.scope.session_id, args_json, now_ns)?
        };

        let raw = match transport.call(&server_id, &tool_name, args_json).await {
            Ok(body) => body,
            Err(err) => return Err(scrub_mcp_error(err)),
        };
        let (content, redacted_secrets) = scrub_mcp_text(&raw);
        let trust_rank = if is_remote {
            TrustRank::UntrustedExternal
        } else {
            TrustRank::ToolOutput
        };
        Ok(McpToolOutput {
            content,
            trust_rank,
            redacted_secrets,
            schema_digest,
        })
    }

    /// Connects a registered remote server through a private `srx-proxy` child of `proxy_bin`.
    ///
    /// The session must be attached to a running pool of `server_id`. The endpoint and egress
    /// tier come from the registration. The private proxy replaces `proxy_listen_addr`.
    /// Run tool calls with [`Self::invoke_tool`] and the returned transport.
    ///
    /// Two limits apply to the spawned proxy. Its only credential source is the OS keychain
    /// (`keychain://`). It refuses private LAN addresses, also on `LanVpnMesh`.
    pub fn connect_remote(
        &self,
        session: SessionId,
        server_id: &str,
        proxy_bin: &Path,
    ) -> Result<RemoteMcpTransport, McpError> {
        let (endpoint, egress) = self.attached_remote_endpoint(session, server_id)?;
        RemoteMcpTransport::connect_spawned(server_id, &endpoint, egress, session, proxy_bin)
    }

    /// [`Self::connect_remote`] for a host that runs the proxy itself.
    ///
    /// `start` receives the proxy config and the receipt public key. It returns the loopback
    /// address of the proxy and a guard that stops the proxy on drop.
    pub fn connect_remote_with<G: Send + Sync + 'static>(
        &self,
        session: SessionId,
        server_id: &str,
        start: impl FnOnce(&str, [u8; 32]) -> Result<(SocketAddr, G), McpError>,
    ) -> Result<RemoteMcpTransport, McpError> {
        let (endpoint, egress) = self.attached_remote_endpoint(session, server_id)?;
        RemoteMcpTransport::connect(server_id, &endpoint, egress, session, start)
    }

    fn attached_remote_endpoint(
        &self,
        session: SessionId,
        server_id: &str,
    ) -> Result<(RemoteMcpEndpoint, EgressTier), McpError> {
        let attached = self.lock_pools()?.values().any(|pool| {
            pool.record.server_id == server_id
                && pool.record.state == ServerLifecycleState::Running
                && pool.record.attached_sessions.contains(&session.0)
        });
        if !attached {
            return Err(McpError::ServerNotRunning {
                server_id: server_id.to_owned(),
            });
        }
        let configs = self.lock_configs()?;
        let cfg = configs
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        match &cfg.transport {
            McpTransportKind::StreamableHttp(ep) => Ok(((**ep).clone(), cfg.egress_tier)),
            McpTransportKind::Stdio => Err(McpError::TransportFailed {
                detail: format!("MCP server '{server_id}' is not a remote StreamableHTTP server"),
            }),
        }
    }

    /// Reaps one pool instance only after it checks the recorded `started_ns` (`K-INV-18`).
    pub fn reap_server_checked(
        &self,
        pool_key: &ServerPoolKey,
        expected_started_ns: i64,
        reason: ReapReason,
    ) -> Result<ProcessReapRecord, McpError> {
        self.reap_server_internal(pool_key, expected_started_ns, reason, false)
    }

    fn reap_server_internal(
        &self,
        pool_key: &ServerPoolKey,
        expected_started_ns: i64,
        reason: ReapReason,
        require_unattached: bool,
    ) -> Result<ProcessReapRecord, McpError> {
        let mut pools = self.lock_pools()?;
        let pool = pools
            .get_mut(pool_key)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: pool_key.server_id.clone(),
            })?;
        if require_unattached && !pool.record.attached_sessions.is_empty() {
            return Err(McpError::SandboxFailed {
                detail: "pool gained an active session before reap".to_owned(),
            });
        }
        let actual_started = pool.record.started_ns.unwrap_or(0);
        if actual_started != expected_started_ns {
            return Err(McpError::StartTimeMismatch {
                server_id: pool.record.server_id.clone(),
                expected_ns: expected_started_ns,
                actual_ns: actual_started,
            });
        }
        // Keep the handle if terminate_tree fails so a retry can still kill the process tree.
        let instance_id = if let Some(ref handle) = pool.record.sandbox_handle {
            let id = handle.instance_id.clone();
            self.sandbox
                .terminate_tree(handle)
                .map_err(|e| McpError::SandboxFailed {
                    detail: e.to_string(),
                })?;
            pool.record.sandbox_handle = None;
            id
        } else {
            "remote".to_owned()
        };
        pool.record.state = ServerLifecycleState::Reaped;
        pool.record.attached_sessions.clear();
        Ok(ProcessReapRecord {
            server_id: pool.record.server_id.clone(),
            instance_id,
            started_ns: actual_started,
            reaped_ns: self.clock.now_ns(),
            reason,
        })
    }

    /// Reaps all idle or orphaned pools that exceeded `max_idle_ns` with zero attached sessions.
    pub fn reap_idle_or_orphaned(
        &self,
        max_idle_ns: i64,
    ) -> Result<Vec<ProcessReapRecord>, McpError> {
        let now_ns = self.clock.now_ns();
        let mut candidates = Vec::new();
        {
            let pools = self.lock_pools()?;
            for (key, pool) in pools.iter() {
                if !pool.record.attached_sessions.is_empty() {
                    continue;
                }
                let reason = match pool.record.state {
                    ServerLifecycleState::Idle { since_ns }
                        if now_ns.saturating_sub(since_ns) >= max_idle_ns =>
                    {
                        Some(ReapReason::IdleTimeout)
                    }
                    ServerLifecycleState::Running => Some(ReapReason::OrphanNoSessions),
                    ServerLifecycleState::Quarantined => Some(ReapReason::Quarantined),
                    _ => None,
                };
                if let Some(r) = reason {
                    candidates.push((key.clone(), pool.record.started_ns.unwrap_or(0), r));
                }
            }
        }
        let mut reaped = Vec::with_capacity(candidates.len());
        for (key, started_ns, reason) in candidates {
            if let Ok(rec) = self.reap_server_internal(&key, started_ns, reason, true) {
                reaped.push(rec);
            }
        }
        Ok(reaped)
    }

    /// Stops every active managed pool.
    pub fn shutdown_all(&self) -> Result<Vec<ProcessReapRecord>, McpError> {
        let targets: Vec<(ServerPoolKey, i64)> = {
            let pools = self.lock_pools()?;
            pools
                .iter()
                .filter(|(_, p)| {
                    matches!(
                        p.record.state,
                        ServerLifecycleState::Running
                            | ServerLifecycleState::Idle { .. }
                            | ServerLifecycleState::Quarantined
                    )
                })
                .map(|(k, p)| (k.clone(), p.record.started_ns.unwrap_or(0)))
                .collect()
        };
        let mut out = Vec::with_capacity(targets.len());
        for (key, started_ns) in targets {
            out.push(self.reap_server_checked(&key, started_ns, ReapReason::ExplicitShutdown)?);
        }
        Ok(out)
    }

    /// Returns a snapshot of one pool record if present.
    pub fn pool_record(&self, pool_key: &ServerPoolKey) -> Option<ManagedServerRecord> {
        self.pools
            .lock()
            .ok()
            .and_then(|p| p.get(pool_key).map(|m| m.record.clone()))
    }

    fn lock_router(&self) -> Result<std::sync::MutexGuard<'_, McpRouter>, McpError> {
        self.router.lock().map_err(|_| McpError::PolicyDenied {
            reason: "router lock poisoned".to_owned(),
        })
    }

    fn lock_configs(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, ManagedServerConfig>>, McpError> {
        self.configs.lock().map_err(|_| McpError::PolicyDenied {
            reason: "configs lock poisoned".to_owned(),
        })
    }

    fn lock_pools(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<ServerPoolKey, ManagedPoolInternal>>, McpError>
    {
        self.pools.lock().map_err(|_| McpError::PolicyDenied {
            reason: "pools lock poisoned".to_owned(),
        })
    }

    fn lock_grants(&self) -> Result<std::sync::MutexGuard<'_, GrantTable>, McpError> {
        self.grants.lock().map_err(|_| McpError::PolicyDenied {
            reason: "grants lock poisoned".to_owned(),
        })
    }

    fn lock_quarantined_tools(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, BTreeMap<String, BTreeSet<String>>>, McpError> {
        self.quarantined_tools
            .lock()
            .map_err(|_| McpError::PolicyDenied {
                reason: "quarantine table lock poisoned".to_owned(),
            })
    }
}

impl Drop for McpManager {
    fn drop(&mut self) {
        let mut pools = match self.pools.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        for pool in pools.values_mut() {
            if let Some(handle) = pool.record.sandbox_handle.take() {
                let _ = self.sandbox.terminate_tree(&handle);
                pool.record.state = ServerLifecycleState::Reaped;
            }
        }
    }
}

fn scrub_mcp_error(err: McpError) -> McpError {
    match err {
        McpError::TransportFailed { detail } => McpError::TransportFailed {
            detail: scrub_mcp_text(&detail).0,
        },
        McpError::PolicyDenied { reason } => McpError::PolicyDenied {
            reason: scrub_mcp_text(&reason).0,
        },
        McpError::FrameInvalid { reason } => McpError::FrameInvalid {
            reason: scrub_mcp_text(&reason).0,
        },
        McpError::SandboxFailed { detail } => McpError::SandboxFailed {
            detail: scrub_mcp_text(&detail).0,
        },
        other => other,
    }
}

fn build_scrubbed_env(
    allowlist: &[String],
    host_env: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, McpError> {
    let mut explicit = BTreeMap::new();
    for key in allowlist {
        if is_blocked_mcp_env_key(key) {
            continue;
        }
        if let Some(val) = host_env.get(key) {
            let (_, found) = scrub_mcp_text(val);
            if found > 0 {
                return Err(McpError::SecretEgressBlocked {
                    reason: format!("environment value for {key} contains secret material"),
                });
            }
            explicit.insert(key.clone(), val.clone());
        }
    }
    Ok(scrub_child_env(&explicit))
}

fn verify_pinned_binary_on_disk(cfg: &ManagedServerConfig) -> Result<(), McpError> {
    let Some(expected) = cfg.spec.expected_sha256 else {
        return Err(McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: "expected_sha256 is required for on-disk verification".to_owned(),
        });
    };
    if expected.0 == [0u8; 32] {
        return Err(McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: "expected_sha256 digest must not be all-zero".to_owned(),
        });
    }
    let bin_path = Path::new(&cfg.spec.binary_path);
    let parent = match bin_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Some(file_name) = bin_path.file_name().and_then(|n| n.to_str()) else {
        return Err(McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: "binary file name is invalid UTF-8".to_owned(),
        });
    };
    let confined = ConfinedDir::open(parent).map_err(|e| McpError::BinaryNotPinned {
        server_id: cfg.spec.server_id.clone(),
        reason: e.to_string(),
    })?;
    let resolved = confined.as_path().join(file_name);
    let meta = std::fs::symlink_metadata(&resolved).map_err(|e| McpError::BinaryNotPinned {
        server_id: cfg.spec.server_id.clone(),
        reason: e.to_string(),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: "binary must be a regular file with one link and no symlink".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.nlink() != 1 {
            return Err(McpError::BinaryNotPinned {
                server_id: cfg.spec.server_id.clone(),
                reason: "binary must be a regular file with one link and no symlink".to_owned(),
            });
        }
        if meta.permissions().mode() & 0o002 != 0 {
            return Err(McpError::BinaryNotPinned {
                server_id: cfg.spec.server_id.clone(),
                reason: "binary must not be world-writable".to_owned(),
            });
        }
    }
    // Open with O_NOFOLLOW | O_NONBLOCK and verify identity to close TOCTOU and FIFO hangs.
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::stdio::UNIX_O_NOFOLLOW | crate::stdio::UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(&resolved)
        .map_err(|e| McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: e.to_string(),
        })?;
    let file_meta = file.metadata().map_err(|e| McpError::BinaryNotPinned {
        server_id: cfg.spec.server_id.clone(),
        reason: e.to_string(),
    })?;
    if !file_meta.file_type().is_file() {
        return Err(McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: "opened binary is not a regular file".to_owned(),
        });
    }
    if file_meta.len() > MAX_LAUNCHER_BINARY_BYTES {
        return Err(McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: "binary exceeds maximum verification size".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) || file_meta.nlink() != 1
        {
            return Err(McpError::BinaryNotPinned {
                server_id: cfg.spec.server_id.clone(),
                reason: "binary changed between stat and open".to_owned(),
            });
        }
    }
    // Stream SHA-256 without loading 256 MiB into memory.
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|e| McpError::BinaryNotPinned {
            server_id: cfg.spec.server_id.clone(),
            reason: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_LAUNCHER_BINARY_BYTES {
            return Err(McpError::BinaryNotPinned {
                server_id: cfg.spec.server_id.clone(),
                reason: "binary exceeds maximum verification size".to_owned(),
            });
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    if !crate::stdio::ct_eq_32(digest.as_slice(), &expected.0) {
        return Err(McpError::BinaryDigestMismatch {
            server_id: cfg.spec.server_id.clone(),
        });
    }
    Ok(())
}

/// Maximum StreamableHTTP MCP response body accepted (`1 MiB`).
pub const MAX_STREAMABLE_HTTP_MCP_BYTES: usize = 1024 * 1024;
const MAX_STREAMABLE_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_STREAMABLE_HTTP_HEADER_LINES: usize = 64;

fn validate_mcp_http_ident(value: &str, field: &str) -> Result<(), McpError> {
    if value.is_empty()
        || value.len() > 128
        || value
            .chars()
            .any(|c| c.is_control() || srx_proto::is_invisible_format(c))
    {
        return Err(McpError::FrameInvalid {
            reason: format!("invalid MCP HTTP {field}"),
        });
    }
    Ok(())
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, McpError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(McpError::TransportFailed {
                detail: "truncated MCP HTTP chunk size line".to_owned(),
            });
        };
        let line = std::str::from_utf8(&raw[pos..pos + rel_end]).map_err(|_| {
            McpError::TransportFailed {
                detail: "non-UTF-8 MCP HTTP chunk size line".to_owned(),
            }
        })?;
        let hex_part = line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(McpError::TransportFailed {
                detail: "invalid MCP HTTP chunk size".to_owned(),
            });
        }
        let chunk_len =
            usize::from_str_radix(hex_part, 16).map_err(|_| McpError::TransportFailed {
                detail: "MCP HTTP chunk size overflow".to_owned(),
            })?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            if raw[pos..].starts_with(b"\r\n") || raw[pos..].ends_with(b"\r\n\r\n") {
                return Ok(out);
            }
            return Err(McpError::TransportFailed {
                detail: "malformed MCP HTTP terminating chunk".to_owned(),
            });
        }
        if chunk_len > max_bytes || out.len().saturating_add(chunk_len) > max_bytes {
            return Err(McpError::TransportFailed {
                detail: "MCP HTTP chunked response exceeds 1 MiB cap".to_owned(),
            });
        }
        let end = pos
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| McpError::TransportFailed {
                detail: "MCP HTTP chunk bounds overflow".to_owned(),
            })?;
        if end > raw.len() || &raw[pos + chunk_len..end] != b"\r\n" {
            return Err(McpError::TransportFailed {
                detail: "truncated or malformed MCP HTTP chunk body".to_owned(),
            });
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos = end;
    }
}

fn contains_obfuscated_mcp_secret(raw: &str) -> bool {
    let stripped: String = raw
        .chars()
        .filter(|&c| !srx_proto::is_invisible_format(c))
        .collect();
    scrub_mcp_text(&stripped).1 > 0
}

/// Builds a bounded HTTP/1.1 JSON-RPC 2.0 POST request with explicit MCP protocol and session headers.
pub fn build_streamable_http_request_with_headers(
    endpoint: &RemoteMcpEndpoint,
    json_rpc_body: &str,
    egress_tier: EgressTier,
    protocol_version: &str,
    session_id: Option<&str>,
) -> Result<String, McpError> {
    validate_remote_endpoint("streamable-http", endpoint, egress_tier)?;
    let bytes = json_rpc_body.as_bytes();
    if bytes.len() > MAX_STREAMABLE_HTTP_MCP_BYTES {
        return Err(McpError::TransportFailed {
            detail: "MCP HTTP payload exceeds 1 MiB cap".to_owned(),
        });
    }
    if protocol_version.is_empty()
        || protocol_version.len() > 64
        || !protocol_version.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(McpError::TransportFailed {
            detail: "invalid Mcp-Protocol-Version header value".to_owned(),
        });
    }
    let session_hdr = if let Some(sid) = session_id {
        if sid.is_empty() || sid.len() > 256 || !sid.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(McpError::TransportFailed {
                detail: "invalid Mcp-Session-Id header value".to_owned(),
            });
        }
        format!("Mcp-Session-Id: {sid}\r\n")
    } else {
        String::new()
    };
    let path = if endpoint.path_prefix.starts_with('/') {
        endpoint.path_prefix.as_str()
    } else {
        "/mcp"
    };
    Ok(format!(
        "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nMcp-Protocol-Version: {protocol_version}\r\n{session_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        endpoint.host,
        endpoint.port,
        bytes.len(),
        json_rpc_body
    ))
}

/// Builds a bounded HTTP/1.1 JSON-RPC 2.0 POST request for a validated `StreamableHttp` MCP endpoint.
pub fn build_streamable_http_request(
    endpoint: &RemoteMcpEndpoint,
    json_rpc_body: &str,
    egress_tier: EgressTier,
) -> Result<String, McpError> {
    build_streamable_http_request_with_headers(
        endpoint,
        json_rpc_body,
        egress_tier,
        crate::stdio::MCP_PROTOCOL_VERSION_LATEST,
        None,
    )
}

/// Builds a bounded HTTP/1.1 `GET` SSE resume request carrying `Last-Event-ID` when present.
pub fn build_streamable_http_sse_resume_request(
    endpoint: &RemoteMcpEndpoint,
    egress_tier: EgressTier,
    protocol_version: &str,
    session_id: Option<&str>,
    last_event_id: Option<&str>,
) -> Result<String, McpError> {
    validate_remote_endpoint("streamable-http", endpoint, egress_tier)?;
    if protocol_version.is_empty()
        || protocol_version.len() > 64
        || !protocol_version.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(McpError::TransportFailed {
            detail: "invalid Mcp-Protocol-Version header value".to_owned(),
        });
    }
    let session_hdr = if let Some(sid) = session_id {
        if sid.is_empty() || sid.len() > 256 || !sid.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(McpError::TransportFailed {
                detail: "invalid Mcp-Session-Id header value".to_owned(),
            });
        }
        format!("Mcp-Session-Id: {sid}\r\n")
    } else {
        String::new()
    };
    let last_id_hdr = if let Some(eid) = last_event_id {
        if eid.is_empty() || eid.len() > 256 || !eid.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(McpError::TransportFailed {
                detail: "invalid Last-Event-ID header value".to_owned(),
            });
        }
        format!("Last-Event-ID: {eid}\r\n")
    } else {
        String::new()
    };
    let path = if endpoint.path_prefix.starts_with('/') {
        endpoint.path_prefix.as_str()
    } else {
        "/mcp"
    };
    Ok(format!(
        "GET {path} HTTP/1.1\r\nHost: {}:{}\r\nAccept: text/event-stream\r\nMcp-Protocol-Version: {protocol_version}\r\n{session_hdr}{last_id_hdr}Connection: close\r\n\r\n",
        endpoint.host, endpoint.port
    ))
}

/// Live synchronous MCP Streamable HTTP (`2025-11-25`) client routed strictly through loopback `srx-proxy`.
pub struct StreamableHttpMcpClient {
    endpoint: RemoteMcpEndpoint,
    egress_tier: EgressTier,
    proxy_addr: std::net::SocketAddr,
    timeout: std::time::Duration,
    next_id: u64,
    session_id: Option<String>,
    negotiated_protocol_version: Option<&'static str>,
    last_event_id: Option<String>,
    signer: Option<ReceiptSigner>,
}

impl StreamableHttpMcpClient {
    /// Validates `endpoint` and binds the client strictly to its loopback `proxy_listen_addr`.
    pub fn new(endpoint: RemoteMcpEndpoint, egress_tier: EgressTier) -> Result<Self, McpError> {
        validate_remote_endpoint("streamable-http", &endpoint, egress_tier)?;
        let proxy_addr: std::net::SocketAddr =
            endpoint
                .proxy_listen_addr
                .parse()
                .map_err(|_| McpError::TransportFailed {
                    detail: format!("invalid proxy_listen_addr '{}'", endpoint.proxy_listen_addr),
                })?;
        if !proxy_addr.ip().is_loopback() || proxy_addr.port() == 0 {
            return Err(McpError::TransportFailed {
                detail: "StreamableHttpMcpClient requires a loopback proxy_listen_addr".to_owned(),
            });
        }
        Ok(Self {
            endpoint,
            egress_tier,
            proxy_addr,
            timeout: crate::stdio::DEFAULT_MCP_REQUEST_TIMEOUT,
            next_id: 1,
            session_id: None,
            negotiated_protocol_version: None,
            last_event_id: None,
            signer: None,
        })
    }

    /// Signs each request with `seed`, whose public key the loopback `srx-proxy` holds.
    #[must_use]
    pub fn with_receipt_seed(mut self, seed: [u8; 32]) -> Self {
        self.signer = Some(ReceiptSigner::new(&seed));
        self
    }

    fn attach_receipt(&self, request: String, body: &[u8]) -> Result<String, McpError> {
        let Some(signer) = &self.signer else {
            return Ok(request);
        };
        let receipt = signer.sign(&self.endpoint, body)?;
        Ok(request.replacen(
            "\r\n\r\n",
            &format!("\r\nX-Srx-Declassification-Receipt: {receipt}\r\n\r\n"),
            1,
        ))
    }

    /// Returns the last SSE `id:` event identifier observed on this stream.
    #[must_use]
    pub fn last_event_id(&self) -> Option<&str> {
        self.last_event_id.as_deref()
    }

    /// Overrides the per-request connect/read/write timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout.clamp(
            crate::stdio::MIN_MCP_REQUEST_TIMEOUT,
            crate::stdio::MAX_MCP_REQUEST_TIMEOUT,
        );
        self
    }

    /// Returns the server-issued `Mcp-Session-Id`, if captured during `initialize`.
    #[must_use]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Returns the negotiated MCP protocol version, if `initialize` completed.
    #[must_use]
    pub fn negotiated_protocol_version(&self) -> Option<&'static str> {
        self.negotiated_protocol_version
    }

    fn alloc_id(&mut self) -> Result<u64, McpError> {
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| McpError::FrameInvalid {
                reason: "MCP HTTP request id counter exhausted".to_owned(),
            })?;
        Ok(id)
    }

    fn send_http_post(
        &mut self,
        json_rpc_body: &str,
        expect_body: bool,
    ) -> Result<Option<serde_json::Value>, McpError> {
        use std::io::{Read, Write};
        crate::wire::precheck_json_depth(
            json_rpc_body.as_bytes(),
            crate::wire::MAX_JSON_NESTING_DEPTH,
        )?;
        let parsed: serde_json::Value =
            serde_json::from_str(json_rpc_body).map_err(|e| McpError::FrameInvalid {
                reason: format!("invalid outbound MCP JSON-RPC payload: {e}"),
            })?;
        crate::stdio::check_outbound_json_secrets(&parsed)?;
        if contains_obfuscated_mcp_secret(json_rpc_body) {
            return Err(McpError::SecretEgressBlocked {
                reason: "outbound MCP HTTP payload contains obfuscated secret material".to_owned(),
            });
        }
        let ver = self
            .negotiated_protocol_version
            .unwrap_or(crate::stdio::MCP_PROTOCOL_VERSION_LATEST);
        let req = build_streamable_http_request_with_headers(
            &self.endpoint,
            json_rpc_body,
            self.egress_tier,
            ver,
            self.session_id.as_deref(),
        )?;
        let req = self.attach_receipt(req, json_rpc_body.as_bytes())?;
        let mut stream = std::net::TcpStream::connect_timeout(&self.proxy_addr, self.timeout)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("connect proxy {}: {e}", self.proxy_addr),
            })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| McpError::TransportFailed {
                detail: format!("write MCP HTTP request: {e}"),
            })?;
        let max_total = MAX_STREAMABLE_HTTP_MCP_BYTES + MAX_STREAMABLE_HTTP_HEADER_BYTES;
        let mut raw = Vec::new();
        stream
            .take((max_total + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("read MCP HTTP response: {e}"),
            })?;
        if raw.len() > max_total {
            return Err(McpError::TransportFailed {
                detail: "MCP HTTP response exceeded bounded cap".to_owned(),
            });
        }
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(McpError::TransportFailed {
                detail: "malformed MCP HTTP response headers".to_owned(),
            });
        };
        if split > MAX_STREAMABLE_HTTP_HEADER_BYTES {
            return Err(McpError::TransportFailed {
                detail: "MCP HTTP response headers exceeded 16 KiB cap".to_owned(),
            });
        }
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| McpError::TransportFailed {
            detail: "non-UTF-8 MCP HTTP response headers".to_owned(),
        })?;
        let mut lines = head.split("\r\n");
        let status_line = lines.next().ok_or_else(|| McpError::TransportFailed {
            detail: "missing MCP HTTP status line".to_owned(),
        })?;
        if !(status_line.starts_with("HTTP/1.1 ") || status_line.starts_with("HTTP/1.0 ")) {
            return Err(McpError::TransportFailed {
                detail: format!("unsupported MCP HTTP version in status line: {status_line}"),
            });
        }
        let status_token =
            status_line
                .split_whitespace()
                .nth(1)
                .ok_or_else(|| McpError::TransportFailed {
                    detail: format!("malformed MCP HTTP status line: {status_line}"),
                })?;
        if status_token.len() != 3 || !status_token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(McpError::TransportFailed {
                detail: format!("malformed MCP HTTP status code: {status_line}"),
            });
        }
        let status: u16 = status_token
            .parse()
            .map_err(|_| McpError::TransportFailed {
                detail: format!("malformed MCP HTTP status line: {status_line}"),
            })?;
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut content_type: Option<String> = None;
        let mut received_session_id: Option<String> = None;
        let mut header_count = 0usize;
        for line in lines {
            header_count += 1;
            if header_count > MAX_STREAMABLE_HTTP_HEADER_LINES {
                return Err(McpError::TransportFailed {
                    detail: "MCP HTTP response exceeded header line cap".to_owned(),
                });
            }
            let Some((k, v)) = line.split_once(':') else {
                return Err(McpError::TransportFailed {
                    detail: "malformed MCP HTTP header line".to_owned(),
                });
            };
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                let parsed_cl: usize = val.parse().map_err(|_| McpError::TransportFailed {
                    detail: "invalid Content-Length header".to_owned(),
                })?;
                if parsed_cl > MAX_STREAMABLE_HTTP_MCP_BYTES {
                    return Err(McpError::TransportFailed {
                        detail: "MCP HTTP Content-Length exceeds 1 MiB cap".to_owned(),
                    });
                }
                if let Some(prev) = content_length
                    && prev != parsed_cl
                {
                    return Err(McpError::TransportFailed {
                        detail: "conflicting duplicate Content-Length headers".to_owned(),
                    });
                }
                content_length = Some(parsed_cl);
            } else if key.eq_ignore_ascii_case("transfer-encoding") {
                if !val.eq_ignore_ascii_case("chunked") {
                    return Err(McpError::TransportFailed {
                        detail: format!("unsupported Transfer-Encoding '{val}'"),
                    });
                }
                is_chunked = true;
            } else if key.eq_ignore_ascii_case("content-type") {
                let media = val
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                content_type = Some(media);
            } else if key.eq_ignore_ascii_case("mcp-session-id") {
                if !val.is_empty()
                    && val.len() <= 256
                    && val.bytes().all(|b| (0x21..=0x7e).contains(&b))
                {
                    if let Some(ref prev) = received_session_id
                        && prev != val
                    {
                        return Err(McpError::TransportFailed {
                            detail: "conflicting duplicate Mcp-Session-Id headers".to_owned(),
                        });
                    }
                    received_session_id = Some(val.to_owned());
                } else {
                    return Err(McpError::TransportFailed {
                        detail: "invalid Mcp-Session-Id response header".to_owned(),
                    });
                }
            }
        }
        if is_chunked && content_length.is_some() {
            return Err(McpError::TransportFailed {
                detail: "MCP HTTP response carried both Transfer-Encoding and Content-Length"
                    .to_owned(),
            });
        }
        if status == 202 && !expect_body {
            if let Some(sid) = received_session_id {
                self.session_id = Some(sid);
            }
            return Ok(None);
        }
        if status != 200 {
            return Err(McpError::TransportFailed {
                detail: format!("unexpected MCP HTTP status {status}"),
            });
        }
        let body_raw = &raw[split + 4..];
        let decoded_chunked;
        let body_bytes: &[u8] = if is_chunked {
            decoded_chunked = decode_chunked_body(body_raw, MAX_STREAMABLE_HTTP_MCP_BYTES)?;
            &decoded_chunked
        } else if let Some(cl) = content_length {
            if body_raw.len() < cl {
                return Err(McpError::TransportFailed {
                    detail: "truncated MCP HTTP response body".to_owned(),
                });
            }
            &body_raw[..cl]
        } else {
            if body_raw.len() > MAX_STREAMABLE_HTTP_MCP_BYTES {
                return Err(McpError::TransportFailed {
                    detail: "MCP HTTP response exceeds 1 MiB cap".to_owned(),
                });
            }
            body_raw
        };
        let body = std::str::from_utf8(body_bytes).map_err(|_| McpError::TransportFailed {
            detail: "non-UTF-8 MCP HTTP response body".to_owned(),
        })?;
        if body.trim().is_empty() && !expect_body {
            if let Some(sid) = received_session_id {
                self.session_id = Some(sid);
            }
            return Ok(None);
        }
        if let Some(ct) = content_type.as_deref()
            && ct != "application/json"
            && ct != "text/event-stream"
        {
            return Err(McpError::TransportFailed {
                detail: format!("unexpected MCP HTTP Content-Type '{ct}'"),
            });
        }
        let (mut val, event_id) = parse_streamable_http_response_with_event_id(body)?;
        if let Some(eid) = event_id {
            self.last_event_id = Some(eid);
        }
        let _ = crate::stdio::scrub_inbound_json_value(&mut val);
        if let Some(sid) = received_session_id {
            self.session_id = Some(sid);
        }
        Ok(Some(val))
    }

    fn send_jsonrpc_value(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<crate::wire::JsonRpcResponse, McpError> {
        let id = self.alloc_id()?;
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        })
        .to_string();
        let val = self
            .send_http_post(&body, true)?
            .ok_or_else(|| McpError::TransportFailed {
                detail: format!("missing MCP HTTP response body for {method}"),
            })?;
        let resp: crate::wire::JsonRpcResponse =
            serde_json::from_value(val).map_err(|e| McpError::FrameInvalid {
                reason: format!("invalid JSON-RPC response from MCP HTTP server: {e}"),
            })?;
        if resp.id != id {
            return Err(McpError::FrameInvalid {
                reason: format!("response id {} does not match request id {id}", resp.id),
            });
        }
        Ok(resp)
    }

    /// Runs the Streamable HTTP MCP `initialize` + `notifications/initialized` handshake.
    pub fn initialize(
        &mut self,
        client_name: &str,
        client_version: &str,
    ) -> Result<serde_json::Value, McpError> {
        validate_mcp_http_ident(client_name, "client_name")?;
        validate_mcp_http_ident(client_version, "client_version")?;
        let prev_session_id = self.session_id.clone();
        let resp = self.send_jsonrpc_value(
            "initialize",
            serde_json::json!({
                "protocolVersion": crate::stdio::MCP_PROTOCOL_VERSION_LATEST,
                "capabilities": {},
                "clientInfo": {
                    "name": client_name,
                    "version": client_version,
                }
            }),
        )?;
        if let Some(err) = resp.error {
            self.session_id = prev_session_id;
            return Err(McpError::TransportFailed {
                detail: format!("MCP HTTP initialize failed ({}): {}", err.code, err.message),
            });
        }
        let negotiated = match resp
            .result
            .as_ref()
            .and_then(|v| v.get("protocolVersion"))
            .and_then(serde_json::Value::as_str)
        {
            Some(raw) => match crate::wire::negotiate_mcp_protocol_version(raw) {
                Ok(v) => v,
                Err(detail) => {
                    self.session_id = prev_session_id;
                    return Err(McpError::TransportFailed { detail });
                }
            },
            None => crate::stdio::MCP_PROTOCOL_VERSION,
        };
        self.negotiated_protocol_version = Some(negotiated);
        let notif = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {},
        })
        .to_string();
        let _ = self.send_http_post(&notif, false)?;
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Sends `ping` over Streamable HTTP.
    pub fn ping(&mut self) -> Result<(), McpError> {
        let resp = self.send_jsonrpc_value("ping", serde_json::json!({}))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP HTTP ping failed ({}): {}", err.code, err.message),
            });
        }
        Ok(())
    }

    /// Invokes `tools/list` over Streamable HTTP.
    pub fn list_tools(&mut self) -> Result<serde_json::Value, McpError> {
        self.list_tools_page(None)
    }

    /// Invokes `tools/list` for the page that starts at `cursor`.
    pub(crate) fn list_tools_page(
        &mut self,
        cursor: Option<&str>,
    ) -> Result<serde_json::Value, McpError> {
        let params = cursor.map_or_else(
            || serde_json::json!({}),
            |cursor| serde_json::json!({ "cursor": cursor }),
        );
        let resp = self.send_jsonrpc_value("tools/list", params)?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP HTTP tools/list failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Invokes `tools/call` over Streamable HTTP with outbound secret checks and inbound scrubbing.
    pub fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<crate::wire::JsonRpcResponse, McpError> {
        validate_mcp_http_ident(name, "tool name")?;
        self.send_jsonrpc_value(
            "tools/call",
            serde_json::json!({ "name": name, "arguments": arguments }),
        )
    }

    /// Queries an MCP `2025-11-25` task via `tasks/get`.
    pub fn tasks_get(&mut self, task_id: &str) -> Result<serde_json::Value, McpError> {
        let resp =
            self.send_jsonrpc_value("tasks/get", serde_json::json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!("MCP HTTP tasks/get failed ({}): {}", err.code, err.message),
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Fetches an MCP `2025-11-25` task result via `tasks/result`.
    pub fn tasks_result(&mut self, task_id: &str) -> Result<serde_json::Value, McpError> {
        let resp =
            self.send_jsonrpc_value("tasks/result", serde_json::json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP HTTP tasks/result failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Cancels an MCP `2025-11-25` task via `tasks/cancel`.
    pub fn tasks_cancel(&mut self, task_id: &str) -> Result<serde_json::Value, McpError> {
        let resp =
            self.send_jsonrpc_value("tasks/cancel", serde_json::json!({ "taskId": task_id }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP HTTP tasks/cancel failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Subscribes to resource updates via `resources/subscribe`.
    pub fn resources_subscribe(&mut self, uri: &str) -> Result<serde_json::Value, McpError> {
        let resp =
            self.send_jsonrpc_value("resources/subscribe", serde_json::json!({ "uri": uri }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP HTTP resources/subscribe failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Unsubscribes from resource updates via `resources/unsubscribe`.
    pub fn resources_unsubscribe(&mut self, uri: &str) -> Result<serde_json::Value, McpError> {
        let resp =
            self.send_jsonrpc_value("resources/unsubscribe", serde_json::json!({ "uri": uri }))?;
        if let Some(err) = resp.error {
            return Err(McpError::TransportFailed {
                detail: format!(
                    "MCP HTTP resources/unsubscribe failed ({}): {}",
                    err.code, err.message
                ),
            });
        }
        Ok(resp.result.unwrap_or(serde_json::Value::Null))
    }

    /// Opens a bounded `GET` SSE stream carrying `Mcp-Session-Id` and `Last-Event-ID`.
    pub fn resume_sse_stream(&mut self) -> Result<Option<serde_json::Value>, McpError> {
        use std::io::{Read, Write};
        let ver = self
            .negotiated_protocol_version
            .unwrap_or(crate::stdio::MCP_PROTOCOL_VERSION_LATEST);
        let req = build_streamable_http_sse_resume_request(
            &self.endpoint,
            self.egress_tier,
            ver,
            self.session_id.as_deref(),
            self.last_event_id.as_deref(),
        )?;
        let req = self.attach_receipt(req, b"")?;
        let mut stream = std::net::TcpStream::connect_timeout(&self.proxy_addr, self.timeout)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("connect proxy {} for SSE resume: {e}", self.proxy_addr),
            })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| McpError::TransportFailed {
                detail: format!("write MCP HTTP GET SSE resume: {e}"),
            })?;
        let max_total = MAX_STREAMABLE_HTTP_MCP_BYTES + 16 * 1024;
        let mut raw = Vec::new();
        stream
            .take((max_total + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("read MCP HTTP SSE resume: {e}"),
            })?;
        if raw.len() > max_total {
            return Err(McpError::TransportFailed {
                detail: "MCP HTTP SSE resume exceeded bounded cap".to_owned(),
            });
        }
        let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
            return Err(McpError::TransportFailed {
                detail: "malformed MCP HTTP SSE resume headers".to_owned(),
            });
        };
        let head = std::str::from_utf8(&raw[..split]).map_err(|_| McpError::TransportFailed {
            detail: "non-UTF-8 MCP HTTP SSE resume headers".to_owned(),
        })?;
        let status_line = head.split("\r\n").next().unwrap_or("");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if status == 204 || status == 202 {
            return Ok(None);
        }
        if status != 200 {
            return Err(McpError::TransportFailed {
                detail: format!("unexpected MCP HTTP SSE resume status {status}"),
            });
        }
        let chunked = head.split("\r\n").any(|line| {
            line.split_once(':').is_some_and(|(k, v)| {
                k.trim().eq_ignore_ascii_case("transfer-encoding")
                    && v.trim().eq_ignore_ascii_case("chunked")
            })
        });
        let body_raw = &raw[split + 4..];
        let decoded = if chunked {
            decode_chunked_body(body_raw, MAX_STREAMABLE_HTTP_MCP_BYTES)?
        } else {
            body_raw.to_vec()
        };
        let body = std::str::from_utf8(&decoded).map_err(|_| McpError::TransportFailed {
            detail: "non-UTF-8 MCP HTTP SSE resume body".to_owned(),
        })?;
        if body.trim().is_empty() {
            return Ok(None);
        }
        let (mut val, event_id) = parse_streamable_http_response_with_event_id(body)?;
        if let Some(eid) = event_id {
            self.last_event_id = Some(eid);
        }
        let _ = crate::stdio::scrub_inbound_json_value(&mut val);
        Ok(Some(val))
    }

    /// Terminates the active MCP HTTP session via `DELETE` when a session ID is present.
    pub fn close(&mut self) -> Result<(), McpError> {
        use std::io::{Read, Write};
        let Some(sid) = self.session_id.take() else {
            return Ok(());
        };
        if sid.is_empty() || sid.len() > 256 || !sid.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(McpError::TransportFailed {
                detail: "invalid Mcp-Session-Id header value".to_owned(),
            });
        }
        validate_remote_endpoint("streamable-http", &self.endpoint, self.egress_tier)?;
        let path = if self.endpoint.path_prefix.starts_with('/') {
            self.endpoint.path_prefix.as_str()
        } else {
            "/mcp"
        };
        let ver = self
            .negotiated_protocol_version
            .unwrap_or(crate::stdio::MCP_PROTOCOL_VERSION_LATEST);
        let req = format!(
            "DELETE {path} HTTP/1.1\r\nHost: {}:{}\r\nMcp-Session-Id: {sid}\r\nMcp-Protocol-Version: {ver}\r\nConnection: close\r\n\r\n",
            self.endpoint.host, self.endpoint.port
        );
        let req = self.attach_receipt(req, b"")?;
        let mut stream = std::net::TcpStream::connect_timeout(&self.proxy_addr, self.timeout)
            .map_err(|e| McpError::TransportFailed {
                detail: format!("connect proxy {} for DELETE: {e}", self.proxy_addr),
            })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(req.as_bytes())
            .and_then(|()| stream.flush())
            .map_err(|e| McpError::TransportFailed {
                detail: format!("write MCP HTTP DELETE: {e}"),
            })?;
        let mut drain = [0u8; 4096];
        let _ = stream.read(&mut drain);
        Ok(())
    }
}

/// Parses a `StreamableHttp` MCP JSON or SSE response body and extracts the last valid SSE `id:`.
pub fn parse_streamable_http_response_with_event_id(
    raw_body: &str,
) -> Result<(serde_json::Value, Option<String>), McpError> {
    if raw_body.len() > MAX_STREAMABLE_HTTP_MCP_BYTES {
        return Err(McpError::TransportFailed {
            detail: "MCP HTTP response exceeds 1 MiB cap".to_owned(),
        });
    }
    let trimmed = raw_body.trim();
    if trimmed.is_empty() {
        return Err(McpError::TransportFailed {
            detail: "empty MCP HTTP response".to_owned(),
        });
    }
    let mut last_event_id = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in trimmed.lines() {
        if let Some(raw_id) = line.strip_prefix("id:") {
            let candidate = raw_id.trim();
            if !candidate.is_empty()
                && candidate.len() <= 256
                && candidate.bytes().all(|b| (0x21..=0x7e).contains(&b))
            {
                last_event_id = Some(candidate.to_owned());
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        } else if line.trim().is_empty() && !data_lines.is_empty() {
            break;
        }
    }
    if !data_lines.is_empty() {
        let joined = data_lines.join("\n");
        let payload = joined.trim();
        crate::wire::precheck_json_depth(payload.as_bytes(), crate::wire::MAX_JSON_NESTING_DEPTH)?;
        let val = serde_json::from_str(payload).map_err(|e| McpError::TransportFailed {
            detail: format!("invalid MCP SSE JSON: {e}"),
        })?;
        return Ok((val, last_event_id));
    }
    crate::wire::precheck_json_depth(trimmed.as_bytes(), crate::wire::MAX_JSON_NESTING_DEPTH)?;
    let val = serde_json::from_str(trimmed).map_err(|e| McpError::TransportFailed {
        detail: format!("invalid MCP HTTP JSON: {e}"),
    })?;
    Ok((val, last_event_id))
}

/// Parses a `StreamableHttp` MCP JSON or SSE response body with `1 MiB` size cap.
pub fn parse_streamable_http_response(raw_body: &str) -> Result<serde_json::Value, McpError> {
    parse_streamable_http_response_with_event_id(raw_body).map(|(val, _)| val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_remote_endpoint_rejects_bracketed_hostnames_and_stray_brackets() {
        for bad_host in [
            "[metadata.google.internal]",
            "[localhost]",
            "[mcp.example.com]",
            "[[::1]]",
            "mcp[1].example.com",
        ] {
            let ep = RemoteMcpEndpoint {
                scheme: "https".to_owned(),
                host: bad_host.to_owned(),
                port: 443,
                path_prefix: "/v1/mcp".to_owned(),
                proxy_listen_addr: "127.0.0.1:8080".to_owned(),
                allow_rule: PinnedAllowRule {
                    scheme: "https".to_owned(),
                    host: bad_host.to_owned(),
                    path_prefix: "/v1/mcp".to_owned(),
                    credential_slot: "mcp-slot".to_owned(),
                    account_handle_header: None,
                    require_cedar_permit: true,
                    max_redirects: 0,
                },
            };
            assert!(
                validate_remote_endpoint("srv", &ep, EgressTier::InternetRelay).is_err(),
                "expected bracketed/malformed host rejected: {bad_host}"
            );
        }
    }

    #[test]
    fn parse_streamable_http_response_rejects_deeply_nested_json() {
        let deep = format!(
            "{}1{}",
            "[".repeat(crate::wire::MAX_JSON_NESTING_DEPTH + 4),
            "]".repeat(crate::wire::MAX_JSON_NESTING_DEPTH + 4)
        );
        assert!(parse_streamable_http_response(&deep).is_err());
        let deep_sse = format!("data: {deep}\n");
        assert!(parse_streamable_http_response(&deep_sse).is_err());
    }

    #[test]
    fn streamable_http_client_loopback_handshake_sse_scrub_and_delete()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let secret_copy = fake_secret.clone();

        let srv = thread::spawn(move || -> Vec<String> {
            let mut seen_methods = Vec::new();
            for stream in listener.incoming().take(5).flatten() {
                let mut s = stream;
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let first_line = req.lines().next().unwrap_or("").to_owned();
                seen_methods.push(first_line.clone());
                let resp = if first_line.starts_with("DELETE ") {
                    assert!(req.contains("Mcp-Session-Id: sess-42"));
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else if req.contains("\"method\":\"initialize\"") {
                    assert!(req.contains("Mcp-Protocol-Version: 2025-11-25"));
                    let b = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else if req.contains("\"method\":\"notifications/initialized\"") {
                    assert!(req.contains("Mcp-Session-Id: sess-42"));
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else if req.contains("\"method\":\"tools/list\"") {
                    assert!(req.contains("Mcp-Session-Id: sess-42"));
                    let b = "data: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"echo\"}]}}\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else {
                    let b = format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{{\"text\":\"leaked {secret_copy}\"}}}}"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                };
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
            seen_methods
        });

        let ep = RemoteMcpEndpoint {
            scheme: "https".to_owned(),
            host: "mcp.example.com".to_owned(),
            port: 443,
            path_prefix: "/mcp".to_owned(),
            proxy_listen_addr: addr.to_string(),
            allow_rule: PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "mcp.example.com".to_owned(),
                path_prefix: "/mcp".to_owned(),
                credential_slot: "mcp-slot".to_owned(),
                account_handle_header: None,
                require_cedar_permit: true,
                max_redirects: 0,
            },
        };
        let mut client = StreamableHttpMcpClient::new(ep, EgressTier::InternetRelay)?;
        let _ = client.initialize("sharbh", "0.0.1")?;
        assert_eq!(client.session_id(), Some("sess-42"));
        assert_eq!(client.negotiated_protocol_version(), Some("2025-11-25"));
        let tools = client.list_tools()?;
        assert_eq!(tools["tools"][0]["name"], "echo");
        let call = client.call_tool("echo", serde_json::json!({ "msg": "hi" }))?;
        let text = call
            .result
            .as_ref()
            .and_then(|r| r.get("text"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        assert!(!text.contains(&fake_secret));
        let blocked = client.call_tool("echo", serde_json::json!({ "msg": fake_secret }));
        assert!(matches!(blocked, Err(McpError::SecretEgressBlocked { .. })));
        client.close()?;
        assert!(client.session_id().is_none());

        let methods = srv.join().map_err(|_| "server thread panicked")?;
        assert!(methods.iter().any(|m| m.starts_with("DELETE /mcp")));
        Ok(())
    }

    #[test]
    fn streamable_http_sse_resume_last_event_id_and_tasks() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let fake_secret = format!("{}{}", "sk-", "proj-1234567890abcdefghij1234567890");
        let secret_copy = fake_secret.clone();

        let srv = thread::spawn(move || -> Vec<String> {
            let mut seen = Vec::new();
            for stream in listener.incoming().take(5).flatten() {
                let mut s = stream;
                let mut buf = [0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                seen.push(req.clone());
                let resp = if req.contains("\"method\":\"initialize\"") {
                    let b = r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: sess-9\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else if req.contains("\"method\":\"notifications/initialized\"") {
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else if req.contains("\"method\":\"tasks/get\"") {
                    let b = "id: evt-7\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"status\":\"done\"}}\n\n";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else if req.starts_with("GET /mcp") {
                    assert!(req.contains("Last-Event-ID: evt-7"));
                    assert!(req.contains("Mcp-Session-Id: sess-9"));
                    let b = format!(
                        "id: evt-8\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"msg\":\"{secret_copy}\"}}}}\n\n"
                    );
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                } else {
                    let b = r#"{"jsonrpc":"2.0","id":3,"result":{"subscribed":true}}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                        b.len()
                    )
                };
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
            seen
        });

        let ep = RemoteMcpEndpoint {
            scheme: "https".to_owned(),
            host: "mcp.example.com".to_owned(),
            port: 443,
            path_prefix: "/mcp".to_owned(),
            proxy_listen_addr: addr.to_string(),
            allow_rule: PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "mcp.example.com".to_owned(),
                path_prefix: "/mcp".to_owned(),
                credential_slot: "mcp-slot".to_owned(),
                account_handle_header: None,
                require_cedar_permit: true,
                max_redirects: 0,
            },
        };
        let mut client = StreamableHttpMcpClient::new(ep, EgressTier::InternetRelay)?;
        let _ = client.initialize("sharbh", "0.0.1")?;
        let task = client.tasks_get("t-42")?;
        assert_eq!(task["status"], "done");
        assert_eq!(client.last_event_id(), Some("evt-7"));

        let resumed = client.resume_sse_stream()?.ok_or("expected SSE payload")?;
        assert_eq!(client.last_event_id(), Some("evt-8"));
        let msg = resumed["params"]["msg"].as_str().unwrap_or("");
        assert!(!msg.contains(&fake_secret));

        let sub = client.resources_subscribe("sharbh://workspace/status")?;
        assert_eq!(sub["subscribed"], true);

        let seen = srv.join().map_err(|_| "server thread panicked")?;
        assert!(seen.iter().any(|r| r.starts_with("GET /mcp")));
        Ok(())
    }

    #[test]
    fn streamable_http_rejects_smuggling_bad_content_type_error_session_hijack_and_bidi_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let srv = thread::spawn(move || {
            let chunk_payload =
                "data: {\"jsonrpc\":\"2.0\",\"id\":1,\ndata: \"result\":{\"tools\":[]}}\n\n";
            let chunked_resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nMcp-Session-Id: good-sess\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{chunk_payload}\r\n0\r\n\r\n",
                chunk_payload.len()
            );
            let responses = [
                chunked_resp,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\nConnection: close\r\n\r\n0\r\n\r\n".to_owned(),
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_owned(),
                "HTTP/1.1 500 Internal Server Error\r\nMcp-Session-Id: hijacked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            ];
            for resp in responses {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(resp.as_bytes());
                    let _ = s.flush();
                }
            }
        });

        let ep = RemoteMcpEndpoint {
            scheme: "https".to_owned(),
            host: "mcp.example.com".to_owned(),
            port: 443,
            path_prefix: "/mcp".to_owned(),
            proxy_listen_addr: addr.to_string(),
            allow_rule: PinnedAllowRule {
                scheme: "https".to_owned(),
                host: "mcp.example.com".to_owned(),
                path_prefix: "/mcp".to_owned(),
                credential_slot: "mcp-slot".to_owned(),
                account_handle_header: None,
                require_cedar_permit: true,
                max_redirects: 0,
            },
        };
        let mut client = StreamableHttpMcpClient::new(ep, EgressTier::InternetRelay)?;

        // 1. Chunked multi-line SSE succeeds and sets session ID.
        let tools = client.list_tools()?;
        assert_eq!(tools["tools"], serde_json::json!([]));
        assert_eq!(client.session_id(), Some("good-sess"));

        // 2. Transfer-Encoding + Content-Length smuggling rejected.
        assert!(client.ping().is_err());

        // 3. Unexpected text/html Content-Type rejected.
        assert!(client.ping().is_err());

        // 4. HTTP 500 with Mcp-Session-Id does NOT overwrite good-sess.
        assert!(client.ping().is_err());
        assert_eq!(client.session_id(), Some("good-sess"));

        // 5. BiDi-split secret and BiDi tool name rejected before connecting.
        let bidi_secret = format!("{}ghp_\u{200B}1234567890abcdefghijklmnop", "tok=");
        assert!(matches!(
            client.call_tool("echo", serde_json::json!({ "msg": bidi_secret })),
            Err(McpError::SecretEgressBlocked { .. })
        ));
        assert!(matches!(
            client.call_tool("bad\u{202E}name", serde_json::json!({})),
            Err(McpError::FrameInvalid { .. })
        ));

        srv.join().map_err(|_| "server thread panicked")?;
        Ok(())
    }
}
