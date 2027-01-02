//! Launcher guard, scope allowlists, schema pins, `ui://` manifests, and single-hop policy routes.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
pub use srx_kernel::mcp_wire::{
    McpServerSpec, McpToolEntry, REDACTED_ENCODED_SECRET, ToolStub, compute_schema_digest,
    compute_tool_fingerprint, format_tool_dts, scrub_mcp_json_value, scrub_mcp_text,
};
use srx_policy::{CedarPolicyEngine, PolicyContext, PolicyEngine, PolicyRequest, PolicyVerdict};
use srx_proto::{
    ActionRisk, AgentMode, AutonomyMode, ContentDigest, DeclassificationReceipt, EgressTier,
    SandboxTier, SessionId, SurfaceKind, TrustRank,
};
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

/// Maximum token estimate for a lazy tool stub.
pub const MAX_TOOL_STUB_TOKENS: usize = 100;

/// Maximum count of used nonces that the router keeps for replay checks.
const MAX_CONSUMED_NONCES: usize = 4_096;

static NEXT_ROUTER_INSTANCE_ID: AtomicU64 = AtomicU64::new(1);

/// Typed errors emitted by `srx-mcp`.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum McpError {
    #[error("unpinned launcher blocked: {reason}")]
    UnpinnedLauncher { reason: String },
    #[error("server {server_id} is outside session allowlist")]
    ServerOutOfScope { server_id: String },
    #[error("server {server_id} is not registered")]
    ServerNotFound { server_id: String },
    #[error("tool {tool_name} is not registered on server {server_id}")]
    ToolNotFound {
        server_id: String,
        tool_name: String,
    },
    #[error("resource {uri} is not registered on server {server_id}")]
    ResourceNotFound { server_id: String, uri: String },
    #[error("schema digest mismatch for tool {server_id}/{tool_name}")]
    SchemaDigestMismatch {
        server_id: String,
        tool_name: String,
    },
    #[error("policy denied MCP call: {reason}")]
    PolicyDenied { reason: String },
    #[error("invalid ui manifest: {reason}")]
    InvalidAppManifest { reason: String },
    #[error("tool stub exceeds {max_tokens} token cap: {actual_tokens}")]
    StubTooLarge {
        max_tokens: usize,
        actual_tokens: usize,
    },
    #[error("MCP transport failed: {detail}")]
    TransportFailed { detail: String },
    #[error("unsandboxed spawn blocked for server {server_id}: {reason}")]
    UnsandboxedSpawnBlocked { server_id: String, reason: String },
    #[error(
        "sandbox downgrade blocked for server {server_id}: requested {requested:?}, got {actual:?}"
    )]
    SandboxDowngradeBlocked {
        server_id: String,
        requested: SandboxTier,
        actual: SandboxTier,
    },
    #[error("binary digest mismatch for server {server_id}")]
    BinaryDigestMismatch { server_id: String },
    #[error("binary is not pinned for server {server_id}: {reason}")]
    BinaryNotPinned { server_id: String, reason: String },
    #[error("explicit tool grant is absent for {server_id}/{tool_name}")]
    ToolGrantMissing {
        server_id: String,
        tool_name: String,
    },
    #[error("tool grant expired for {server_id}/{tool_name}")]
    ToolGrantExpired {
        server_id: String,
        tool_name: String,
    },
    #[error("tool risk exceeds grant ceiling for {server_id}/{tool_name}")]
    ToolGrantRiskExceeded {
        server_id: String,
        tool_name: String,
    },
    #[error("tool fingerprint changed for {server_id}/{tool_name}; grant revoked")]
    ToolRugPullDetected {
        server_id: String,
        tool_name: String,
    },
    #[error("airgap policy blocked remote server {server_id}: {reason}")]
    AirgapBlocked { server_id: String, reason: String },
    #[error("remote endpoint blocked for server {server_id}: {reason}")]
    RemoteEndpointBlocked { server_id: String, reason: String },
    #[error("invalid JSON-RPC frame: {reason}")]
    FrameInvalid { reason: String },
    #[error("sandbox operation failed: {detail}")]
    SandboxFailed { detail: String },
    #[error("server {server_id} is not active for this session")]
    ServerNotRunning { server_id: String },
    #[error(
        "start time mismatch for server process {server_id}: expected {expected_ns}, got {actual_ns}"
    )]
    StartTimeMismatch {
        server_id: String,
        expected_ns: i64,
        actual_ns: i64,
    },
    #[error("permit replay or invalid linear permit: {reason}")]
    PermitReplayOrInvalid { reason: String },
    #[error("outbound secret blocked before egress: {reason}")]
    SecretEgressBlocked { reason: String },
    #[error("server {server_id} is quarantined until explicit re-grant")]
    ServerQuarantined { server_id: String },
}

pub use srx_kernel::mcp_wire::{estimate_tokens, is_blocked_mcp_env_key};

pub(crate) use srx_proto::is_invisible_format as is_bidi_or_invisible_control;

/// Rejects unpinned launchers, shells, wrapper trampolines, traversal, and blocked env allowlists.
pub fn validate_launcher(spec: &McpServerSpec) -> Result<(), McpError> {
    srx_kernel::mcp_wire::validate_launcher_spec(spec)
        .map_err(|reason| McpError::UnpinnedLauncher { reason })
}

/// Default maximum concurrent in-flight invocations permitted for a stdio MCP server.
pub const DEFAULT_STDIO_MAX_CONCURRENCY: usize = 1;
/// Hard ceiling on per-server concurrent in-flight invocations.
pub const MAX_SERVER_CONCURRENCY: usize = 64;

/// Canonical per-mode and per-session MCP server allowlist re-exported from `srx-proto` (`U-05`).
pub use srx_proto::McpScopePolicy;

/// RAII lease returned by [`McpRouter::try_acquire_server_slot`].
pub struct ServerConcurrencyGuard<'a> {
    in_flight: &'a Mutex<BTreeMap<String, usize>>,
    server_id: String,
}

impl Drop for ServerConcurrencyGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.in_flight.lock()
            && let Some(count) = map.get_mut(&self.server_id)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                map.remove(&self.server_id);
            }
        }
    }
}

/// Prompt entry exposed through `prompts/list`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPromptEntry {
    pub name: String,
    pub description: String,
    pub schema_digest: ContentDigest,
}

/// Resource entry exposed through `resources/read`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpResourceEntry {
    pub uri: String,
    pub mime_type: String,
    pub body: String,
    pub trust_rank: TrustRank,
}

/// Manifest for an interactive MCP App (`ui://`) with a structured TUI fallback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAppManifest {
    pub uri: String,
    pub title: String,
    pub tui_fallback: String,
    pub schema_digest: ContentDigest,
}

impl McpAppManifest {
    /// Projects this MCP policy manifest into the canonical wire DTO (`FF-169`).
    pub fn to_proto(
        &self,
        mcp_server_id: &str,
        max_payload_bytes: u32,
    ) -> srx_proto::McpAppManifest {
        srx_proto::McpAppManifest {
            mcp_server_id: mcp_server_id.to_owned(),
            widget_uri: self.uri.clone(),
            title: self.title.clone(),
            max_payload_bytes,
            requires_iframe: true,
            fallback_schema_ver: 1,
        }
    }

    /// Reconstructs and validates an MCP policy manifest from the canonical wire DTO (`FF-169`).
    pub fn from_proto(
        proto: &srx_proto::McpAppManifest,
        tui_fallback: String,
        schema_digest: ContentDigest,
    ) -> Result<Self, McpError> {
        let manifest = Self {
            uri: proto.widget_uri.clone(),
            title: proto.title.clone(),
            tui_fallback,
            schema_digest,
        };
        validate_app_manifest(&manifest)?;
        Ok(manifest)
    }
}

/// Validates an [`McpAppManifest`]: requires `ui://` scheme, title, and non-empty TUI fallback.
pub fn validate_app_manifest(manifest: &McpAppManifest) -> Result<(), McpError> {
    if manifest.uri.len() > 256 {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest URI exceeds 256 bytes".to_owned(),
        });
    }
    if manifest.title.len() > 256 {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest title exceeds 256 bytes".to_owned(),
        });
    }
    if manifest.tui_fallback.len() > 16 * 1024 {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest tui_fallback exceeds 16 KiB".to_owned(),
        });
    }
    let Some(rest) = manifest.uri.strip_prefix("ui://") else {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest URI must start with ui://".to_owned(),
        });
    };
    let lower_rest = rest.to_ascii_lowercase();
    if rest.is_empty()
        || rest.starts_with('/')
        || rest.contains("//")
        || rest.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || is_bidi_or_invisible_control(c)
                || matches!(c, '\\' | '@')
        })
        || lower_rest.contains("%2e")
        || lower_rest.contains("%2f")
        || lower_rest.contains("%5c")
        || lower_rest.contains("%00")
        || rest.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest URI contains invalid host or path characters".to_owned(),
        });
    }
    if manifest.title.trim().is_empty()
        || manifest
            .title
            .chars()
            .any(|c| c.is_control() || is_bidi_or_invisible_control(c))
    {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest title is empty or contains invalid characters".to_owned(),
        });
    }
    if manifest.tui_fallback.trim().is_empty()
        || manifest.tui_fallback.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\n')) || is_bidi_or_invisible_control(c)
        })
    {
        return Err(McpError::InvalidAppManifest {
            reason: "manifest tui_fallback is empty or contains invalid characters".to_owned(),
        });
    }
    Ok(())
}

/// Extended authorization request with live session axes and taint flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpCallAuthRequest<'a> {
    pub scope: &'a McpScopePolicy,
    pub server_id: &'a str,
    pub tool_name: &'a str,
    pub expected_digest: ContentDigest,
    pub expected_tool_fingerprint: Option<ContentDigest>,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub tainted_by_untrusted_read: bool,
    pub action_consumes_tainted_input: bool,
    pub source_trust_rank: TrustRank,
    pub human_approved: bool,
    pub voice_confirmed: bool,
    pub pinned_allowlist_match: bool,
    pub target_url_scheme: Option<&'a str>,
    pub target_url_host: Option<&'a str>,
    pub target_url_path: Option<&'a str>,
    pub declassification: Option<DeclassificationReceipt>,
    pub now_ns: i64,
}

impl<'a> McpCallAuthRequest<'a> {
    /// Builds a baseline fail-closed request with safe defaults.
    pub fn new(
        scope: &'a McpScopePolicy,
        server_id: &'a str,
        tool_name: &'a str,
        expected_digest: ContentDigest,
        now_ns: i64,
    ) -> Self {
        Self {
            scope,
            server_id,
            tool_name,
            expected_digest,
            expected_tool_fingerprint: None,
            autonomy_mode: AutonomyMode::PairXp,
            sandbox_tier: SandboxTier::Tier2OsSandbox,
            egress_tier: EgressTier::AirgapLocal,
            tainted_by_untrusted_read: false,
            action_consumes_tainted_input: false,
            source_trust_rank: TrustRank::ToolOutput,
            human_approved: false,
            voice_confirmed: false,
            pinned_allowlist_match: false,
            target_url_scheme: None,
            target_url_host: None,
            target_url_path: None,
            declassification: None,
            now_ns,
        }
    }
}

/// Single-hop permit bound to a pinned digest of a tool schema (`V-AGT-14`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpPolicyPermit {
    pub server_id: String,
    pub tool_name: String,
    pub schema_digest: ContentDigest,
    pub verdict: PolicyVerdict,
}

/// Unforgeable, single-use policy capability bound to session, tool fingerprint, arguments, and TTL.
#[derive(Debug, PartialEq, Eq)]
pub struct McpLinearPermit {
    router_instance_id: u64,
    nonce: u64,
    session_id: SessionId,
    server_id: String,
    tool_name: String,
    schema_digest: ContentDigest,
    tool_fingerprint: ContentDigest,
    args_sha256: ContentDigest,
    grant_epoch: u64,
    expires_ns: i64,
    verdict: PolicyVerdict,
}

impl McpLinearPermit {
    /// Returns the authorized server identifier.
    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// Returns the authorized tool name.
    pub fn tool_name(&self) -> &str {
        &self.tool_name
    }

    /// Returns the pinned schema digest.
    pub fn schema_digest(&self) -> ContentDigest {
        self.schema_digest
    }

    /// Returns the pinned tool fingerprint.
    pub fn tool_fingerprint(&self) -> ContentDigest {
        self.tool_fingerprint
    }

    /// Returns the session bound to this permit.
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// Returns the policy verdict that created this permit.
    pub fn verdict(&self) -> &PolicyVerdict {
        &self.verdict
    }
}

/// Scrubbed output returned by an MCP tool or resource call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpToolOutput {
    pub content: String,
    pub trust_rank: TrustRank,
    pub redacted_secrets: u32,
    pub schema_digest: ContentDigest,
}

/// Transport seam that runs an authorized MCP tool call.
#[async_trait]
pub trait McpTransport: Send + Sync + 'static {
    /// Invokes `tool_name` on `server_id` after policy approval.
    async fn call(
        &self,
        server_id: &str,
        tool_name: &str,
        args_json: &str,
    ) -> Result<String, McpError>;
}

struct StoredTool {
    entry: McpToolEntry,
    fingerprint: ContentDigest,
}

struct RegisteredServer {
    spec: McpServerSpec,
    tools: BTreeMap<String, StoredTool>,
    prompts: Vec<McpPromptEntry>,
    resources: BTreeMap<String, McpResourceEntry>,
    apps: BTreeMap<String, McpAppManifest>,
}

/// Pure-Rust MCP registry and single-hop policy router.
pub struct McpRouter {
    instance_id: u64,
    next_nonce: AtomicU64,
    grant_epoch: AtomicU64,
    consumed_nonces: Mutex<(VecDeque<u64>, HashSet<u64>)>,
    servers: BTreeMap<String, RegisteredServer>,
    server_concurrency_limits: BTreeMap<String, usize>,
    server_in_flight: Mutex<BTreeMap<String, usize>>,
    policy: Box<dyn PolicyEngine>,
    policy_eval_count: AtomicU64,
    default_autonomy: AutonomyMode,
    default_sandbox: SandboxTier,
    default_egress: EgressTier,
    default_surface: SurfaceKind,
}

impl McpRouter {
    /// Creates a router backed by the baseline `CedarPolicyEngine` and `LinearSecretMatcher`.
    pub fn with_default_policy(receipt_verifying_key: [u8; 32]) -> Result<Self, McpError> {
        let engine =
            CedarPolicyEngine::new(receipt_verifying_key).map_err(|e| McpError::PolicyDenied {
                reason: format!("failed to load baseline policy: {e}"),
            })?;
        Ok(Self::new(Box::new(engine)))
    }

    /// Creates a router backed by a custom [`PolicyEngine`].
    pub fn new(policy: Box<dyn PolicyEngine>) -> Self {
        Self {
            instance_id: NEXT_ROUTER_INSTANCE_ID.fetch_add(1, Ordering::Relaxed),
            next_nonce: AtomicU64::new(1),
            grant_epoch: AtomicU64::new(1),
            consumed_nonces: Mutex::new((VecDeque::new(), HashSet::new())),
            servers: BTreeMap::new(),
            server_concurrency_limits: BTreeMap::new(),
            server_in_flight: Mutex::new(BTreeMap::new()),
            policy,
            policy_eval_count: AtomicU64::new(0),
            default_autonomy: AutonomyMode::PairXp,
            default_sandbox: SandboxTier::Tier2OsSandbox,
            default_egress: EgressTier::AirgapLocal,
            default_surface: SurfaceKind::Cli,
        }
    }

    /// Returns total count of single-hop policy evaluations by this router.
    pub fn policy_eval_count(&self) -> u64 {
        self.policy_eval_count.load(Ordering::SeqCst)
    }

    /// Returns the monotonic grant epoch that invalidates stale permits.
    pub fn grant_epoch(&self) -> u64 {
        self.grant_epoch.load(Ordering::SeqCst)
    }

    /// Advances the grant epoch and invalidates all active linear permits.
    pub fn bump_grant_epoch(&self) -> u64 {
        self.grant_epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Returns the registered launch specification for `server_id`.
    pub fn server_spec(&self, server_id: &str) -> Option<&McpServerSpec> {
        self.servers.get(server_id).map(|s| &s.spec)
    }

    /// Removes a registered server and advances the grant epoch.
    pub fn unregister_server(&mut self, server_id: &str) -> Option<McpServerSpec> {
        let removed = self.servers.remove(server_id).map(|s| s.spec);
        if removed.is_some() {
            self.bump_grant_epoch();
        }
        removed
    }

    /// Returns the stored tool entry for `(server_id, tool_name)`.
    pub fn tool_entry(&self, server_id: &str, tool_name: &str) -> Option<&McpToolEntry> {
        self.servers
            .get(server_id)
            .and_then(|s| s.tools.get(tool_name))
            .map(|t| &t.entry)
    }

    /// Returns the canonical tool fingerprint for `(server_id, tool_name)`.
    pub fn tool_fingerprint(&self, server_id: &str, tool_name: &str) -> Option<ContentDigest> {
        self.servers
            .get(server_id)
            .and_then(|s| s.tools.get(tool_name))
            .map(|t| t.fingerprint)
    }

    /// Lists compact `.d.ts` tool signatures for one in-scope server (`search_tools`).
    pub fn list_tool_dts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<String>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server
            .tools
            .values()
            .map(|t| {
                let pinned = scope.allows_plan_readonly_tool(server_id, &t.entry.stub.name);
                format_tool_dts(server_id, &t.entry, pinned)
            })
            .collect())
    }

    /// Sets the maximum concurrent in-flight calls for a registered `server_id`
    /// (clamped to `1..=MAX_SERVER_CONCURRENCY`).
    pub fn set_server_concurrency_limit(&mut self, server_id: &str, max_in_flight: usize) {
        if self.servers.contains_key(server_id) {
            self.server_concurrency_limits.insert(
                server_id.to_owned(),
                max_in_flight.clamp(1, MAX_SERVER_CONCURRENCY),
            );
        }
    }

    /// Attempts to reserve one dispatch slot for `server_id` (defaults to `1` for stdio safety).
    pub fn try_acquire_server_slot(
        &self,
        server_id: &str,
    ) -> Result<ServerConcurrencyGuard<'_>, McpError> {
        if !self.servers.contains_key(server_id) {
            return Err(McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            });
        }
        let limit = self
            .server_concurrency_limits
            .get(server_id)
            .copied()
            .unwrap_or(DEFAULT_STDIO_MAX_CONCURRENCY);
        let mut map = self
            .server_in_flight
            .lock()
            .map_err(|_| poison_error("concurrency table lock poisoned"))?;
        let current = map.get(server_id).copied().unwrap_or(0);
        if current >= limit {
            return Err(McpError::PolicyDenied {
                reason: format!("server {server_id} reached concurrency limit {limit}"),
            });
        }
        map.insert(server_id.to_owned(), current.saturating_add(1));
        Ok(ServerConcurrencyGuard {
            in_flight: &self.server_in_flight,
            server_id: server_id.to_owned(),
        })
    }

    /// Lists compact tool stubs for one in-scope server.
    pub fn list_tool_stubs(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<ToolStub>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server
            .tools
            .values()
            .map(|t| {
                let mut stub = t.entry.stub.clone();
                let (clean_summary, _) = scrub_mcp_text(&stub.summary_stub);
                stub.summary_stub = clean_summary;
                stub
            })
            .collect())
    }

    /// Registers a pinned MCP server after launcher validation (`V-AGT-08`).
    pub fn register_server(&mut self, spec: McpServerSpec) -> Result<(), McpError> {
        validate_launcher(&spec)?;
        let id = spec.server_id.clone();
        if self.servers.contains_key(&id) {
            self.bump_grant_epoch();
        }
        self.servers.insert(
            id,
            RegisteredServer {
                spec,
                tools: BTreeMap::new(),
                prompts: Vec::new(),
                resources: BTreeMap::new(),
                apps: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Registers a tool and verifies its stub token budget and schema digest.
    pub fn register_tool(
        &mut self,
        server_id: &str,
        name: impl Into<String>,
        summary_stub: impl Into<String>,
        schema_json: impl Into<String>,
        action_risk: ActionRisk,
    ) -> Result<ToolStub, McpError> {
        let (stub, _drifted) =
            self.register_tool_checked(server_id, name, summary_stub, schema_json, action_risk)?;
        Ok(stub)
    }

    /// Registers a tool and returns `true` when the fingerprint of a stored tool changes.
    pub fn register_tool_checked(
        &mut self,
        server_id: &str,
        name: impl Into<String>,
        summary_stub: impl Into<String>,
        schema_json: impl Into<String>,
        action_risk: ActionRisk,
    ) -> Result<(ToolStub, bool), McpError> {
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        let name = name.into();
        let summary_stub = summary_stub.into();
        let schema_json = schema_json.into();
        let actual_tokens = estimate_tokens(&summary_stub);
        if actual_tokens > MAX_TOOL_STUB_TOKENS {
            return Err(McpError::StubTooLarge {
                max_tokens: MAX_TOOL_STUB_TOKENS,
                actual_tokens,
            });
        }
        let schema_digest = compute_schema_digest(&schema_json);
        let fingerprint =
            compute_tool_fingerprint(server_id, &name, &summary_stub, &schema_json, action_risk);
        let drifted = server
            .tools
            .get(&name)
            .is_some_and(|prev| prev.fingerprint != fingerprint);
        let stub = ToolStub {
            name: name.clone(),
            summary_stub,
            schema_digest,
        };
        server.tools.insert(
            name,
            StoredTool {
                entry: McpToolEntry {
                    stub: stub.clone(),
                    schema_json,
                    action_risk,
                },
                fingerprint,
            },
        );
        if drifted {
            self.bump_grant_epoch();
        }
        Ok((stub, drifted))
    }

    /// Registers a prompt entry on a registered server.
    pub fn register_prompt(
        &mut self,
        server_id: &str,
        prompt: McpPromptEntry,
    ) -> Result<(), McpError> {
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        if let Some(pos) = server.prompts.iter().position(|p| p.name == prompt.name) {
            server.prompts[pos] = prompt;
        } else {
            server.prompts.push(prompt);
        }
        Ok(())
    }

    /// Registers a resource entry on a registered server.
    pub fn register_resource(
        &mut self,
        server_id: &str,
        resource: McpResourceEntry,
    ) -> Result<(), McpError> {
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        server.resources.insert(resource.uri.clone(), resource);
        Ok(())
    }

    /// Registers an MCP App manifest after it validates `ui://` and `tui_fallback`.
    pub fn register_app_manifest(
        &mut self,
        server_id: &str,
        manifest: McpAppManifest,
    ) -> Result<(), McpError> {
        validate_app_manifest(&manifest)?;
        let server = self
            .servers
            .get_mut(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        server.apps.insert(manifest.uri.clone(), manifest);
        Ok(())
    }

    /// Searches tool stubs only on servers allowed by `scope` (`V-AGT-11`).
    pub fn mcp_search(
        &self,
        scope: &McpScopePolicy,
        query: &str,
        limit: usize,
    ) -> Result<Vec<(String, ToolStub)>, McpError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let needle = query.trim().to_ascii_lowercase();
        let mut hits = Vec::new();
        let mut seen_servers = HashSet::new();
        for server_id in &scope.allowed_servers {
            if !seen_servers.insert(server_id.as_str()) {
                continue;
            }
            let Some(server) = self.servers.get(server_id) else {
                continue;
            };
            for stored in server.tools.values() {
                let entry = &stored.entry;
                if needle.is_empty()
                    || entry.stub.name.to_ascii_lowercase().contains(&needle)
                    || entry
                        .stub
                        .summary_stub
                        .to_ascii_lowercase()
                        .contains(&needle)
                {
                    let (clean_summary, _) = scrub_mcp_text(&entry.stub.summary_stub);
                    let mut stub = entry.stub.clone();
                    stub.summary_stub = clean_summary;
                    hits.push((server_id.clone(), stub));
                    if hits.len() >= limit {
                        return Ok(hits);
                    }
                }
            }
        }
        Ok(hits)
    }

    /// Lists prompts from one in-scope server (`V-AGT-11`).
    pub fn list_prompts(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<McpPromptEntry>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server
            .prompts
            .iter()
            .cloned()
            .map(|mut p| {
                let (clean, _) = scrub_mcp_text(&p.description);
                p.description = clean;
                p
            })
            .collect())
    }

    /// Lists prompts after one single-hop `Cedar` `CallMcp` (`ReadOnly`) check.
    pub fn list_prompts_authorized(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        egress_tier: EgressTier,
        tainted: bool,
        now_ns: i64,
    ) -> Result<Vec<McpPromptEntry>, McpError> {
        self.check_in_scope(scope, server_id)?;
        self.evaluate_read_op(
            scope,
            server_id,
            "prompts/list",
            egress_tier,
            tainted,
            now_ns,
        )?;
        self.list_prompts(scope, server_id)
    }

    /// Reads one resource from an in-scope server and redacts plaintext and encoded secrets.
    pub fn read_resource(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
    ) -> Result<McpToolOutput, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        let resource = server
            .resources
            .get(uri)
            .ok_or_else(|| McpError::ResourceNotFound {
                server_id: server_id.to_owned(),
                uri: uri.to_owned(),
            })?;
        let (scrubbed, redacted_secrets) = scrub_mcp_text(&resource.body);
        Ok(McpToolOutput {
            content: scrubbed,
            trust_rank: resource.trust_rank.min(TrustRank::ToolOutput),
            redacted_secrets,
            schema_digest: compute_schema_digest(uri),
        })
    }

    /// Reads one resource after single-hop `Cedar` `CallMcp` evaluation and clamps `TrustRank`.
    #[allow(clippy::too_many_arguments)]
    pub fn read_resource_authorized(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        uri: &str,
        is_remote: bool,
        egress_tier: EgressTier,
        tainted: bool,
        now_ns: i64,
    ) -> Result<McpToolOutput, McpError> {
        self.check_in_scope(scope, server_id)?;
        self.evaluate_read_op(
            scope,
            server_id,
            "resources/read",
            egress_tier,
            tainted,
            now_ns,
        )?;
        let mut out = self.read_resource(scope, server_id, uri)?;
        if is_remote {
            out.trust_rank = TrustRank::UntrustedExternal;
        }
        Ok(out)
    }

    /// Evaluates single-hop `Cedar` policy with default session axes and pins the schema digest.
    pub fn authorize_tool_call(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        tool_name: &str,
        expected_digest: ContentDigest,
        human_approved: bool,
        now_ns: i64,
    ) -> Result<McpPolicyPermit, McpError> {
        let mut req = McpCallAuthRequest::new(scope, server_id, tool_name, expected_digest, now_ns);
        req.autonomy_mode = self.default_autonomy;
        req.sandbox_tier = self.default_sandbox;
        req.egress_tier = self.default_egress;
        req.human_approved = human_approved;
        req.pinned_allowlist_match = if matches!(
            parse_agent_mode(&scope.mode),
            AgentMode::Plan | AgentMode::Explore
        ) {
            scope.allows_plan_readonly_tool(server_id, tool_name)
        } else {
            true
        };
        self.authorize_tool_call_ex(&req)
    }

    /// Evaluates single-hop `Cedar` policy with live session axes and taint flags from the caller.
    pub fn authorize_tool_call_ex(
        &self,
        req: &McpCallAuthRequest<'_>,
    ) -> Result<McpPolicyPermit, McpError> {
        let (_fp, verdict) = self.evaluate_tool_auth(req, None)?;
        Ok(McpPolicyPermit {
            server_id: req.server_id.to_owned(),
            tool_name: req.tool_name.to_owned(),
            schema_digest: req.expected_digest,
            verdict,
        })
    }

    /// Authorizes one invocation and returns an unforgeable, argument-bound [`McpLinearPermit`].
    pub fn authorize_linear_call(
        &self,
        req: &McpCallAuthRequest<'_>,
        args_json: &str,
        ttl_ns: i64,
    ) -> Result<McpLinearPermit, McpError> {
        if ttl_ns <= 0 {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit TTL must be positive".to_owned(),
            });
        }
        crate::wire::precheck_json_depth(
            args_json.as_bytes(),
            crate::wire::MAX_JSON_NESTING_DEPTH,
        )?;
        let parsed: serde_json::Value =
            serde_json::from_str(args_json).map_err(|_| McpError::TransportFailed {
                detail: "invalid JSON arguments".to_owned(),
            })?;
        crate::wire::check_json_depth(&parsed, crate::wire::MAX_JSON_NESTING_DEPTH)?;
        let args_digest = compute_schema_digest(args_json);
        let (tool_fingerprint, verdict) = self.evaluate_tool_auth(req, Some(args_digest))?;
        let nonce = self.next_nonce.fetch_add(1, Ordering::SeqCst);
        Ok(McpLinearPermit {
            router_instance_id: self.instance_id,
            nonce,
            session_id: req.scope.session_id,
            server_id: req.server_id.to_owned(),
            tool_name: req.tool_name.to_owned(),
            schema_digest: req.expected_digest,
            tool_fingerprint,
            args_sha256: args_digest,
            grant_epoch: self.grant_epoch(),
            expires_ns: req.now_ns.saturating_add(ttl_ns),
            verdict,
        })
    }

    /// Consumes a [`McpLinearPermit`] once after it verifies session, instance, TTL, epoch, arguments, and fingerprint.
    pub fn consume_linear_permit(
        &self,
        permit: McpLinearPermit,
        expected_session_id: SessionId,
        args_json: &str,
        now_ns: i64,
    ) -> Result<(String, String, ContentDigest), McpError> {
        if permit.router_instance_id != self.instance_id {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit belongs to a different router instance".to_owned(),
            });
        }
        if permit.session_id != expected_session_id {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit session does not match caller session".to_owned(),
            });
        }
        if permit.verdict != PolicyVerdict::Permit {
            return Err(McpError::PolicyDenied {
                reason: "permit does not grant execution".to_owned(),
            });
        }
        if now_ns >= permit.expires_ns {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit expired".to_owned(),
            });
        }
        if permit.grant_epoch != self.grant_epoch() {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "grant epoch changed since authorization".to_owned(),
            });
        }
        if compute_schema_digest(args_json) != permit.args_sha256 {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "arguments digest mismatch".to_owned(),
            });
        }
        let server =
            self.servers
                .get(&permit.server_id)
                .ok_or_else(|| McpError::ServerNotFound {
                    server_id: permit.server_id.clone(),
                })?;
        let stored = server
            .tools
            .get(&permit.tool_name)
            .ok_or_else(|| McpError::ToolNotFound {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            })?;
        if compute_schema_digest(&stored.entry.schema_json) != permit.schema_digest {
            return Err(McpError::SchemaDigestMismatch {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            });
        }
        if stored.fingerprint != permit.tool_fingerprint {
            return Err(McpError::ToolRugPullDetected {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            });
        }
        let mut guard = self
            .consumed_nonces
            .lock()
            .map_err(|_| poison_error("nonce table lock poisoned"))?;
        if guard.1.contains(&permit.nonce) {
            return Err(McpError::PermitReplayOrInvalid {
                reason: "permit nonce already consumed".to_owned(),
            });
        }
        if guard.0.len() >= MAX_CONSUMED_NONCES
            && let Some(evicted) = guard.0.pop_front()
        {
            guard.1.remove(&evicted);
        }
        guard.0.push_back(permit.nonce);
        guard.1.insert(permit.nonce);
        Ok((permit.server_id, permit.tool_name, permit.schema_digest))
    }

    fn evaluate_tool_auth(
        &self,
        req: &McpCallAuthRequest<'_>,
        args_digest: Option<ContentDigest>,
    ) -> Result<(ContentDigest, PolicyVerdict), McpError> {
        self.check_in_scope(req.scope, req.server_id)?;
        let server = self
            .servers
            .get(req.server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: req.server_id.to_owned(),
            })?;
        let stored = server
            .tools
            .get(req.tool_name)
            .ok_or_else(|| McpError::ToolNotFound {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            })?;
        let actual_digest = compute_schema_digest(&stored.entry.schema_json);
        if actual_digest != req.expected_digest
            || stored.entry.stub.schema_digest != req.expected_digest
        {
            return Err(McpError::SchemaDigestMismatch {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            });
        }
        if let Some(expected_fp) = req.expected_tool_fingerprint
            && stored.fingerprint != expected_fp
        {
            return Err(McpError::ToolRugPullDetected {
                server_id: req.server_id.to_owned(),
                tool_name: req.tool_name.to_owned(),
            });
        }

        let agent_mode = parse_agent_mode(&req.scope.mode);
        if matches!(agent_mode, AgentMode::Plan | AgentMode::Explore)
            && stored.entry.action_risk != ActionRisk::ReadOnly
        {
            return Err(McpError::PolicyDenied {
                reason: "read-only agent mode forbids write MCP tools".to_owned(),
            });
        }

        // Bind declassification source digest strictly to `args_digest` when present.
        let source_digest = args_digest.or(Some(req.expected_digest));
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: hex_session(&req.scope.session_id),
            action: "CallMcp".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("{}:{}", req.server_id, req.tool_name),
            context: PolicyContext {
                session_id: req.scope.session_id,
                autonomy_mode: req.autonomy_mode,
                sandbox_tier: req.sandbox_tier,
                egress_tier: req.egress_tier,
                agent_mode,
                tainted_by_untrusted_read: req.tainted_by_untrusted_read,
                action_consumes_tainted_input: req.action_consumes_tainted_input,
                target_is_pinned_llm_provider: false,
                source_trust_rank: req.source_trust_rank,
                action_risk: stored.entry.action_risk,
                human_approved: req.human_approved,
                hardware_biometric_verified: false,
                voice_confirmed: req.voice_confirmed,
                has_verified_tier3_override: false,
                pinned_allowlist_match: if matches!(
                    agent_mode,
                    AgentMode::Plan | AgentMode::Explore
                ) {
                    req.pinned_allowlist_match
                        && req
                            .scope
                            .allows_plan_readonly_tool(req.server_id, req.tool_name)
                } else {
                    req.pinned_allowlist_match
                },
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: self.default_surface,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: req.target_url_scheme.map(str::to_owned),
                target_url_host: req.target_url_host.map(str::to_owned),
                target_url_path: req.target_url_path.map(str::to_owned),
                expected_source_digest: source_digest,
                declassification: req.declassification.clone(),
            },
        };

        self.policy_eval_count.fetch_add(1, Ordering::SeqCst);
        let decision =
            self.policy
                .evaluate(&policy_req, req.now_ns)
                .map_err(|e| McpError::PolicyDenied {
                    reason: e.to_string(),
                })?;

        match &decision.verdict {
            PolicyVerdict::Permit => Ok((stored.fingerprint, decision.verdict)),
            other => Err(McpError::PolicyDenied {
                reason: format!("{other:?}"),
            }),
        }
    }

    fn evaluate_read_op(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
        op_name: &str,
        egress_tier: EgressTier,
        tainted: bool,
        now_ns: i64,
    ) -> Result<(), McpError> {
        let policy_req = PolicyRequest {
            principal_type: "Agent".to_owned(),
            principal_id: hex_session(&scope.session_id),
            action: "CallMcp".to_owned(),
            resource_type: "Tool".to_owned(),
            resource_id: format!("{server_id}:{op_name}"),
            context: PolicyContext {
                session_id: scope.session_id,
                autonomy_mode: self.default_autonomy,
                sandbox_tier: self.default_sandbox,
                egress_tier,
                agent_mode: parse_agent_mode(&scope.mode),
                tainted_by_untrusted_read: tainted,
                action_consumes_tainted_input: false,
                target_is_pinned_llm_provider: false,
                source_trust_rank: TrustRank::ToolOutput,
                action_risk: ActionRisk::ReadOnly,
                human_approved: false,
                hardware_biometric_verified: false,
                voice_confirmed: false,
                has_verified_tier3_override: false,
                pinned_allowlist_match: true,
                room_shared: false,
                scrubbed_clean: true,
                surface_kind: self.default_surface,
                peer_role: "Operator".to_owned(),
                peer_verified: true,
                peer_revoked: false,
                target_url_scheme: None,
                target_url_host: None,
                target_url_path: None,
                expected_source_digest: None,
                declassification: None,
            },
        };
        self.policy_eval_count.fetch_add(1, Ordering::SeqCst);
        let decision =
            self.policy
                .evaluate(&policy_req, now_ns)
                .map_err(|e| McpError::PolicyDenied {
                    reason: e.to_string(),
                })?;
        if decision.verdict != PolicyVerdict::Permit {
            return Err(McpError::PolicyDenied {
                reason: format!("{:?}", decision.verdict),
            });
        }
        Ok(())
    }

    /// Invokes a tool once with a verified [`McpPolicyPermit`] and redacts output secrets.
    ///
    /// Legacy API kept for compatibility. Prefer `McpManager::invoke_tool` with [`McpLinearPermit`].
    pub async fn call_tool<T: McpTransport>(
        &self,
        transport: &T,
        permit: &McpPolicyPermit,
        args_json: &str,
    ) -> Result<McpToolOutput, McpError> {
        if permit.verdict != PolicyVerdict::Permit {
            return Err(McpError::PolicyDenied {
                reason: "permit does not grant execution".to_owned(),
            });
        }
        let server =
            self.servers
                .get(&permit.server_id)
                .ok_or_else(|| McpError::ServerNotFound {
                    server_id: permit.server_id.clone(),
                })?;
        let stored = server
            .tools
            .get(&permit.tool_name)
            .ok_or_else(|| McpError::ToolNotFound {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            })?;
        if compute_schema_digest(&stored.entry.schema_json) != permit.schema_digest {
            return Err(McpError::SchemaDigestMismatch {
                server_id: permit.server_id.clone(),
                tool_name: permit.tool_name.clone(),
            });
        }
        crate::wire::precheck_json_depth(
            args_json.as_bytes(),
            crate::wire::MAX_JSON_NESTING_DEPTH,
        )?;
        let parsed: serde_json::Value =
            serde_json::from_str(args_json).map_err(|_| McpError::TransportFailed {
                detail: "invalid JSON arguments".to_owned(),
            })?;
        crate::wire::check_json_depth(&parsed, crate::wire::MAX_JSON_NESTING_DEPTH)?;
        let raw = transport
            .call(&permit.server_id, &permit.tool_name, args_json)
            .await
            .map_err(|err| match err {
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
            })?;
        let (content, redacted_secrets) = scrub_mcp_text(&raw);
        Ok(McpToolOutput {
            content,
            trust_rank: TrustRank::ToolOutput,
            redacted_secrets,
            schema_digest: permit.schema_digest,
        })
    }

    /// Lists registered `ui://` app manifests for an in-scope server.
    pub fn list_app_manifests(
        &self,
        scope: &McpScopePolicy,
        server_id: &str,
    ) -> Result<Vec<McpAppManifest>, McpError> {
        self.check_in_scope(scope, server_id)?;
        let server = self
            .servers
            .get(server_id)
            .ok_or_else(|| McpError::ServerNotFound {
                server_id: server_id.to_owned(),
            })?;
        Ok(server.apps.values().cloned().collect())
    }

    fn check_in_scope(&self, scope: &McpScopePolicy, server_id: &str) -> Result<(), McpError> {
        if !scope.allows_server(server_id) {
            return Err(McpError::ServerOutOfScope {
                server_id: server_id.to_owned(),
            });
        }
        Ok(())
    }
}

fn poison_error(msg: &str) -> McpError {
    McpError::PolicyDenied {
        reason: msg.to_owned(),
    }
}

fn parse_agent_mode(mode: &str) -> AgentMode {
    match mode.trim().to_ascii_lowercase().as_str() {
        "build" => AgentMode::Build,
        "general" => AgentMode::General,
        "explore" => AgentMode::Explore,
        "orchestrator" | "orch" => AgentMode::Orchestrator,
        _ => AgentMode::Plan,
    }
}

fn hex_session(session_id: &SessionId) -> String {
    let mut out = String::with_capacity(32);
    for b in session_id.0 {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod ptc_tests {
    use super::*;
    use srx_proto::ConfigLayer;

    fn sample_router() -> (McpRouter, ContentDigest) {
        let mut router =
            McpRouter::with_default_policy([1u8; 32]).unwrap_or_else(|e| panic!("router: {e}"));
        router
            .register_server(McpServerSpec {
                server_id: "github".to_owned(),
                binary_path: "/opt/srx/bin/gh-mcp".to_owned(),
                expected_sha256: Some(ContentDigest([2u8; 32])),
                args: Vec::new(),
                env_allowlist: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("register server: {e}"));
        let stub = router
            .register_tool(
                "github",
                "list_issues",
                "Lists repository issues",
                r#"{"type":"object","required":["repo"],"properties":{"repo":{"type":"string"},"limit":{"type":"integer"},"ghp_1234567890abcdef1234":{"type":"string"}}}"#,
                ActionRisk::ReadOnly,
            )
            .unwrap_or_else(|e| panic!("register tool: {e}"));
        (router, stub.schema_digest)
    }

    #[test]
    fn dts_formatter_scrubs_secrets_and_marks_pinned_readonly() {
        let (router, _digest) = sample_router();
        let unpinned = McpScopePolicy {
            session_id: SessionId([1u8; 16]),
            mode: "plan".to_owned(),
            allowed_servers: vec!["github".to_owned()],
            config_layer: ConfigLayer::UserGlobal,
            plan_readonly_allowlist: Vec::new(),
        };
        let dts = router
            .list_tool_dts(&unpinned, "github")
            .unwrap_or_else(|e| panic!("list_tool_dts: {e}"));
        assert_eq!(dts.len(), 1);
        assert!(dts[0].contains("// [mutating]"));
        assert!(dts[0].contains("repo: string"));
        assert!(dts[0].contains("limit?: number"));
        assert!(!dts[0].contains("ghp_1234567890abcdef1234"));

        let pinned = McpScopePolicy {
            plan_readonly_allowlist: vec![("github".to_owned(), "list_issues".to_owned())],
            ..unpinned
        };
        let dts_pinned = router
            .list_tool_dts(&pinned, "github")
            .unwrap_or_else(|e| panic!("list_tool_dts pinned: {e}"));
        assert!(dts_pinned[0].contains("// [read-only]"));
    }

    #[test]
    fn concurrency_slot_defaults_to_one_and_releases_on_drop() {
        let (mut router, _digest) = sample_router();
        let g1 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("first slot: {e}"));
        assert!(router.try_acquire_server_slot("github").is_err());
        drop(g1);
        let g2 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("re-acquired slot: {e}"));
        drop(g2);
        router.set_server_concurrency_limit("github", 2);
        let _g3 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("first slot at limit 2: {e}"));
        let _g4 = router
            .try_acquire_server_slot("github")
            .unwrap_or_else(|e| panic!("second concurrent slot: {e}"));
        assert!(router.try_acquire_server_slot("github").is_err());
    }

    #[test]
    fn plan_mode_requires_plan_readonly_allowlist() {
        let (router, digest) = sample_router();
        let unpinned = McpScopePolicy {
            session_id: SessionId([9u8; 16]),
            mode: "plan".to_owned(),
            allowed_servers: vec!["github".to_owned()],
            config_layer: ConfigLayer::UserGlobal,
            plan_readonly_allowlist: Vec::new(),
        };
        let mut req_unpinned =
            McpCallAuthRequest::new(&unpinned, "github", "list_issues", digest, 100);
        req_unpinned.egress_tier = EgressTier::LanVpnMesh;
        req_unpinned.pinned_allowlist_match = true;
        assert!(router.authorize_tool_call_ex(&req_unpinned).is_err());

        let pinned = McpScopePolicy {
            plan_readonly_allowlist: vec![("github".to_owned(), "list_issues".to_owned())],
            ..unpinned
        };
        let mut req_pinned = McpCallAuthRequest::new(&pinned, "github", "list_issues", digest, 100);
        req_pinned.egress_tier = EgressTier::LanVpnMesh;
        req_pinned.pinned_allowlist_match = true;
        assert!(router.authorize_tool_call_ex(&req_pinned).is_ok());
    }

    #[test]
    fn scrub_mcp_json_value_redacts_keys_and_encoded_secrets() {
        let raw = serde_json::json!({
            "ghp_1234567890abcdef1234": "ok",
            "note": "tok=hf_secret987654"
        });
        let (clean, hits) = scrub_mcp_json_value(&raw);
        assert!(hits >= 2);
        let text = clean.to_string();
        assert!(!text.contains("ghp_1234567890abcdef1234"));
        assert!(!text.contains("hf_secret987654"));
    }

    #[test]
    fn dts_sanitizes_malicious_keys_and_concurrency_guards_unknown_servers() {
        let (mut router, _digest) = sample_router();
        let entry = McpToolEntry {
            stub: ToolStub {
                name: "evil".to_owned(),
                summary_stub: "test".to_owned(),
                schema_digest: ContentDigest([5u8; 32]),
            },
            schema_json: serde_json::json!({
                "type": "object",
                "properties": {
                    "x: any); eval('pwn'); //\n\u{202E}": { "type": "string" }
                }
            })
            .to_string(),
            action_risk: ActionRisk::ReadOnly,
        };
        let dts = format_tool_dts("srv", &entry, false);
        assert!(!dts.contains("eval('pwn')"));
        assert!(!dts.contains('\n'));
        assert!(!dts.contains('\u{202E}'));

        assert!(matches!(
            router.try_acquire_server_slot("unregistered-server"),
            Err(McpError::ServerNotFound { .. })
        ));
        router.set_server_concurrency_limit("unregistered-server", 10);
        assert!(
            !router
                .server_concurrency_limits
                .contains_key("unregistered-server")
        );

        router.set_server_concurrency_limit("github", usize::MAX);
        assert_eq!(
            router.server_concurrency_limits.get("github").copied(),
            Some(MAX_SERVER_CONCURRENCY)
        );
    }
}

#[cfg(test)]
mod launcher_hardening_tests {
    use super::*;

    fn spec(binary_path: &str, args: &[&str]) -> McpServerSpec {
        McpServerSpec {
            server_id: "srv-1".to_owned(),
            binary_path: binary_path.to_owned(),
            expected_sha256: Some(ContentDigest([1u8; 32])),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            env_allowlist: Vec::new(),
        }
    }

    #[test]
    fn validate_launcher_blocks_forward_unc_pythonw_py_wrappers_and_cargo_build_subcmds() {
        for (bin, args) in [
            ("//attacker.example/share/tool.exe", &[][..]),
            ("/usr/bin/pythonw3.12", &["-c", "print(1)"][..]),
            ("C:\\Windows\\py.exe", &["-3"][..]),
            ("/usr/bin/nice", &["/bin/sh"][..]),
            ("/usr/bin/stdbuf", &["-o0", "/bin/sh"][..]),
            ("/usr/bin/cargo", &["check"][..]),
            ("/usr/bin/cargo", &["clippy"][..]),
            ("/usr/bin/cargo", &["doc"][..]),
        ] {
            assert!(
                validate_launcher(&spec(bin, args)).is_err(),
                "expected launcher rejected: {bin} {args:?}"
            );
        }
        assert!(validate_launcher(&spec("/usr/local/bin/my-mcp-server", &["--stdio"])).is_ok());
    }

    #[test]
    fn is_bidi_or_invisible_control_matches_canonical_scalars() {
        for ch in ['\u{2065}', '\u{206A}', '\u{206F}', '\u{FFF9}', '\u{FFFB}'] {
            assert!(
                is_bidi_or_invisible_control(ch),
                "expected invisible match for U+{:04X}",
                ch as u32
            );
        }
    }
}
