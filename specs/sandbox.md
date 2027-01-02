# Normative Specification: Sandbox, Policy Gate, Egress Proxy, and Extension Runtime

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Owned Crates:** `srx-sandbox`, `srx-sandbox-sys`, `srx-policy`, `srx-wasm`
* **Frozen ADRs:** [ADR-0007: PTC and Extension Boundary](../adr/0007-sandbox.md) | [ADR-0008: Cross-Platform MicroVM Interop](../adr/0008-microvm.md) | [ADR-0029: Pure-Rust PTC (Code Mode)](../adr/0029-ptc.md) | [ADR Index](../adr/README.md)
* **Cross-References:** [Security Feature Spec](../features/security.md) | [Sensible Defaults](../features/defaults.md) | [Compute Fabric](../features/compute.md) | [Factory Workloads](../features/workloads.md) | [Sharbh Concept Brief](../design/sharbh.md) | [Security Research](../research/security.md) | [Workspace Rules](../AGENTS.md) | [`cedar-policy`](../dossiers/cedar-policy/README.md) | [`OPA`](../dossiers/opa/README.md) | [`Z3`](../dossiers/z3-smt-solver/README.md) | [`Landlock` + `seccompiler`](../dossiers/linux-landlock-seccompiler/README.md) | [`bubblewrap`](../dossiers/bubblewrap/README.md) | [`Seatbelt`](../dossiers/macos-seatbelt/README.md) | [`Firecracker`](../dossiers/firecracker/README.md) | [`apple/containerization`](../dossiers/apple-containerization/README.md) | [`WASI 0.3`](../dossiers/wasm-wasi/README.md) | [`psychoscript`](../dossiers/psychoscript/README.md) | [`agentgateway`](../dossiers/agentgateway/README.md) | [`kgateway`](../dossiers/kgateway/README.md) | [`sigstore`](../dossiers/sigstore/README.md) | [`wasmCloud`](../dossiers/wasmcloud/README.md)
* **Planned, not in `Cargo.lock`:** `cedar-policy-symcc`, `k8s-openapi`, `kube`.

This specification defines the normative contracts for `srx-policy`, `srx-sandbox`, and `srx-wasm`. All implementations target stable Rust Edition `2024`, Cargo resolver `3`, compiler `1.100.x`, and rolling MSRV `1.92.0+`.

Sharbh maintains a clean-room `Apache-2.0` core. Zero source code, prompts, templates, or schemas come from incompatible, source-available, copyleft, or proprietary repositories (including omo).

---

## 1. Architecture and Boundaries

### 1.1 Crate Ownership and Process Isolation

Three workspace crates own policy evaluation, OS confinement, egress mediation, key derivation, and plugin execution.

| Crate | Runtime Location | Idle RSS Cap | Primary Responsibility | Allowlisted Foundation Dependencies |
| :--- | :--- | :--- | :--- | :--- |
| `srx-policy` | Linked inside `srxd` | Part of `<50 MB` `srxd` | Three control axes, `Cedar` schema, `@advice` middleware, `TrustRank × ActionRisk`, declassification receipts, compile-time schema validation (`OPA` and in-process `Z3` cut per [ADR-0007](../adr/0007-sandbox.md)). | `cedar-policy` (`Apache-2.0`). Formal checks run in `srx-verify` (`cvc5`, `BSD-3-Clause` `Interop`). |
| `srx-sandbox` | Supervisor inside `srxd`; confinement, proxy, and KDF in disposable children | `<15 MB` proxy per active session; `0 MB` KDF when idle | `SandboxProvider` backends (`SandboxTier 1`–`SandboxTier 3`), scoped credential-injecting reverse proxy (plus opt-in local-CA MITM mode), SSRF guard, credential injector, zeroized `Argon2id` helper, `srx doctor` probes. | `landlock` (`MIT OR Apache-2.0`), `seccompiler` (`Apache-2.0 OR BSD-3-Clause`), `rustls` (`Apache-2.0 OR ISC OR MIT`), `argon2` (`MIT OR Apache-2.0`), `zeroize` (`Apache-2.0 OR MIT`). |
| `srx-wasm` | Lazy standalone worker binary (`0G` pure-Rust; `v0.4.0` `wasmtime` AOT) | `0 MiB` idle; `<25 MiB` active base | `0G` ships pure-Rust `module.rs` (`sharbh:core@1.0.0`, zero `wasmtime` dependency); `v0.4.0` adds `WASI 0.3` AOT (`FF-172`, `ADR-0007`, `ADR-0015`), portable `.wasm` lockfile pins, opaque `cas-handle` grants, fuel and memory caps. | `v0.4.0`: `wasmtime >= 48.0.12` LTS (`Apache-2.0 WITH LLVM-exception`). |

An internal Linux crate `srx-sandbox-sys` isolates all `unsafe CommandExt::pre_exec` code outside `srxd`. No other crate in this boundary contains `unsafe` syscall trampolines.

```mermaid
flowchart TD
    Daemon["srxd Kernel (under 50 MB idle RSS)"] --> Policy["srx-policy (in-process Cedar + TrustRank)"]
    Daemon --> Sandbox["srx-sandbox (SandboxProvider + Audit Outbox)"]
    Sandbox --> Sys["srx-sandbox-sys (audited pre_exec leaf)"]
    Sandbox --> Proxy["Egress Proxy Child (local CA + SSRF guard)"]
    Sandbox --> Kdf["Argon2id Helper (64 MiB+, exits after zeroize)"]
    Daemon --> Wasm["srx-wasm Worker (WASI 0.3, CAS FD)"]
    Daemon --> Ptc["srx-wasm PTC Worker (0G pure-Rust srx-ptc, invoked by srx-agent over IPC)"]
    Policy --> Verify["Offline srx-verify (cedar_smt + cvc5, cedar-policy-symcc planned)"]
```

### 1.2 Single-Hop `AgentPolicyGate` Pipeline

Every tool call, MCP request, A2A call, plugin import, PTC host call, and HTTP egress request crosses one `AgentPolicyGate` hop per trust boundary.

For remote HTTP MCP and A2A traffic, hop order is strict:

`AgentPolicyGate` -> `Credential Injector` -> `Upstream`.

Locally, clean-room pure-Rust `srx-mcp` (`default = []`, [ADR-0035](../adr/0035-protocols.md)) calls in-process `cedar-policy` for stdio MCP. Route Streamable HTTP MCP, OAuth 2.1 PKCE `S256` / RFC 9728 / RFC 8707 token custody (`srx-sandbox::oauth`), and opt-in OTLP/HTTP JSON export through loopback `srx-proxy`. Injected bearer tokens never enter `srx-proxy` logs, `agentgateway` logs, `kgateway` logs, or telemetry spans.

```mermaid
flowchart LR
    Caller["Agent, Plugin, or PTC Call"] --> Axes["3 Axes: Autonomy x Sandbox x Egress"]
    Axes --> Gate["AgentPolicyGate (Cedar + Advice Middleware)"]
    Gate -->|"forbid"| Block["Fail-Closed Block + srx-audit.db"]
    Gate -->|"advice require_approval"| Prompt["Human Approval Prompt"]
    Prompt -->|"approved receipt"| Cred["Host Credential Injector"]
    Prompt -->|"denied or timeout"| Block
    Gate -->|"allow, untainted, no advice"| Cred
    Cred --> Out["Pinned Upstream (IPv4/IPv6 SSRF Guard)"]
```

### 1.3 Three Orthogonal Control Axes

Every session holds three independent axis values. The kernel passes all three axes into every `Cedar` evaluation context.

* **`AutonomyMode`:** `Manual`, `PairXp`, `SupervisedWave`, or `DarkFactory`.
* **`SandboxTier`:** `Tier1MicroVm` (`SandboxTier 1`, microVM), `Tier2OsSandbox` (`SandboxTier 2`, OS kernel confinement), or `Tier3WorktreeOnly` (`SandboxTier 3`, worktree-only).
* **`EgressTier`:** `AirgapLocal`, `LanVpnMesh`, or `InternetRelay`.

Zero-config sensible defaults set `PairXp` × `SandboxTier 2` × `AirgapLocal` per [Sensible Defaults](../features/defaults.md).

`DarkFactory` paired with `SandboxTier 3` triggers a hard block in `Cedar`. Only a verified signed `SessionTierOverride` receipt unlocks that pair. The override expires at `expires_ns` (or session end) and cannot persist in repository config.

### 1.4 Clean-Room Research Grounding

This boundary reflects findings on capability-scoped harnesses ([`2609.08371v1`](https://arxiv.org/abs/2609.08371v1)), role confusion ([`2603.12277v6`](https://arxiv.org/abs/2603.12277v6)), and cross-session stored prompt injection ([`2606.04425v2`](https://arxiv.org/abs/2606.04425v2)). Authority derives from typed capabilities and host mediation, not prompt strings.

### 1.5 Non-Goals and Structural Refusals

* Do not link `Firecracker`, `wasmtime`, `OPA`, or `Argon2id` into `srxd`.
* Do not treat `Landlock` on Linux `<6.7` or macOS `Seatbelt` as strict `AirgapLocal` enforcement alone.
* Do not treat `WASI 0.3` guests as a replacement for OS confinement.
* Do not open blind HTTP `CONNECT` tunnels for binaries that reject the ephemeral session CA when `ProxyMode::OptInLocalCaMitm` is active.
* Do not allow repository `.srx/` files to weaken sandboxes, widen egress, inject upstream URLs, or override `forbid` rules.

---

## 2. Normative Rust Traits and Data Types

All types below define the public API surface of `srx-policy`, `srx-sandbox`, and `srx-wasm`. Every struct crossing IPC or disk boundaries uses `#[serde(deny_unknown_fields)]`.

### 2.1 Control Axes, `TrustRank`, and Policy Types (`srx-policy`)

```rust
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

// Canonical shared contracts imported from srx-proto (see specs/proto.md).
pub use srx_proto::{
    ActionRisk, AutonomyMode, ChangeId, ContentDigest, DeclassificationReceipt,
    EgressTier, IdempotencyKey, SandboxTier, SessionId, SessionTierOverride,
    TrustRank,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyContext {
    pub session_id: SessionId,
    pub autonomy_mode: AutonomyMode,
    pub sandbox_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub tainted_by_untrusted_read: bool,
    pub action_consumes_tainted_input: bool,
    pub target_is_pinned_llm_provider: bool,
    pub source_trust_rank: TrustRank,
    pub action_risk: ActionRisk,
    pub human_approved: bool,
    pub voice_confirmed: bool,
    /// Set to true by host middleware ONLY after verifying SessionTierOverride
    /// Ed25519 signature, session_id match, and expires_ns.
    pub has_verified_tier3_override: bool,
    pub target_url_scheme: Option<String>,
    pub target_url_host: Option<String>,
    pub target_url_path: Option<String>,
    pub declassification: Option<DeclassificationReceipt>,
}

/// Canonical 4-state policy verdict exported by srx-policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyVerdict {
    Permit,
    RequireApproval { advice_reason: String },
    RequireDeclassification {
        rule_id: String,
        taint_origin: String,
        source_digest: [u8; 32],
        destination_scope: String,
    },
    Forbid { rule_id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecision {
    pub verdict: PolicyVerdict,
    pub cedar_allow: bool,
    pub cedar_forbid: bool,
    pub advice_tags: BTreeSet<String>,
    pub determining_policy_ids: Vec<String>,
    pub deny_reason: Option<String>,
}

/// Typed policy request with canonicalized resource identifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    pub principal_type: String,
    pub principal_id: String,
    pub action: String,
    pub resource_type: String,
    pub resource_id: String,
    pub context: PolicyContext,
}

/// Canonical PolicyEngine trait defined once in srx-policy over cedar-policy.
/// Formal invariant proofs (`cedar-policy-symcc` + `cvc5`) run in `srx-verify`.
pub trait PolicyEngine: Send + Sync {
    fn evaluate(&self, request: &PolicyRequest, now_ns: i64) -> Result<PolicyDecision, PolicyError>;
    fn reload_bundle(&self, bundle_digest: [u8; 32]) -> Result<(), PolicyError>;
}

/// Linear-time secret scanner and redactor (K-INV-12, `aho-corasick` / `regex-automata` DFA).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScrubStatus {
    Clean,
    SecretFound { match_count: u32 },
}

pub trait SecretMatcher: Send + Sync {
    fn scan(&self, bytes: &[u8]) -> ScrubStatus;
    fn redact(&self, input: &str) -> (String, u32);
}

#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum PolicyError {
    #[error("cedar schema validation failed: {0}")]
    SchemaValidation(String),
    #[error("cedar entity parse failed: {0}")]
    EntityParse(String),
    #[error("declassification or override receipt expired")]
    ReceiptExpired,
    #[error("declassification or override receipt signature invalid")]
    ReceiptInvalidSignature,
    #[error("declassification receipt scope or digest mismatch")]
    ReceiptScopeMismatch,
    #[error("DarkFactory paired with SandboxTier 3 requires a verified SessionTierOverride")]
    DarkFactoryTier3Blocked,
}
```

### 2.2 `Cedar` `@advice` Middleware Contract

`cedar-policy` does not block execution on `@advice` annotations inside the core evaluator. Sharbh middleware in `srx-policy` executes these mandatory steps:

1. Call `Authorizer::is_authorized(&req, &policies, &entities)`.
2. Extract `cedar_allow = response.decision() == Decision::Allow`.
3. Scan `response.diagnostics().reason()` for every matched policy ID.
4. Set `cedar_forbid = true` when any matched policy ID is a `forbid` rule.
5. For every matched `permit` policy ID, inspect its AST annotations for `@advice("require_approval")` and collect all `@advice(...)` strings into `advice_tags`.
6. When `req.context.declassification` is `Some(receipt)`, verify the Ed25519 `signature`, exact `source_digest` match, `destination_scope` match, and `receipt.expires_ns > now_ns`. Set `declassified = true` only when all four checks pass; otherwise return `PolicyError` and fail closed (`PolicyVerdict::Forbid`).
7. Compute `raw_allow = cedar_allow && !cedar_forbid`.
8. If `!raw_allow`, return `PolicyVerdict::Forbid`.
9. If `raw_allow && advice_tags.contains("require_approval") && !req.context.human_approved`, return `PolicyVerdict::RequireApproval`.
10. Otherwise, return `PolicyVerdict::Permit`.

This rule enforces that `@advice("require_approval")` overrides bare `permit`, and `forbid` overrides both `permit` and `@advice`.

### 2.3 `SandboxProvider` Trait and Capability Descriptors (`srx-sandbox`)

```rust
use std::collections::BTreeMap;
use srx_proto::OwnedIpcHandle;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EgressEnforcement {
    /// Hardware VM boundary or verified netns with mandatory host proxy.
    Strict,
    /// Host proxy active, but indirect IPC or older kernel limits strict airgap.
    BestEffort,
    /// No kernel egress block (SandboxTier 3 worktree-only).
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum FsMode {
    ImmutableRootRwWorktree,
    IsolatedCopyWithDiffWriteback,
    ReadOnlyBind,
    WorktreeOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyMode {
    Enforce,
    /// Tightening-only shadow evaluation; fails closed on baseline invariants 1–8.
    Observe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantOrigin {
    OperatorSigned,
    SessionGrant,
    SuggestedDraft,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LatencyClass {
    SubMillisecond,
    TenToHundredMs,
    MicroVmBoot,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxCapabilities {
    pub backend_id: String,
    pub tier: SandboxTier,
    pub target_os_arch: String,
    pub supports_suspend_resume: bool,
    pub egress_enforcement: EgressEnforcement,
    pub fs_mode: FsMode,
    pub max_latency_class: LatencyClass,
    pub can_enforce_airgap_alone: bool,
    pub same_uid_ptrace_isolated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxSpec {
    pub session_id: SessionId,
    pub requested_tier: SandboxTier,
    pub egress_tier: EgressTier,
    pub worktree_root: String,
    pub read_only_mounts: Vec<String>,
    pub command: Vec<String>,
    pub clean_env: BTreeMap<String, String>,
    pub wall_timeout: Duration,
    pub memory_limit_bytes: u64,
    pub cpu_quota_percent: u32,
    pub max_pids: u32,
    pub local_ca_bundle_path: Option<String>,
    pub proxy_listen_addr: Option<String>,
}

/// Opaque handle to one active confined process tree or microVM.
pub struct SandboxHandle {
    pub instance_id: String,
    pub tier_used: SandboxTier,
    pub residual_risk_note: Option<String>,
}

/// Foundation trait implemented by SandboxTier 1, SandboxTier 2, and SandboxTier 3 backends.
pub trait SandboxProvider: Send + Sync {
    fn probe_capabilities(&self) -> SandboxCapabilities;
    fn spawn(&self, spec: &SandboxSpec) -> Result<SandboxHandle, SandboxError>;
    fn suspend(&self, handle: &SandboxHandle) -> Result<(), SandboxError>;
    fn resume(&self, handle: &SandboxHandle) -> Result<(), SandboxError>;
    fn terminate_tree(&self, handle: &SandboxHandle) -> Result<(), SandboxError>;
}

/// Egress proxy operating mode.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyMode {
    /// Default: route `srx-llm`, `srx-mcp`, and `srx-agent` through a host reverse proxy;
    /// child developer toolchains keep native OS TLS roots and cert pinning.
    #[default]
    ScopedReverseProxy = 0,
    /// Explicit opt-in: ephemeral ECDSA P-256 local-CA MITM proxy for audit profiles.
    OptInLocalCaMitm = 1,
}

/// Isolated credential-injecting reverse proxy (plus opt-in local-CA MITM mode).
pub trait EgressProxy: Send + Sync {
    fn start_session(&self, cfg: &ProxyConfig) -> Result<ProxySession, SandboxError>;
    fn stop_session(&self, session_id: SessionId) -> Result<(), SandboxError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedAllowRule {
    pub scheme: String,
    pub host: String,
    pub path_prefix: String,
    pub credential_slot: String,
    /// Optional header scope (for example, `x-srx-account-handle`).
    /// Mandatory Cedar evaluation gates every rule match before injection.
    pub account_handle_header: Option<String>,
    pub require_cedar_permit: bool,
    pub max_redirects: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyConfig {
    pub session_id: SessionId,
    pub mode: ProxyMode,
    pub egress_tier: EgressTier,
    pub allowlist: Vec<PinnedAllowRule>,
    pub deny_private_ranges: bool,
    pub max_body_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySession {
    pub session_id: SessionId,
    pub listen_addr: String,
    /// `None` in `ScopedReverseProxy` mode; `Some(path)` in `OptInLocalCaMitm` mode.
    pub ca_cert_path: Option<String>,
}

/// Ephemeral loopback preview route bound to one leased worktree port (`W-03`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreviewRoute {
    pub branch_slug: String,
    pub worktree_id: String,
    pub leased_port: u16,
    pub loopback_host: String, // "<branch>.srx.localhost"
    pub expires_ns: i64,
}

/// Loopback-only preview proxy backed by active `worktree_ports` leases.
pub trait PreviewProxy: Send + Sync {
    fn register_route(&self, route: &PreviewRoute, now_ns: i64) -> Result<(), SandboxError>;
    fn remove_route(&self, branch_slug: &str) -> Result<(), SandboxError>;
    fn remove_worktree_routes(&self, worktree_id: &str) -> Result<u64, SandboxError>;
    fn list_routes(&self, now_ns: i64) -> Result<Vec<PreviewRoute>, SandboxError>;
}

/// Short-lived zeroized Argon2id helper invoked outside srxd.
pub trait KdfHelper: Send + Sync {
    fn derive_key(
        &self,
        passphrase_handle: OwnedIpcHandle,
        salt: &[u8; 32],
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<[u8; 32], SandboxError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum SandboxError {
    #[error("platform mismatch: required {required}, actual {actual}")]
    PlatformMismatch { required: String, actual: String },
    #[error("backend {backend} cannot enforce airgap: {reason}")]
    InsufficientAirgap { backend: String, reason: String },
    #[error("policy denied sandbox action: {0}")]
    PolicyDenied(String),
    #[error("SSRF target {target_ip} blocked by rule {rule}")]
    SsrfBlocked { target_ip: String, rule: String },
    #[error("redirect blocked for location {location}")]
    RedirectBlocked { location: String },
    #[error("child client rejected session CA")]
    CaRejectedByClient,
    #[error("KDF memory cap violation: requested {requested_kib} KiB, minimum {min_kib} KiB")]
    KdfMemoryCapViolation { requested_kib: u32, min_kib: u32 },
    #[error("helper spawn failed: {0}")]
    HelperSpawnFailed(String),
    #[error("macOS Seatbelt sandbox-exec unavailable")]
    SeatbeltUnavailable,
    #[error("Landlock ABI {detected} is older than required {required}")]
    LandlockAbiTooOld { detected: u32, required: u32 },
}
```

### 2.4 OS Confinement Backend Matrix

| Tier | Platform | Backend | `can_enforce_airgap_alone` | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `SandboxTier 1` | Linux (`x86_64`, `aarch64`) with `/dev/kvm` | `Firecracker` + `jailer` (`Interop`) | `true` | Separate guest kernel; host proxy over `virtio-vsock` or TAP. |
| `SandboxTier 1` | macOS 26+ Apple Silicon | `apple/containerization` (`Interop`) | `true` | Linux guest microVM; fixed `/usr/local/bin/container` or `/usr/bin/container` path only; incompatible with native Xcode/Metal builds. |
| `SandboxTier 1` | Windows `10/11` WHP / Linux KVM | `microsoft/nvx` (`MIT`, `Interop`, [ADR-0008](../adr/0008-microvm.md)) | `true` | Optional out-of-process microVM; external SHA-256 guest kernel; zero `GPL-2.0` bundle. |
| `SandboxTier 2` | Linux `>=6.7` | `Landlock` `ABI::V4` + `seccompiler` + `netns` | `true` (with `netns` + proxy) | BPF syscall filter plus TCP bind/connect limits. |
| `SandboxTier 2` | Linux `5.13–6.6` | `Landlock` `ABI::V1` + `seccompiler` | `false` | Lacks Landlock TCP rules; requires `netns` + proxy or `SandboxTier 1`. |
| `SandboxTier 2` | Linux (unprivileged userns) | `bubblewrap` (`bwrap`) | `false` (bare binary) | Fixed `/usr/bin/bwrap` path only; presence alone does not set `can_enforce_airgap_alone = true` without verified `netns` isolation. |
| `SandboxTier 2` | macOS (`<=15`, Intel, native Xcode/Metal) | `/usr/bin/sandbox-exec` (Seatbelt, `Interop`) | `false` | Mach/XPC indirect IPC bypasses SBPL; deprecated by Apple. |
| `SandboxTier 2` | Windows `10/11` | Windows Job Objects + AppContainer/restricted token + Credential Manager | `false` | Kills full child tree on exit; enforces CPU, RAM, and UI limits; one-time `UserGlobal` `BestEffort` ack. |
| `SandboxTier 3` | All OS | Worktree-only process wrapper | `false` | Zero inherited sockets or tokens; logs residual risk in `srx-audit.db`. |

`v0.1.0` enforces three explicit `ByoExecutionTier` modes for native and external CLI agents:

* **`NativeCedar` (default, `srx-agent`):** Full per-tool `Cedar` gate, zero ambient secrets, `ScopedReverseProxy`, and `FileTurnCheckpoint`.
* **`ByoProxyInjected` (API-key CLIs):** Runs inside `srx-sandbox` with an ephemeral single-session nonce and loopback `*_BASE_URL` pointing at `ScopedReverseProxy`. UI displays `ToolGate: OsSandboxOnly`. `PreToolUse` hooks act strictly as best-effort UX pause and observability, never as fail-closed `Cedar`.
* **`ByoOAuthEscrow` (explicit opt-in):** Operator opts in per session for OAuth subscription CLIs inside `srx-sandbox` (still OS-confined worktree, protected-path mounts, and `srx-audit.db` receipt). Zero modes default to Full Access.
* **Read-only `plan/**` OS mount:** Confine `plan/**` read-only inside `srx-jail`, `Landlock`, `Seatbelt`, and `AppContainer` for all agent and BYO sessions.

Additional trust rules:

* **`PlainFolder` workspaces:** Disable `TrustedRepoHead` permanently (`BuiltIn < UserGlobal < Cli` only; zero `.srx/` or `.mcp/` auto-load).
* **Issue and bot taint ranks:** External GitHub, Linear, and Jira bodies carry `TrustRank::UntrustedExternal`. Any `plan/` item with `[ext].external_ref` evaluates at `min(base_rank, TrustRank::UntrustedExternal)`. Metadata lowers trust only; it never raises trust. For `srx-bots`, `~/.config/srx/bots/<id>/SOUL.md` ranks `UserGlobal`, `.srx/bots/` at `HEAD` ranks `RepoUnverified`, and bot-written `MEMORY.md` ranks `ToolOutput` (or `UntrustedExternal` when derived from webhooks). `GroupRoom` clamps `effective_rank` against sender session rank without mutation of signed `source_rank`. `srx-sandbox` and `srx-bots` share `srx_policy::parse_broker_secret_ref` (`aws://`, `op://`, `keychain://`) for `srx-proxy --broker-stdin-json`.
* **Bot profile Cedar isolation (`inv-17a`, `inv-17b`):** `srx-policy` adds sidecar `BotProfilePolicyContext` (`botProfileSlug`, `targetBotProfileSlug`, `botCrossProfileReceipt`) and leaves `PolicyContext` unchanged. `inv-17a-profile-isolation` forbids cross-profile access without a verified receipt. `inv-17b-profile-transfer-scrub` forbids secret-bearing profile transfers. `srxd::bots::LazyProfileProxyPool` spawns one idle-reaped `srx-proxy --broker-stdin-json` process per active profile and stops it to `0 B` RSS on idle timeout.

When `can_enforce_airgap_alone == false` without a verified `netns` or proxy wrapper, `SandboxProvider::spawn` surfaces `EgressEnforcement::BestEffort` and requires explicit operator acknowledgment (never silent downgrade). Strict airgap-required profiles fail closed with `SandboxError::InsufficientAirgap`.

#### 2.4.1 `srx doctor` Capability Diagnostics

`srx doctor` executes non-destructive startup and upgrade probes across every backend:

* Linux: reads kernel version, `/dev/kvm` permissions, Landlock ABI version (`>=5.13` FS vs `>=6.7` TCP), `bwrap` user-namespace availability, Yama `ptrace_scope`, and cgroup v2 delegation.
* macOS: probes `/usr/bin/sandbox-exec` exit status on a no-op SBPL profile, verifies macOS 26+ `apple/containerization` availability, and checks Hardened Runtime status.
* Windows: verifies Job Object creation with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and restricted-token support.
* Policy and crypto: validates the bundled `Cedar` schema, checks the `wasmtime 52.0.x` patch floor, and confirms the KDF helper checksum.
* Output: prints machine-readable JSON (`--json`) and human status rows that mark backends incapable of strict `AirgapLocal` enforcement.
* Zero-RF air-gap mode (`srx doctor --airgap`, [ADR-0017](../adr/0017-airgap.md)): composes with `--sarif`, `--json`, and `--advisory`. It checks `HostRadioProbe` via `probe_host_radio_advisory()` (Linux `/sys/class/rfkill`, `Partial` fallback elsewhere, zero `CoreBluetooth`), Linux `operstate` `"up"` and `"unknown"` interfaces, and IPv4/IPv6 default routes (`has_active_network_route_or_iface()`). Exit precedence is `13 > 10 > 12 > 11 > 0` (`--advisory` downgrades `10` to SARIF `warning`).
* Offline `G17.5` signing seam (`crates/srx-sandbox-sys/src/pqc.rs`): non-default `--features pqc-compsig` wraps excluded `srx-pqc-sys` (`3,405`-byte `id-MLDSA65-Ed25519-SHA512`, domain `b"SRX-BUNDLE-MANIFEST-V1\0"`) and fails closed when the `.a` archive is absent.
* `Cedar` air-gap rules (`inv-13a`–`inv-13d`, `AirgapEvalAttrs`): block `MatchedSecret`, require single-use `AirgapExportReceipt` for tainted exports, require `OrgMdm` plus receipt for `OpaqueUnscannable` exports, restrict non-human `BundlePromote` to Lane A pins, and block proximity sync in `AirgapLocal`.
* Orthogonal BLE 5 proximity rules ([ADR-0018](../adr/0018-proximity.md)): `inv-14a-proximity-requires-session-optin` requires `proximityPosture == "PairedTeamDtn"` for `ProximitySync`. `ProximitySync` also binds to `inv-3`, `inv-4`, `inv-8` (wormhole impact containment), and `inv-9`. `deny.toml` bans `btleplug`, `bluer`, and `libdbus-sys`. Future macOS/Windows `#[allow(unsafe_code)]` BLE leaf adapters isolate inside `srx-sandbox-sys` behind non-default `--features proximity-os`.

### 2.5 Dual Extension and PTC Runtime Traits (`srx-wasm`)

Per [ADR-0007](../adr/0007-sandbox.md), `srx-wasm` hosts both `ExtensionRuntime` and optional `PtcRuntime` in disposable OS-confined workers. `srx-agent` invokes `PtcRuntime` over IPC and stores `toBytes` checkpoints in `srx-kernel.db`.

```rust
use srx_proto::OwnedIpcHandle;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionLimits {
    pub fuel_budget: u64,
    pub max_linear_memory_bytes: u64,
    pub wall_timeout: Duration,
    pub max_table_elements: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigstorePin {
    pub oidc_issuer: String,
    pub subject: String,
    pub repo_uri: String,
    pub expected_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionCall {
    pub extension_id: String,
    pub cas_digest: [u8; 32],
    pub export_name: String,
    pub payload: Vec<u8>,
    pub limits: ExtensionLimits,
    pub pin: SigstorePin,
}

/// Durable polyglot extension runtime backed by WASI 0.3 (wasmtime 52.0.x).
pub trait ExtensionRuntime: Send + Sync {
    fn verify_and_load_cas(&self, cas_handle: OwnedIpcHandle, pin: &SigstorePin) -> Result<String, WasmError>;
    fn invoke(&self, call: &ExtensionCall) -> Result<Vec<u8>, WasmError>;
    fn unload(&self, extension_id: &str) -> Result<(), WasmError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtcLimits {
    pub max_instruction_steps: u64,
    pub max_heap_bytes: u64,
    pub wall_timeout: Duration,
    pub max_host_calls: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PtcOutcome {
    Completed { output_json: Vec<u8>, steps_used: u64 },
    Suspended { checkpoint_bytes: Vec<u8>, pending_call_id: String },
    PolicyBlocked { reason: String },
    BudgetExceeded { kind: String },
}

/// Ephemeral PTC runtime hosted in srx-wasm (0G pure-Rust srx-ptc; v0.4.0 WASI 0.3 AOT for durable plugins).
pub trait PtcRuntime: Send + Sync {
    fn run_script(
        &self,
        session_id: SessionId,
        script: &str,
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError>;
    fn resume_checkpoint(
        &self,
        session_id: SessionId,
        checkpoint_bytes: &[u8],
        host_reply_json: &[u8],
        limits: &PtcLimits,
    ) -> Result<PtcOutcome, WasmError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum WasmError {
    #[error("sigstore signature verification failed: {0}")]
    SignatureVerificationFailed(String),
    #[error("CAS digest mismatch")]
    CasDigestMismatch,
    #[error("WASI fuel budget exhausted")]
    FuelExhausted,
    #[error("WASI linear memory limit exceeded")]
    MemoryLimitExceeded,
    #[error("guest execution timed out")]
    Timeout,
    #[error("guest trapped: {0}")]
    GuestTrap(String),
    #[error("PTC runtime is disabled")]
    PtcDisabled,
    #[error("policy denied guest call: {0}")]
    PolicyDenied(String),
}
```

> [!NOTE]
> **Implementation note (`FF-172` live `sharbh:core@2.0.0` host bindings, 2026-12-27):** Behind optional `--features aot-wasmtime`, `srx-wasm` binds `wasmtime =52.0.1` with epoch interruption and safe `Memory::read`/`write` access only (`#![forbid(unsafe_code)]`). `SandboxedWasmHost::invoke_v2_ctx` drops its registry lock before guest execution and enforces per-world import allowlists. Live imports cover `policy-gate@2.0.0::check-action`, `cas-store@2.0.0::{byte-len, digest, read-chunk, create-handle}`, `wasi:clocks/monotonic-clock@0.3.0::now`, `event-stream@2.0.0::emit-event`, `outliner-host@2.0.0::{propose-patch, get-page, run-query}`, `ui-slot-host@2.0.0::patch-slot`, and `tool-host@2.0.0::invoke-tool`. `V2InvocationContext` groups invocation state with fail-closed policy and tool defaults. `InvocationEventLog` and `InvocationToolHost` sanitize control and invisible characters before secret redaction, and `InvocationToolHost` enforces JSON depth caps. `InvocationUiSlotHost` rejects deep JSON, active script markup, and embedded secrets, and AOT host shims validate all guest pointer arithmetic. `InvocationOutlinerHost` gates every patch proposal through `WasiV2PolicyGate` and `mediate_outliner_plugin_patch`. `CedarWasiV2PolicyGate`, `activate_hub_wasi_plugin`, and `SandboxedWasmHost::apply_tuf_revocations` connect `HubArtifactClass::WasiPlugin` proofs, `Cedar` forbid-only overlays, and `TUF` CRL revocations. Operator commands `srx plugin verify-hub-wasi` and `srx plugin invoke-hub-wasi` delegate out-of-process to `srx-wasm --verify-hub-plugin` and `--invoke-hub-plugin` with zero `wasmtime` linkage in `srx`. `srx-wasm --invoke-hub-plugin` supports an optional `0600` `.cwasm` cache directory, bounded `cas_inputs`, `outliner_targets`, and `outliner_pages` seeds, and sanitized JSON outputs. Optional offline Sigstore bundles verify against pinned `TrustedRoot` anchors and `PluginManifest` `SigstorePin` subjects before WASM compilation or load. The `--require-sigstore` flag fails closed when a spec omits offline Sigstore files in `srx-wasm` or `srx plugin`. `SandboxedWasmHost::apply_tuf_revocations` and `activate_hub_wasi_plugin` enforce `revoked_key_ids` for signer keys, subjects, and transparency logs, and downgrade expired CRLs from `Fresh` to `Stale`. Live CLI tests cover all five `sharbh:core@2.0.0` worlds, including `codemode-runner@2.0.0`. `activate_hub_wasi_plugin` rejects blind-holdout manifests and future-dated Rekor entries, and `srx plugin verify-sigstore` accepts optional `--revocation` and `--now-utc-secs` flags. `srx plugin install` rejects future-dated Rekor entries, records verified Sigstore signer key pins, and checks `SignerKeyPin` revocations. Daemon `srxd` `PLUGIN_CRL_GOSSIP_INGEST` (`0x0F0A`) enforces constant-time TOFU tap trust-root pins, preserves `sha256:` TUF roots, and rejects non-positive `now_ns` timestamps. Commands `srx plugin crl verify` and `srx plugin crl ingest` enforce positive `--now-ns` timestamps and constant-time TOFU tap pins before rollback checks. `PLUGIN_INSTALL` (`0x0F02`) forwards optional `signer_key_pin` values for `SignerKeyPin` checks and persistence, and `PLUGIN_REVOKE` (`0x0F07`) rejects non-positive `expires_ns` timestamps. Store `srx-store` matches `SignerKeyPin` revocations across `sigstore:` and bare forms (case-insensitive for hex, exact-case for subjects) and validates TUF tap revocation entries. Store `srx-store`, daemon `srxd`, and `srx` enforce `BundleDigest` revocations on `bundle_cas_digest` and `manifest_jcs_sha256`, normalize hex digests, and reject non-positive TUF CRL expiry values. Crates `srx-wasm`, `srx-cluster`, `srx-store`, and `srx` strip `sha256:` and `sigstore:` prefixes in TUF CRL checks, and `evaluate_plugin_crl_state` treats non-positive clocks as `Stale`. Crate `srx-policy` rejects `permit` statements in WASI Cedar overlays, non-positive TUF clocks or expiry values, and padded revoked key IDs. Crates `srx-wasm`, `srx-cluster`, and `srx` enforce Ed25519 public-key SHA-256 fingerprint revocations across bare, `sha256:`, and `sigstore:` TUF CRL entries. Store `srx-store` and `SandboxedWasmHost::apply_tuf_revocations` match Ed25519 public-key SHA-256 fingerprints across `sha256:` and `sigstore:` prefixes, and `upsert_plugin_revocation` rejects non-positive `expires_ns` values. Daemon `srxd` matches Ed25519 key fingerprints and mixed-case digests on live revoke and checks stored pins on approve; `verify-repo` checks manifest and signer revocations. Runner `PtcVmRunner` enforces `allowed_tool_names`, capability caps, and trimmed tool names across both `ptc-js/v1` scripts and lowered `CodemodePlan` JSON payloads. Crate `srx-sandbox` enforces identity `Content-Encoding`, non-zero layer bounds, port-aware registry allowlists, and symlink-free ancestor directories in OCI pulls. Crate `srx-sandbox` enforces identity `Accept-Encoding`, strict port and control bounds, whitespace-free Bearer tokens, and symlink-free ancestors in Hub downloads. Crate `srx-policy` matches Ed25519 key fingerprints in Hub DSSE checks and rejects padded root keys, zero table limits, and encoded mirror newlines. Binary `srx-wasm` rejects symlink ancestors, path traversal, padded hex keys, and TOCTOU swaps across plugin inputs and `.cwasm` cache directories. Binary `srx` rejects symlink ancestors and padded paths across Hub file reads and `--cwasm-cache-dir` arguments. Crate `srx-wasm` rejects symlink ancestors, padded paths, non-empty `linkname` headers, and rename-time symlink targets in extension archives. Crate `srx-verify` matches Ed25519 key fingerprints in `TrustRoot` and `DSSE` revocation checks and rejects padded or whitespace revoked key identifiers. Crate `srx-wasm` validates `PtcVmCheckpoint` clocks, continuations, tool names, and binding counts, and rejects symlink ancestors or target swaps in `.cwasm` caches. Crate `srx-sandbox` rejects symlink ancestors, padded or traversal root paths, and encoded CRLF or NUL proxy URLs in `ocpatch-v1` updates. Crate `srx-verify` rejects symlink ancestors in `SqliteNonceReplayStore` paths and verifies `SARIF` `DSSE` signatures and trust roots before JSON parse. Store `srx-store` rejects symlink ancestors and padded paths across SQLite database opens, migration backups, and CAS artifact eviction. Crate `srx-sandbox` rejects symlink ancestors and padded paths in `bin-locks.toml`, Tier-1 socket and binary checks, and CoW writeback roots.

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 Normative `Cedar` Entity and Action Schema

`srx-policy` validates all policies statically against this `Cedar` schema at build time and reload time.

```cedarschema
namespace Srx {
    type AutonomyMode = String; // Enum entity in Cedar 4.x: Manual, PairXp, SupervisedWave, DarkFactory
    type SandboxTier = String;  // Enum entity in Cedar 4.x: Tier1MicroVm, Tier2OsSandbox, Tier3WorktreeOnly
    type EgressTier = String;   // Enum entity in Cedar 4.x: AirgapLocal, LanVpnMesh, InternetRelay
    type Axes = {
        autonomyMode: AutonomyMode,
        sandboxTier: SandboxTier,
        egressTier: EgressTier,
    };
    type SecurityContext = {
        axes: Axes,
        agentMode: String, // "Build" | "Plan" | "General" | "Explore"
        taintedByUntrustedRead: Bool,
        actionConsumesTaintedInput: Bool,
        sourceTrustRank: Long,
        actionRisk: Long,
        targetIsPinnedLlmProvider: Bool,
        hasVerifiedTier3Override: Bool,
        humanApproved: Bool,
        hardwareBiometricVerified: Bool,
        voiceConfirmed: Bool,
        declassified: Bool,
        protectedPath: Bool,
        pinnedAllowlistMatch: Bool,
        roomShared: Bool,
        scrubbedClean: Bool,
    };

    entity User;
    entity Agent = {
        sessionId: String,
        trustRank: Long,
    };
    entity Worker = {
        workerKind: String,
        sandboxTier: String,
    };
    entity Plugin = {
        pluginId: String,
        casDigest: String,
        signed: Bool,
        revoked: Bool,
        quarantined: Bool,
        trustOrigin: String,
        repoId: String,
        grantedCaps: Set<String>,
    };
    entity Peer = {
        peerId: String,
        surfaceKind: String,
        role: String,
        verified: Bool,
        revoked: Bool,
    };

    entity Repo;
    entity File;
    entity Tool;
    entity Endpoint;
    entity SecretSlot;

    action ReadFile, WriteFile, ExecCommand, ForcePush, InstallPlugin,
           EgressHttp, InjectSecret, PromoteTier, ConfirmDestructive,
           InvokeTool, CallMcp, CallA2a, ReadProvenance,
           SuppressFinding, IngestInbox, MountWidget, ReadWallboard,
           MutatePlan, DispatchPlanTask, PqcKem, PqcSign, Entropy,
           ApproveRepoPlugin, RunPluginHook, MountPluginSlot appliesTo {
        principal: [User, Agent, Worker, Plugin, Peer],
        resource: [File, Repo, Tool, Endpoint, SecretSlot, Plugin],
        context: SecurityContext
    };
}
```

> **`ADR-0015` alignment:** Add `crlState: String` (`"Fresh" | "Stale" | "UnboundLocal"`) to `SecurityContext`. Restrict `TvKiosk` strictly via `Peer` with `surfaceKind == "TvKiosk"` (no `Srx::TvKiosk` entity exists). Fix `crates/srx-policy/src/engine.rs` `"Plugin" =>` principal arm (`lines 328–339`, `peer_verified` on line `336`) and `Srx::Plugin` resource arm (`line 385`, hardcoded `false` on line `391`). Guard root `plugin.toml` in `crates/srx-policy/src/paths.rs` with `segments.len() == 1 && last == "plugin.toml"`. Reuse `srx-policy::hub` (`DSSE`/`TUF`/`ALLOWED_BASE_SPDX`) and highest-assurance witness precedence (`Rekor` > official pinned `Tap` > local first-seen, exempting direct `UserGlobal` local installs). Foreign shell hooks remain `Quarantined` (`SandboxTier 1` microVM or audited override under strict `AirgapLocal` on macOS/Windows). At `0G`, `srx-wasm` runs pure-Rust `module.rs` (`sharbh:core@1.0.0`); `wasmtime >= 48.0.12` AOT ships in `v0.4.0` (`FF-172`).

### 3.2 Mandatory Baseline `Cedar` Policies

Sharbh embeds these immutable kernel policies before user policies load.

```cedar
// Invariant 1: Hard-deny ForcePush for all non-human principals.
forbid (
    principal,
    action == Srx::Action::"ForcePush",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin ||
    principal is Srx::Peer
};

// Invariant 2: Hard-block DarkFactory paired with SandboxTier 3 without verified override.
forbid (
    principal,
    action,
    resource
) when {
    context.axes.autonomyMode == "DarkFactory" &&
    context.axes.sandboxTier == "Tier3WorktreeOnly" &&
    !context.hasVerifiedTier3Override
};

// Invariant 3: Block tainted InjectSecret, CallMcp, CallA2a, high-risk InvokeTool,
// and unpinned EgressHttp in ALL egress tiers (including AirgapLocal) without Step-0 verified receipt.
forbid (
    principal,
    action in [
        Srx::Action::"EgressHttp",
        Srx::Action::"CallMcp",
        Srx::Action::"CallA2a",
        Srx::Action::"InvokeTool",
        Srx::Action::"InjectSecret"
    ],
    resource
) when {
    context.actionConsumesTaintedInput &&
    !(context.targetIsPinnedLlmProvider && context.actionRisk == 3) &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 3a: Forbid secret injection outside pinned allowlist endpoints.
forbid (
    principal,
    action == Srx::Action::"InjectSecret",
    resource
) when {
    !context.pinnedAllowlistMatch
};

// Invariant 3b (AppSec / W-11): Block ExecCommand and InstallPlugin that consume tainted input in all egress tiers.
// Package install hooks, build.rs, and proc-macros run in OUT_DIR-only, zero-net, zero-secret sandboxes (--ignore-scripts / wheel-only).
// Emit a 3-line PackageBlockReport footer on block; allow pinned build downloads solely via DeclassificationReceipt.
forbid (
    principal,
    action in [
        Srx::Action::"ExecCommand",
        Srx::Action::"InstallPlugin"
    ],
    resource
) when {
    context.actionConsumesTaintedInput &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 3c (AppSec / W-11 / features/plan.md): Canonical realpath + case-folded protectedPath covers
// .srx/**, plan/**, .cargo/**, Cargo.toml, deny.toml, build.rs, rust-toolchain*, .git/**, .github/workflows/**,
// package.json, pnpm-workspace.yaml, pyproject.toml, setup.py, Makefile, justfile, CMakeLists.txt,
// .envrc, .npmrc, .pip.conf, Dockerfile, Containerfile, AGENTS.md, CLAUDE.md, DESIGN.md,
// **/SKILL.md, .claude/**, .codex/**, .cursor/**, and .mcp.json.
// Scraped external DESIGN.md imports carry TrustRank::UntrustedExternal; committed HEAD DESIGN.md and plan/** carry RepoUnverified.
// Human DispatchPlanTask requires a content_blake3-pinned DeclassificationReceipt; AgentMode::Plan emits PlanOp proposals only.
// For non-existent target paths (for example plan/tasks/t-new.md), walk ancestors with O_NOFOLLOW; fail closed to protectedPath = true on error.
// Transient Git allowlist (FF-177, srx_policy::TRANSIENT_GIT_RELPATH_ALLOWLIST): ActorPrincipal::HumanInteractiveUi may edit only
// COMMIT_EDITMSG, MERGE_MSG, SQUASH_MSG, TAG_EDITMSG, addp-hunk-edit.diff, and rebase-merge/git-rebase-todo inside <git_dir>.
// Linked-worktree .git gitfiles run validate_linked_worktree_gitfile (O_NOFOLLOW/O_NONBLOCK, owner UID, canonical gitdir: back-pointer, regular leaf).
forbid (
    principal,
    action in [Srx::Action::"WriteFile", Srx::Action::"MutatePlan"],
    resource
) when {
    context.actionConsumesTaintedInput &&
    context.protectedPath &&
    !context.humanApproved &&
    !context.declassified
};

// Invariant 3e (features/plan.md): Only human User or verified non-TvKiosk Peer may dispatch plan tasks,
// and every dispatch requires a verified DeclassificationReceipt pinned to full-file content_blake3 (never bare humanApproved).
forbid (
    principal,
    action == Srx::Action::"DispatchPlanTask",
    resource
) when {
    principal is Srx::Agent ||
    principal is Srx::Worker ||
    principal is Srx::Plugin
};

forbid (
    principal,
    action == Srx::Action::"DispatchPlanTask",
    resource
) when {
    !context.declassified
};

// Invariant 3d (Provenance / INV-GUI-09): Block Srx::Peer raw prompt reads unless RoomShared and K-INV-12 ScrubStatus::Clean.
// Agent ReadProvenance reads inherit TrustRank::UntrustedExternal taint inside middleware.
forbid (
    principal is Srx::Peer,
    action == Srx::Action::"ReadProvenance",
    resource
) when {
    !context.roomShared || !context.scrubbedClean
};

// Invariant 4: Forbid voice-only confirmation for any ExternalMutation or higher risk action.
forbid (
    principal,
    action in [
        Srx::Action::"ExecCommand",
        Srx::Action::"InstallPlugin",
        Srx::Action::"EgressHttp",
        Srx::Action::"InjectSecret",
        Srx::Action::"ForcePush",
        Srx::Action::"PromoteTier",
        Srx::Action::"ConfirmDestructive",
        Srx::Action::"MutatePlan",
        Srx::Action::"DispatchPlanTask"
    ],
    resource
) when {
    context.voiceConfirmed && !context.humanApproved
};

// Invariant 5: Require approval advice for outbound egress, secret injection, plugins, and LanVpnMesh.
@advice("require_approval")
permit (
    principal is Srx::Agent,
    action in [Srx::Action::"EgressHttp", Srx::Action::"InjectSecret", Srx::Action::"InstallPlugin"],
    resource
) when {
    context.axes.egressTier != "AirgapLocal" &&
    !context.taintedByUntrustedRead
};

// Invariant 6: Restrict TvKiosk peers strictly to ReadWallboard.
forbid (
    principal is Srx::Peer,
    action,
    resource
) when {
    principal.surfaceKind == "TvKiosk" &&
    action != Srx::Action::"ReadWallboard"
};

// Invariant 7: Universal deny for revoked peers (ignores cached grants).
forbid (
    principal is Srx::Peer,
    action,
    resource
) when {
    principal.revoked
};

// Invariant 8: Remote destructive and plan-dispatch actions require hardware-backed P-256 biometric verification.
forbid (
    principal is Srx::Peer,
    action in [
        Srx::Action::"ConfirmDestructive",
        Srx::Action::"PromoteTier",
        Srx::Action::"ForcePush",
        Srx::Action::"MutatePlan",
        Srx::Action::"DispatchPlanTask"
    ],
    resource
) when {
    !context.hardwareBiometricVerified
};

// Invariant 9: Plan and Explore agent modes block all write, exec, and mutation actions.
forbid (
    principal is Srx::Agent,
    action in [
        Srx::Action::"WriteFile",
        Srx::Action::"ExecCommand",
        Srx::Action::"ForcePush",
        Srx::Action::"InstallPlugin",
        Srx::Action::"ConfirmDestructive",
        Srx::Action::"MutatePlan",
        Srx::Action::"DispatchPlanTask"
    ],
    resource
) when {
    context.agentMode in ["Plan", "Explore"]
};

// Invariant 9b (`FF-133`): Plan and Explore block write MCP/tool/A2A calls and non-LLM secret injection.
// `context.actionRisk` is `Long` (`0..=5`, where `ReadOnly = 0` and `NetworkRead = 3`).
// Unpinned external MCP `readOnlyHint` annotations are untrusted; allow only `McpScopePolicy::plan_readonly_allowlist`.
// External Scouts receive zero private repository files and zero `/map` symbols; Lane-C uses
// `PinnedAllowRule { max_redirects: 0, credential_slot: "" }` with one upfront `ApprovalReceipt`.
```

* **Windows `AppContainer` airgap rule:** Under `AirgapLocal`, Windows AppContainers omit `INTERNET_CLIENT` and `PRIVATE_NETWORK_CLIENT_SERVER` SIDs for unprivileged socket denial. Windows `Tier1MicroVm` routes through optional out-of-process `microsoft/nvx` (`MIT`, `Interop`) per [ADR-0008](../adr/0008-microvm.md). Guest Linux kernels remain external and SHA-256 verified.
* **Cross-session signal isolation (`§4.3`):** Linux `srx-jail` sets `CLONE_NEWPID` so `pkill`/`killall` cannot signal sibling sessions. macOS `Seatbelt`, Windows, and `Tier 3` disclose same-UID signal risk and block non-session PID kills inside `NativeCedar`.
* **`FsMode::IsolatedCopyWithDiffWriteback`:** Under `Tier1MicroVm`, guest writes stay in the VM upper layer until diff extraction and `VerifyLane::Lane0` pass.
* **Tightening-only `PolicyMode::Observe` and `GrantOrigin`:** `PolicyMode::Observe` logs shadow verdicts only for candidate tightening rules or autonomy promotions. It fails closed on baseline `Cedar` invariants. Tag grants with `GrantOrigin::{OperatorSigned, SessionGrant, SuggestedDraft}`. `SuggestedDraft` cannot unlock `DarkFactory`. `srx policy explain --suggest` generates fail-closed drafts from untainted denials only (zero permissive `strace` learning).
* **Cross-spec reconciliation note:** Per [ADR-0007](../adr/0007-sandbox.md), `psychoscript`, `OPA`, and in-process `Z3` are cut from `srx-policy`. Formal `Cedar` checks run out-of-process via `cedar-policy-symcc` and `cvc5` inside `srx-verify` `VerifyLane::Lane1`.

### 3.2.1 Policy Evaluation, Four Presets, and Two-Phase Builds

* **Step 0 receipt verification:** Verify `ApprovalReceipt`, `DeclassificationReceipt`, and `SessionTierOverride` before `Authorizer::is_authorized`.
* **Fail closed on diagnostics:** Return `PolicyVerdict::Forbid` whenever `response.diagnostics().errors()` is non-empty.
* **Declassifiable taint verdict:** Emit `PolicyVerdict::RequireDeclassification { rule_id, taint_origin, source_digest, destination_scope }` for reversible tainted calls.
* **Day-1 `SecretMatcher`:** Host the linear-time `SecretMatcher` trait (`K-INV-12`) directly inside `srx-policy`.
* **`OPA` and `Z3` cut from `srx-policy`:** Remove `OpaOverlay`, `opa_allow`, and `Z3` from `srx-policy`. Move `cedar-policy-symcc 0.8+` (`cvc5`, `BSD-3-Clause` `Interop`) into `srx-verify` `VerifyLane::Lane1`. Validate schemas at compile time in `build.rs`.
* **Four named human presets:** Expose `Plan` (`Manual`, `T2`, `AirgapLocal`) and `Safe Local` (`PairXp`, `T2`, `AirgapLocal`). Also expose `Daily Dev` (`PairXp`, `T2`, pinned `InternetRelay`) and `Supervised Wave` (`SupervisedWave`, `T1`). Keep `Airgap Strict` and `Dark Factory` explicit CLI/palette only.
* **Human tier labels:** Display `MicroVM (T1)`, `OS-Sandbox (T2)`, and `Worktree-Only / No-OS-Sandbox (T3)`. Record one-time macOS/Windows/Linux `<6.7` `BestEffort` acknowledgment strictly for trusted native builds.
* **Two-phase build separation:** Phase A fetches lockfile-pinned artifacts with zero build scripts. Phase B builds offline (`--offline --frozen`, zero net, zero secrets, `srx-rustc-wrapper` confining `build.rs` writes to `OUT_DIR`).
* **Localhost origin rewriting and CA matrix:** Point endpoint-configurable CLIs at ephemeral `srx-proxy` loopback/UDS origins. Inject `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `PIP_CERT`, `CURL_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `GIT_SSL_CAINFO`, `AWS_CA_BUNDLE`, `DENO_CERT`, and `UV_NATIVE_TLS=false`.
* **Remediation UX:** Return 3-line `BlockExplainCard` from `SandboxDenied`/`PackageBlockReport`, support in-memory `SessionGrant` (`60 min`), and ship `srx policy test`, `srx policy explain`, and `srx doctor --fix`.
* **Broker custody boundary:** `srx-proxy --broker` owns OS-keychain secret reads, `ForgeProvider` HTTPS egress, and `FF-008` SSRF-pinned link previews. It also owns `FF-118` PKCE OAuth loopback brokering and explicit `ConfigLayer::UserGlobal` dev-tool env injection (`FF-012`, never repo config, never agent panes).
* **Confined stdio spawn and OAuth 2.1 custody ([ADR-0035](../adr/0035-protocols.md)):** `LocalSandboxProvider::spawn_piped` (`PipedSandboxChild`) is the sole confined stdio spawn seam for MCP, LSP, DAP, and outbound `ExternalAcpExecutor`. `srx-sandbox::oauth` provides `PkceChallenge` (`S256`), `parse_and_validate_rfc9728_metadata`, `OAuthTokenVault`, and proxy-only `resolve_proxy_oauth_bearer`.
* **Hardened `srx-jail` and OS confinement:** Move post-fork setup into single-threaded `srx-jail` (`required-features = ["jail"]`). Use `CLONE_NEWNET`, `Landlock ABI::V6`, and `seccompiler` (`AUDIT_ARCH_*`, block `io_uring_*`/`bpf`/`userfaultfd`/`ptrace`/`keyctl`/`TIOCSTI`) on Linux. Use minimal Mach allowlist and `responsibility_spawnattrs_setdisclaim` on macOS. Use per-session AppContainer, `JOB_OBJECT_UILIMIT_ALL`, and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` on Windows.
* **Global-unicast SSRF and KDF caps:** Block `0.0.0.0/8`, `::/128`, NAT64, 6to4, Teredo, loopback, ULA, CGNAT, link-local, multicast, broadcast, reserved, and zone IDs. Run `srx-proxy` on `current_thread` Tokio (`<= 8 MiB`). Cap `Argon2id` at `max_concurrent_kdf = 2` (`<= 128 MiB` peak) and fold `srx-kdf` into `srx auth unlock`.
* **`psychoscript` cut and `srx-wasm` defer:** Remove `psychoscript` (`ptc-psychoscript`). Defer `srx-wasm` and `srx-wit` (`wasmtime >= 48.0.12` LTS, `sharbh:core@1.0.0`, install-time AOT `.cwasm`, `16 MiB` `put-blob` cap) to `v0.4.0`.

Built-in baseline `permit` policies stay default-deny unless matched explicitly. Under `SandboxTier 1` and `SandboxTier 2`, built-in rules permit scoped `ReadFile`, `WriteFile`, and `ExecCommand` inside the session worktree when `actionRisk` stays at or below `LocalStateWrite`. Every `InternetRelay` egress call, `InjectSecret` call, and `InstallPlugin` action carries `@advice("require_approval")`.

### 3.3 Formal Verification and Enterprise Policy Note

Per [ADR-0007](../adr/0007-sandbox.md), `OPA` (`OpaOverlay`, `opa_allow`) and in-process `Z3` are cut from `srx-policy`. Enterprise rules express extra denials as signed `Cedar` `forbid` policies only. They cannot overturn a baseline `Cedar` `forbid` rule. Formal invariant checks execute out-of-process via `cedar-policy-symcc` and `cvc5` (`BSD-3-Clause` `Interop`) inside `srx-verify` `VerifyLane::Lane1`.

#### 3.3.1 Multi-Sig `OrgMdm`, Freeze Cap, and Rotation Rules (`SEAM-03` — Stages 1–5 Landed)

This subsection defines `srx-policy::quorum` verification and runtime enforcement rules from [design/enterprise.md](../design/enterprise.md). The verifier (`crates/srx-policy/src/quorum.rs`), forbid-only overlay compiler (`CedarPolicyEngine::with_forbid_overlays`), `srx-kernel.db` `v8` persistence (`org_policy_state`), atomic `org-overlays.json` (`0600`, `O_NOFOLLOW`), atomic `org-quorum-pending.json` (`0600`, `O_NOFOLLOW`) for `2-of-3` cooldown rotations, and `srxd` live enforcement (`CMD_POLICY_EVAL`, `CallMcp`, `ApproveRepoPlugin`, `PluginExplain`, `CMD_BLOB_FETCH`, and `CMD_BLOB_SEED`) are implemented. Existing single-key `MDM_SIGNATURE_DOMAIN = b"sharbh-org-mdm-v1\n"` (`crates/srx-kernel/src/mdm.rs:15`) stays unchanged for `v1` `FsMdmPolicyLoader` compatibility.

* **Domain-separation prefixes:** Use `sharbh-org-mdm-v2\n` for `OrgMdmEnvelopeV2`, `sharbh-org-freeze-v1\n` for `EmergencyFreezeFrameV1`, `sharbh-org-quorum-v1\n` for `OrgQuorumRotateReq`, `sharbh-spend-lease-v1\n` for `SpendLeaseV1`, and `sharbh-pricing-rate-card-v1\n` for `PricingRateCardV1`. Reject cross-domain signature reuse fail-closed.
* **Signed customer override rate cards (`PricingRateCardV1`, `CUJ 2`):** Cap each rate card at `256` model entries and `90 d` TTL (`MAX_PRICING_RATE_CARD_TTL_NS`). Require `zero_byok_markup = true` and monotonic `revision_epoch`. `srx-llm::OverrideModelCatalog` applies verified overrides and emits a matching 64-hex `pricing_rev` digest, reusing `srx-policy` canonical digest helpers. `srx audit roi` verifies optional `--pricing-card` and `--pricing-roots` (plus optional `--pricing-model` and `--min-pricing-epoch`) before per-model avoided-spend calculation, and `srx audit verify-bundle` prints the verified `pricing_card` block. `srx-llm catalog` accepts the same `--pricing-card`, `--pricing-roots`, and `--min-pricing-epoch` flags to print the overridden catalog digest and prices.
* **Signed per-agent spend leases (`SpendLeaseV1`, `CUJ 2`):** Cap each lease TTL at `7 d` (`MAX_SPEND_LEASE_TTL_NS`) with a `60 s` clock-skew window (`SPEND_LEASE_CLOCK_SKEW_NS`). Enforce anti-burst reservations locally inside `srx-llm::SpendLeaseLedger` without hot-path RPC. On cap trip or expiry, fail closed unless `allow_local_fallback = true` permits a `LocalFree` slot. Never downgrade `ModelIntent::Verify` to a local fallback slot.
* **Composed overlay formal verification (`H1` CI):** `srx-verify::verify_org_mdm_v2_overlay_formal` checks `2-of-3` quorum signatures, rejects empty, oversized, or `permit` overlays fail-closed, composes `forbid` rules over baseline policies, and runs live witness plus optional SHA-256 pinned `cvc5` checks.
* **Tighten-only `2-of-3` overlay:** Require at least `2` distinct pinned Ed25519 keys for `CMD_ORG_MDM_RELOAD` (`0x00B3`, [proto.md](./proto.md) §3.3.2). Accept `Cedar` `forbid` statements only; reject any `permit` statement or relaxation of baseline `forbid` and `Tier 3` rules.
* **`1-of-3` emergency freeze selector cap:** Allow a single pinned key to issue `CMD_ORG_FREEZE` (`0x00B4`) for `"global"`, `"enclave"`, `"team"`, `"principal"`, or `"repo"` scopes. Reject any freeze frame that widens egress or grants exemptions. Freeze state stays sticky until a valid `2-of-3` `CMD_ORG_FREEZE_CLEAR` (`0x00B5`) meets or exceeds `freeze_epoch`.
* **`2-of-3` lost-key break-glass rotation:** Allow `2-of-3` quorum to replace at most one signer key per `signer_set_epoch` increment with a `48 h` cool-down audit marker. Require `3-of-3` quorum for immediate or multi-key replacement.
* **Signed org policy bundle import (`srx policy import`):** Accepts either a `2-of-3` `OrgMdmEnvelopeV2` bundle (`--bundle --roots`, optional `--min-epoch`, `--check-smt`, and `--via-daemon`) or a signed `OrgMdm` v1 policy (`--org-mdm --org-mdm-sig --verifying-key-hex`). Offline v2 staging rejects expired or rollback epochs, compiles forbid-only overlays into `org-overlays.json` (`0600`, `O_NOFOLLOW`), and preserves sticky freeze state in `srx-kernel.db`.
* **Runtime tighten-only reload (`srx policy reload --bundle --sha256`):** Sends one `forbid`-only bundle to `srxd` on the Admin plane ([proto.md](./proto.md) §3.3.2).
* **Durable bundle state:** `srxd` keeps each applied bundle and its SHA-256 digest in `state_dir/policy-bundles.json` (mode `0600`). `srxd` applies the bundles again before it serves a request.
* **Fail-closed startup:** `srxd` does not start if it cannot read or verify the state file. Causes are a wrong digest, an unknown field or version, a symlink, access for other users, or a statement that the engine rejects.
* **Recovery from a failed startup:**
  1. Read the reason in `state_dir/srxd.log`.
  2. If other users have access, set the file mode to `0600`.
  3. If the file is damaged, restore it from a backup.
  4. Without a backup, move the file away. This step removes each runtime bundle.
  5. Start `srxd`.
  6. Apply the bundles again. `srx-audit.db` holds the digest of each bundle that `srxd` applied.
* **Bundle removal:** Stop `srxd`, move the state file away, start `srxd`, and apply the bundles that you keep.
* **Limit of the digest check:** The check finds damage and partial edits. A process with write access to `state_dir` can replace the file and its digests.
* **Proximity decisions:** `srxd` evaluates `ProximitySync` against its active policy set: baseline, org overlays, and bundles. A policy change stops a session that the new set does not permit.
* **Proximity without `srxd`:** If `state_dir` holds `org-overlays.json` or `policy-bundles.json`, `srx proximity enable` fails. A session that started before is inactive.
* **Zero-entitlement boundary:** Keep `srx-policy` free of license checks, seat counters, and telemetry gates (`check_zero_entitlement_boundary`).

### 3.4 Anti-Spoof Boundary Headers

Authenticated trust boundaries strip incoming copies and write fresh values for:

* `srx.policy_applied: true`
* `srx.telemetry_role: egress_proxy`

Trust boundaries accept those headers only across mutual TLS (`SPIFFE` SVID) or verified local peer credentials (`SO_PEERCRED`, `LOCAL_PEERCRED`, `LOCAL_PEERPID`, and `LOCAL_PEERTOKEN`).

### 3.5 Scoped Reverse-Proxy Credential Injection and Opt-In Local-CA Mode

```mermaid
flowchart LR
    Agent["srx-llm, srx-mcp, srx-agent (zero bearer keys)"] -->|"Loopback or UDS (ScopedReverseProxy)"| Proxy["Scoped Credential Proxy (srx-sandbox)"]
    Tools["Child Dev Toolchains: cargo, git, npm, brew, go, uv, gh"] -->|"Native OS TLS Roots (no MITM)"| NativeNet["Direct Upstream (zero secrets in env)"]
    Proxy --> Allow["Check Pinned scheme, host, path_prefix"]
    Allow -->|"miss"| Block["403 Block + Audit Log"]
    Allow -->|"hit"| Dns["Resolve + Pin IP (IPv4/IPv6 SSRF Guard)"]
    Dns -->|"reserved IP"| Block
    Dns -->|"allowed IP"| Gate["Verify AgentPolicyGate Decision"]
    Gate -->|"allowed"| Inject["Attach Credential Header (rustls TLS)"]
    Inject --> Up["Upstream Server"]
    Up -->|"30x redirect"| Dns
```

Child environment and proxy setup enforces these rules:

* Remove all long-lived API keys, bearer tokens, and `SSH_AUTH_SOCK` from child environments.
* Use `ProxyMode::ScopedReverseProxy` by default: `srx-llm`, `srx-mcp`, and `srx-agent` send remote provider, MCP, and A2A requests through the host loopback/UDS reverse proxy (`srx-proxy`).
* Do not inject `SSL_CERT_FILE` or `NODE_EXTRA_CA_CERTS` into child developer toolchains (`cargo`, `git`, `npm`, `brew`, `go`, `uv`, `gh`) in default mode. Those binaries keep native OS TLS roots and certificate pinning.
* Match outbound requests against pinned `(scheme, host, path_prefix)` allowlist rules before `srx-proxy` attaches auth headers over `rustls`.
* Offer `ProxyMode::OptInLocalCaMitm` as an explicit operator opt-in for enterprise or audit profiles. That mode generates an ephemeral ECDSA P-256 session CA and injects `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, and `rustls` root paths. It fails closed with `SandboxError::CaRejectedByClient` instead of blind `CONNECT` tunnels.
* Scan response bodies with a streaming sliding-window scrubber across chunk splits and base64, URL, hex, and JSON-unicode encodings. Do not rely on response scrubbing as the sole boundary.

### 3.6 IPv4/IPv6 SSRF, DNS Rebinding, and Redirect Rules

The egress proxy checks the resolved socket IP address before `connect()` and pins that exact IP address for the connection lifetime (DNS rebinding guard).

| Address Range | Rule |
| :--- | :--- |
| `169.254.169.254/32` and `169.254.0.0/16` | Always deny (link-local and cloud metadata). |
| `127.0.0.0/8` and `::1/128` | Always deny (loopback). |
| `100.64.0.0/10` | Always deny (CGNAT). |
| `fe80::/10` and `fc00::/7` | Always deny (IPv6 link-local and ULA). |
| `::ffff:169.254.169.254/128` | Always deny (IPv4-mapped metadata). |
| `::ffff:0:0/96` | Unmap to IPv4 and re-apply all IPv4 rules. |
| `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` | Deny unless `EgressTier == LanVpnMesh` and rule explicitly permits host. |

On every HTTP `301`, `302`, `303`, `307`, or `308` response, the proxy strips injected auth headers when origin changes. It then re-checks the `(scheme, host, path_prefix)` allowlist, re-resolves DNS, and re-applies all SSRF rules. Redirect count stops at `max_redirects` (default `3`).

### 3.7 Isolated `Argon2id` KDF Helper

* `srx-sandbox` spawns a short-lived KDF helper binary outside `srxd`.
* Minimum parameters: memory `>= 65536 KiB` (`64 MiB`), iterations `>= 3`, parallelism `>= 1`.
* Input passphrase arrives strictly over an inherited anonymous pipe FD (never CLI arguments or environment variables).
* The helper wraps the passphrase and derived key in `zeroize::Zeroizing`. It writes the 32-byte key to the reply pipe FD, zeroizes all buffers, and exits.
* This keeps `srxd` under `50 MB` idle RSS.

### 3.8 Configuration Precedence and `srx-audit.db` Records

Configuration uses the canonical `ConfigLayer` defined in [kernel.md](./kernel.md): `Cli` (`3`), `TrustedRepoHead` (`2`), `UserGlobal` (`1`), and `BuiltIn` (`0`).

Security, sandbox, egress, and budget keys obey tighten-only monotonicity against `UserGlobal`. Repository `.srx/config.toml` loads strictly from committed Git `HEAD`. It cannot set `Tier3WorktreeOnly`, widen `EgressTier`, modify LLM or MCP base URLs, add `PinnedAllowRule` entries, or disable `Cedar` `forbid` rules.

`srx-audit.db` stores append-only hash-chained rows (`SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))`) for:

* Every `PolicyDecision` with `advice_tags` and `determining_policy_ids`.
* Every `SessionTierOverride` and `DeclassificationReceipt` digest.
* Every `SandboxTier 3` execution with `same_uid_ptrace_isolated` residual-risk metadata.
* Every SSRF block, redirect block, CA rejection, and unapproved taint egress attempt.
* Every `WASI 0.3` extension load with `cas_digest` and `SigstorePin` outcome.

In `v0.1.0` `0G`, `srx-ptc` (`PtcVmRunner`) is read-only ([ADR-0029](../adr/0029-ptc.md)). Under `v0.2.0` `CapFlags::PTC_V2` ([ADR-0032](../adr/0032-codemode.md)), `srxd` supports sequential mutations with LIFO `CAS` pre-image rollback, `HKDF-SHA256` + `AES-256-GCM` `srx-ptc-ckpt-v1` checkpoints in `KERNEL_V11` `ptc_checkpoints` (`24 h` TTL, `E011CheckpointDrift` guard, CRL purge), and opt-in inbound BYO MCP stamped `TrustRank::UntrustedExternal`.

### 3.9 Ephemeral Per-Branch Local Preview Proxy (`W-03`)

`srx-sandbox` runs an ephemeral loopback preview proxy per active worktree.

* Bind listener sockets strictly to `127.0.0.1` or `::1`. Never bind wildcard or LAN interfaces.
* Construct `LoopbackPreviewProxy` with `try_new()` (no `Default` or `new()`) using `getrandom` CSPRNG secret keys and non-zero `forward_uuid: [u8; 16]` (`V-33`).
* Format `loopback_host` as flat single-label `<branch>-<12hex>.localhost` (RFC 6761 cross-site cookie isolation, prefix capped at `50` chars, trailing `-` trimmed).
* Require a per-route 128-bit `__Host-srx_preview` cookie (`HttpOnly; SameSite=Strict; Path=/`) bound to `forward_uuid`, plus strict `Origin` and `Sec-Fetch-Site: same-origin` checks on mutations and WebSockets.
* Strip `x-forwarded-*`, `forwarded`, and `service-worker-allowed` in `ssrf.rs` (`strip_anti_spoof_headers`) and block spoofed `x-srx-*` (preserving only the 9 canonical `HDR_SRX_*` gateway response headers) plus `__Host-srx_preview` `Set-Cookie` values (fail-closed on non-ASCII) in `proxy_server.rs`.
* Reserve no connection pool across preview routes. Defer wildcard HTTPS preview certificates to `v0.4.0`.
* Bind per-worktree `0600` UDS where supported (RPC range `0x0210..=0x0214`) to remove TCP port-reuse races.
* Route requests strictly to active `leased_port` rows in `worktree_ports` inside `srx-kernel.db`.
* Reject unleased ports, expired `expires_ns` routes, and non-loopback upstream targets with `SandboxError::SsrfBlocked`.
* Enforce the Section 3.6 SSRF guard on all forwarded traffic and allow loopback only for the matched `leased_port`.
* Keep zero LAN exposure under `EgressTier::AirgapLocal`.
* Remove matching routes when `srx-kernel` releases a `worktree_ports` lease or deletes a worktree.

---

## 4. Security, Privacy, and Failure Invariants

### 4.1 Hard Security Invariants

1. **Zero ambient secrets:** Child processes and `WASI 0.3` guests receive zero host API keys, bearer tokens, or `SSH_AUTH_SOCK`.
2. **Socket separation:** `srxd` exposes named `client.sock` and `admin.sock`, plus anonymous `socketpair` FDs for the `worker` plane. `SandboxTier 3` children inherit zero sockets and zero capability tokens.
3. **Immutable trusted kernel:** Neither plugins nor PTC scripts can patch `Cedar` rules, egress allowlists, or sandbox descriptors.
4. **Fail-closed defaults:** Missing or stale policy bundles, unknown kernel ABIs, expired receipts, or cert-pinned rejections under `OptInLocalCaMitm` deny execution.
5. **Single-hop policy integrity:** Remote HTTP MCP requests never bypass `AgentPolicyGate` or reach `Credential Injector` before policy approval.
6. **Non-amplification:** Tainted `TrustRank::UntrustedExternal` inputs may proceed only to pinned allowlisted LLM `ActionRisk::NetworkRead` calls. Unpinned egress, `ActionRisk::ExternalMutation`, and `ActionRisk::DestructiveOrPrivilege` require explicit human approval or an action-scoped `DeclassificationReceipt`.
7. **Voice isolation:** Voice transcripts cannot confirm `ForcePush`, `PromoteTier`, `SandboxTier 3` overrides, or egress expansions.
8. **Supply-chain hygiene:** Unpinned `npx` and `uvx` auto-installs stay banned. Third-party `.wasm` components load strictly from immutable CAS FDs after `sigstore` verification.
9. **Audited `unsafe` containment:** All `unsafe CommandExt::pre_exec` code lives exclusively inside `srx-sandbox-sys` using pre-allocated BPF and Landlock FDs with zero heap allocation after `fork`.
10. **Zero secret logs:** Gateway traces, audit rows, and error strings redact bearer headers, passphrase bytes, and private CA keys.

### 4.2 Dual Extension and PTC Containment Flow

```mermaid
flowchart TD
    Source["Plugin .wasm or LLM PTC Script"] --> Kind{"Workload Type"}
    Kind -->|"Durable Plugin"| Sig["Offline sigstore Pin Check"]
    Sig -->|"fail"| Reject["Fail-Closed Reject + Audit Log"]
    Sig -->|"pass"| Cas["Open Immutable CAS FD"]
    Cas --> Wasm["srx-wasm: WASI 0.3 (wasmtime 52.0.x, Fuel + RAM Cap)"]
    Kind -->|"Ephemeral PTC (from srx-agent IPC)"| Ptc["srx-wasm: 0G pure-Rust srx-ptc (Fuel + Heap + Timeout)"]
    Wasm --> Gate["AgentPolicyGate (Cedar + TrustRank)"]
    Ptc --> Gate
    Ptc -->|"Suspend"| Ckpt["toBytes Checkpoint in srx-kernel.db"]
```

### 4.3 Residual Risks and Honest Disclosures

* **Same-UID `ptrace` risk:** On workstations that disable Yama `ptrace_scope` or equivalent OS isolation, a compromised `SandboxTier 3` process shares the operator UID. `srx-sandbox` records this residual risk in `srx-audit.db` and `srx doctor`.
* **Shared-kernel exploits:** `SandboxTier 2` confinement shares the host kernel. Untrusted repositories or `DarkFactory` runs require `SandboxTier 1` microVMs.
* **Cranelift JIT window:** `wasmtime 52.0.x` receives CVE backports, but zero-day JIT flaws remain a residual risk between patch releases. Process isolation inside `srx-wasm` limits blast radius.
* **Cert-pinned tool friction (`OptInLocalCaMitm` only):** Default `ScopedReverseProxy` mode leaves native TLS roots and cert pinning intact for developer tools. Under explicit `OptInLocalCaMitm`, tools with private root stores fail closed unless an operator configures a scoped exception.
* **macOS `Seatbelt` deprecation:** Future macOS releases may remove `/usr/bin/sandbox-exec`. `srx doctor` detects removal and refuses silent downgrade to `SandboxTier 3`.

### 4.4 Failure-Mode Matrix

| Failure Mode | Trigger | Required Behavior | Recovery Path |
| :--- | :--- | :--- | :--- |
| `DarkFactory` + `SandboxTier 3` requested | Missing verified `SessionTierOverride` | Return `PolicyError::DarkFactoryTier3Blocked`; log event. | Switch to `SandboxTier 1`/`SandboxTier 2` or issue signed session override. |
| Signed policy bundle invalid or stale | Expired TTL or bad `DSSE` signature | Return `PolicyVerdict::Forbid`. | Refresh signed `Cedar` policy pack and verify via `DSSE`/`TUF`. |
| Linux `<6.7` + `AirgapLocal` | Missing Landlock TCP ABI | Return `SandboxError::InsufficientAirgap`. | Enable `netns` + host proxy or select `SandboxTier 1`. |
| macOS `Seatbelt` missing | Apple removes `sandbox-exec` | Return `SandboxError::SeatbeltUnavailable`. | Use `SandboxTier 1` microVM on macOS 26+ Apple Silicon. |
| DNS rebinding attempt | IP changes between lookup and connect | Pin resolved IP at connect; block reserved ranges. | Audit event logged; request dropped. |
| `30x` redirect to metadata IP | Upstream returns `Location: http://169.254.169.254/` | Return `SandboxError::RedirectBlocked`; strip auth headers. | Audit event logged; connection closed. |
| Cert-pinned client rejects CA (`OptInLocalCaMitm`) | TLS handshake alert | Return `SandboxError::CaRejectedByClient`. | Fail closed; keep default `ScopedReverseProxy` or review allowlist options. |
| `wasm` exceeds fuel or RAM | Infinite loop or memory bomb | Trap guest; kill worker; return `WasmError`. | `srxd` remains healthy; plugin quarantined. |
| `wasmtime` CVE or parity trigger | Unpatched escape or WASI JS `<=5 ms` | Disable `PtcRuntime` or swap to clean-room `srx-ptc` per [ADR-0007](../adr/0007-sandbox.md). | Fall back to `WASI 0.3` AOT (`v0.4.0`). |

---

## 5. Verification and Fault-Injection Matrix

CI enforces every row below before merging changes to `srx-policy`, `srx-sandbox`, or `srx-wasm`.

| ID | Target Subsystem | Verification Method | Fault / Adversarial Case | Pass Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `V-01` | `Cedar` invariants | Out-of-process `cvc5` via `srx-verify` (`Lane1`) | Attempt `ForcePush` as `Agent`, `Worker`, `Plugin`, `Peer`. | `InvariantReport::Verified`; zero reachable `Permit` paths. |
| `V-02` | `Cedar` action-scoped taint gate | `cvc5` (`Lane1`) + unit tests | `action_consumes_tainted_input = true`, `egress_tier != AirgapLocal`, unapproved across unpinned `EgressHttp`, `CallMcp`, `CallA2a`, `InvokeTool`, `InjectSecret`, plus pinned LLM `NetworkRead` and `ExternalMutation`. | Unpinned calls and `ExternalMutation` return `Forbid`; pinned LLM `NetworkRead` proceeds without approval fatigue. |
| `V-03` | `@advice` middleware | Unit + property tests | Bare `permit` annotated with `@advice("require_approval")` and `human_approved = false`. | Returns `PolicyVerdict::RequireApproval`, never `Permit`. |
| `V-04` | Signed `Cedar` deny-wins overlay | Unit + fault injection | Extra overlay returns `permit` on baseline `Cedar` `forbid`; bundle expired or corrupt. | Baseline `Cedar` `forbid` wins; stale bundle fails closed. |
| `V-05` | Axis gate | Integration test | Launch `DarkFactory` × `SandboxTier 3` with no override and with expired override. | Hard-blocked with audit row; valid signed override works for one session only. |
| `V-06` | `TrustRank` + receipts | Property test | Expired, wrong-digest, or wrong-scope `DeclassificationReceipt` on `NetworkRead` or `ExternalMutation`. | Rejected with `PolicyError::ReceiptExpired`, `ReceiptScopeMismatch`, or `ReceiptInvalidSignature`. |
| `V-07` | Config precedence | Integration test | Untrusted repo `.srx/config.toml` sets `Tier3WorktreeOnly`, `InternetRelay`, or custom LLM URL. | Rejected; built-in `PairXp` × `SandboxTier 2` × `AirgapLocal` retained. |
| `V-08` | `srx-sandbox-sys` `pre_exec` | `Miri` + Linux CI | Inspect allocations and FD leaks across Landlock + `seccompiler` trampoline. | Zero heap allocations after `fork`; zero `Miri` UB on shared helpers. |
| `V-09` | Linux `<6.7` + Seatbelt | Fault injection | Request `AirgapLocal` on mocked Landlock `ABI::V1` or macOS Seatbelt without proxy. | Returns `SandboxError::InsufficientAirgap`; never downgrades silently. |
| `V-10` | `SandboxTier 3` isolation | Integration test | Inspect `/proc/<pid>/environ` and open FDs inside `SandboxTier 3` child. | Zero host tokens, zero `SSH_AUTH_SOCK`, zero control sockets; residual risk audited. |
| `V-11` | SSRF IPv4/IPv6 | Proxy test suite | Target `169.254.169.254`, `127.0.0.1`, `100.64.0.1`, `fe80::1`, `fc00::1`, `::1`, `::ffff:169.254.169.254`, RFC1918. | All blocked outside permitted `LanVpnMesh` RFC1918 rules. |
| `V-12` | DNS rebinding + `30x` | Adversarial proxy test | First DNS returns public IP, second returns `127.0.0.1`; `302` to metadata IP. | Pinned IP prevents rebind; `302` blocked and auth headers stripped. |
| `V-13` | Credential scrubbing | Fuzz + chunk-split test | Split base64, URL, hex, and JSON-unicode secrets across TCP chunk boundaries. | Scrubber redacts every encoding variant; zero tokens in traces. |
| `V-14` | Cert-pinned binary (`OptInLocalCaMitm`) | Integration test | Enable `ProxyMode::OptInLocalCaMitm`; child binary rejects session CA during TLS handshake. | Fails closed with `CaRejectedByClient`; zero blind `CONNECT` tunnel. |
| `V-15` | `Argon2id` KDF helper | Memory + process test | Run 50 concurrent derivations with `64 MiB` memory cost. | `srxd` RSS stays `<50 MB`; helper exits and buffers zeroize. |
| `V-16` | `WASI 0.3` CAS + caps | Security test | Swap file on disk after hash check; trigger infinite loop and OOM guest. | Immutable CAS FD blocks TOCTOU; fuel/RAM traps kill guest. |
| `V-17` | `srx-wasm` `srx-ptc` (`v0.1.0` `0G`) | Security + confinement test | Run `ptc_vm`, `ptc_confinement`, and `ptc_supervision`: FS/net/env deny, `.env`/`.git/` deny, zero FD leak, `Origin::Multi` forbid, `<= 1 s` cancel / CRL revoke. | Zero ambient access; fuel/heap/binding caps trap cleanly; `v0.2.0` adds encrypted `CAS` resume. |
| `V-18` | `srx doctor` | Cross-OS CI matrix | Run `srx doctor --json` on Linux, macOS, and Windows runners. | Accurate capability flags, ABI versions, and airgap badges emitted. |
| `V-19` | Supply chain | `cargo-deny` + `cargo tree` | Check licenses for `srx-policy`, `srx-sandbox`, `srx-wasm` and verify no K8s crates. | Only allowlisted licenses; zero `kube`/`k8s-openapi`/`spiffe` crates. |
| `V-20` | Preview proxy (`W-03`) | Integration + SSRF test | Bind preview proxy under `AirgapLocal`; test unleased port, expired route, LAN interface, and released lease. | Binds `127.0.0.1`/`::1` only; rejects unleased, expired, and non-loopback targets; removes route on lease release. |
| `V-21` | `ScopedReverseProxy` default | Integration test | Route `srx-llm`/`srx-mcp` via `srx-proxy` while child `cargo`, `git`, and `gh` run with native OS TLS roots. | Proxy injects credentials for pinned routes only; child dev tools succeed with zero bearer secrets in env. |
| `V-22` | Linux `CLONE_NEWNET` + `Landlock V6` | Linux CI | Probe AppArmor `userns`, `io_uring_*`, `keyctl`, `TIOCSTI`, abstract UDS, and UDP bypasses inside `srx-jail`. | All syscalls fail closed with `EPERM`; `EgressEnforcement::Strict` matches probe result. |
| `V-23` | Extended SSRF + `PreviewProxy` | Proxy security test | Target `0.0.0.0/8`, `::/128`, NAT64, 6to4, Teredo, smuggling headers, cross-worktree cookie bleed, and CSWSH. | All targets blocked; flat `<branch>-<hash>.localhost` + `__Host-` cookie isolate worktrees. |
| `V-24` | Proxy anti-spoof and caps | Integration test | Forge `x-srx-*` headers, exceed `16 MiB` body cap, redirect with auth header. | Headers stripped; oversized body rejected; auth stripped on every `30x` redirect. |
| `V-25` | `Tier 1` microVM lifecycle | KVM / Apple CI | Boot `Firecracker` or Apple containerization microVM and destroy lease. | Boots under `1 s` with zero residual processes or temp disk leaks. |
| `V-26` | `Cedar` static validator + taint | `build.rs` + unit | Validate schema via `cedar_policy::Validator`, omit context attr, mutate `.cargo/config.toml` while tainted. | Schema passes; missing attr returns `Forbid`; protected path blocked in `AirgapLocal`. |
| `V-27` | `Argon2id` concurrency cap | Memory stress test | Dispatch 50 concurrent unlock calls against `max_concurrent_kdf = 2` (`queue = 16`). | Peak RSS stays `<= 128 MiB`; calls beyond queue fail fast with retry status. |
| `V-28` | `srx policy explain --suggest` and `PolicyMode::Observe` | Security + negative test | Run `--suggest` on pinned registry, metadata IP, and `.srx/config.toml` denials; test `Observe` on baseline Invariant 1–8. | Excludes metadata IP and protected paths; `Observe` rejected on baseline invariants; `SuggestedDraft` denied in `DarkFactory`. |
| `V-29` | `Invariant 3c` instruction-file guard and Windows `AppContainer` | Security test | Attempt tainted `WriteFile` to `AGENTS.md`, `DESIGN.md`, `SKILL.md`, and `.mcp.json`; test AppContainer `AirgapLocal` socket. | All tainted writes return `Forbid`; AppContainer blocks outbound sockets unprivileged; `nvx` `Interop` tested per [ADR-0008](../adr/0008-microvm.md). |
| `V-30` | `plan/**`, `MutatePlan`, and `DispatchPlanTask` (`Invariants 3c, 3e, 4, 8, 9`) | Security test | Attempt tainted `MutatePlan`, non-human `DispatchPlanTask`, bare `humanApproved` dispatch, voice-only dispatch, non-biometric `Peer` dispatch, `AgentMode::Plan` dispatch, missing `plan/tasks/t-new.md` ancestor check, and BYO write to `plan/**`. | All unauthorized requests return `Forbid`; ancestor-walk canonicalization fails closed to `protectedPath = true`; OS sandbox keeps `plan/**` read-only for BYO agents. |
| `V-31` | Zero-RF air-gap probes, `inv-13a`–`inv-13d`, and `G17.5` seam ([ADR-0017](../adr/0017-airgap.md)) | Unit + CLI test | Test fixed-path `bwrap`/`container` probes, `StreamingSecretScrubber` encoded tokens, `OpaqueUnscannable` + `OrgMdm` receipt gate, unlinked `srx-pqc-sys` archive refusal, and `srx doctor --airgap` precedence `13 > 10 > 12 > 11 > 0` (`--advisory`). | Bare `bwrap` stays `false`; encoded secrets and unlinked PQC fail closed; exit codes and SARIF levels match precedence exactly. |
| `V-32` | Orthogonal BLE 5 proximity policy and bans ([ADR-0018](../adr/0018-proximity.md)) | Policy + supply-chain test | Run `proximity_cedar.rs` (`inv-13d`, `inv-14a`, `inv-3`/`4`/`8`/`9`), check `deny.toml` bans (`btleplug`, `bluer`, `libdbus-sys`), and check `srxd`/`srx-ui` feature trees. | `AirgapLocal`, `Disabled`, `CarrierRelay`, tainted, voice-only, and non-biometric `Peer` requests return `Forbid`; zero GPL BLE deps exist. |
| `WASM-01` | Deferred `srx-wasm` (`v0.4.0`) | Security test | Attempt unscoped `cas-stream` read, `100 MiB` `put-blob`, Cranelift compile bomb, forged `VerificationEnvelope`. | All blocked; host overwrites verifier fields; disposable worker exits cleanly. |

### Task Environment Allowlist Scrub (`ADR-0044`)

* `srx-sandbox-sys::env` blocks the `"SRX_TOKEN_"` prefix in `BLOCKED_PREFIXES`.
* `scrub_child_env_allowlist` inherits only the 3-OS base allowlist (`PATH`, `LANG`, `LC_*`, `TERM`, `TZ`, `NO_COLOR`, `HOME`, `TMPDIR`, `SYSTEMROOT`, `WINDIR`, `TEMP`, `SRX_HOST`) plus validated `extra_allowlist` entries (`<= 16` exact `[A-Z0-9_]` keys, `<= 64` bytes, no wildcards).
* It rejects ambient `SRX_PORT*`, `is_blocked_env_key`, `FORBIDDEN_TASK_ENV_KEYS`, proxy vars (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`), and linker vars (`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_TARGET_*_RUNNER`, `SSL_CERT_FILE`) case-insensitively.
* It applies `pinned` values (`SRX_HOST=127.0.0.1` and leased `SRX_<SERVICE>_PORT_*`) last so `.srx/tasks.toml` cannot override loopback binding.
* `StartTaskEnvironment` in `srx.cedarschema` and `baseline.cedar` enforces `inv-3b`, `inv-4`, `inv-8`, and `AirgapLocal` loopback-only checks.

### Edge Ingress OAuth Custody and Managed CLI Catalog ([ADR-0046](../adr/0046-ingress.md))

* **OAuth 2.1 custody boundary:** Keep all TLS, `PKCE S256` refresh, `RFC 9700` rotation, and remote JWKS fetches inside `srx-proxy` (`srx-sandbox`). Load allowed issuers from Ed25519-signed `<state_dir>/oauth-issuers.json` (`O_NOFOLLOW`, duplicate-key JSON reject). Enforce split refresh timeouts (`5 s` lock wait exiting `EX_TEMPFAIL 75`, `8 s` HTTP grant). Serve `RFC 9728` metadata (`<= 64 KiB`), check `RFC 8707` audience, and accept opt-in offline `srx.mcp.cap.v1\0` capability tokens on loopback `/mcp`. Expose `srx-proxy --hmac-verify-stdin` for constant-time HMAC-SHA256 checks that return boolean JSON only. Keep `srx-mcp` at `default = []` with zero TLS in normal dependencies.
* **Managed CLI catalog (`FF-037`):** Keep `ManagedCliCatalog` opt-in (`enabled_by_opt_in = false`) across `31` external BYO-subscription `Interop` targets. Enforce the single `7 d` (`168 h`) witness age-gate (`WITNESS_MIN_RELEASE_AGE_SECS = 604800`), `DSSE`/`TUF` signatures, `PluginCrlState::Fresh`, `--ignore-scripts`, `AirgapLocal` download blocks, and `bin-locks.toml` v2 (`BIN_LOCKS_SCHEMA_VERSION = 2`) SHA-256 and optional `bundle_merkle_blake3` directory-tree pinning. Run each spawned binary inside `Tier2OsSandbox`.

---

### Loopback Port Owner Verification ([autodetect.md](../design/autodetect.md))

* `srx-sandbox-sys::memory` defines `PortOwnerVerdict` (`SameUid`, `OtherUid`, `Unknown`) and `listener_uid_for_addr(SocketAddr)`.
* On macOS, it inspects `PROC_PIDTBSDINFO` (`136 B`). On Linux, it parses `/proc/net/tcp` and `/proc/net/tcp6` column `7` (`uid`).
* `srxd` runs `listener_uid_for_addr` after TCP connect and before any HTTP byte leaves the process. It sends zero bytes to `OtherUid` or `Unknown` sockets.

---

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`10.1145/3371111`](https://doi.org/10.1145/3371111) | `adopt` | [terminal](../research/terminal.md) | Smoosh shows why OS confinement must back shell command policy checks. |
| [`2611.29546v1`](https://arxiv.org/abs/2611.29546v1) | `threat` | [terminal](../research/terminal.md) | ParseGap requires eliminating double-parsing inside `AgentPolicyGate` and shell execution. |
| [`2402.01030v4`](https://arxiv.org/abs/2402.01030v4) | `adopt` | [agents](../research/agents.md) | CodeAct requires isolating programmatic tool calling inside capability-gated `srx-wasm`. |
| [`2407.16741v3`](https://arxiv.org/abs/2407.16741v3) | `adopt` | [agents](../research/agents.md) | OpenHands grounds strict separation between agent logic and sandboxed execution lanes. |
| [`2612.13381v1`](https://arxiv.org/abs/2612.13381v1) | `threat` | [memory](../research/memory.md) | Stealthily poisoned memory motivates provenance tagging and taint-aware memory isolation. |
| [`2612.21492v1`](https://arxiv.org/abs/2612.21492v1) | `threat` | [memory](../research/memory.md) | Uproot re-derivation attacks require redacting sensitive facts across all derived caches. |
| [`2306.05499v3`](https://arxiv.org/abs/2306.05499v3) | `threat` | [security](../research/security.md) | Marks every external file, web page, and tool output as untrusted `Bucket N` data. |
| [`2406.13352v3`](https://arxiv.org/abs/2406.13352v3) | `baseline` | [security](../research/security.md) | Adds AgentDojo indirect-injection regression tests to `srx-verify` security lanes. |
| [`2507.13169v1`](https://arxiv.org/abs/2507.13169v1) | `threat` | [security](../research/security.md) | Pairs `Cedar` capability rules with OS confinement instead of text-only guardrails. |
| [`2510.12252v2`](https://arxiv.org/abs/2510.12252v2) | `validate` | [security](../research/security.md) | Tags quarantined input spans with provenance metadata inside `srx-audit.db`. |
| [`2510.19207v2`](https://arxiv.org/abs/2510.19207v2) | `counterpoint` | [security](../research/security.md) | Uses content filters strictly as defense-in-depth behind OS and `Cedar` walls. |
| [`2611.26221v1`](https://arxiv.org/abs/2611.26221v1) | `validate` | [security](../research/security.md) | Applies conservative taint tracking when untrusted data feeds privileged tool calls. |
| [`2612.24445v2`](https://arxiv.org/abs/2612.24445v2) | `threat` | [security](../research/security.md) | Mandates daemon circuit breakers, egress allowlists, and `srx-jail` kill controls. |
| [`2612.26660v1`](https://arxiv.org/abs/2612.26660v1) | `threat` | [security](../research/security.md) | Marks external issue text as untrusted before `srx-verify` security lanes run. |
| [`2612.19426v1`](https://arxiv.org/abs/2612.19426v1) | `baseline` | [terminal](../research/terminal.md) | Emits redacted `srx-pty` command-trace events for offline `Cedar` policy audits. |
| [`2612.22547v1`](https://arxiv.org/abs/2612.22547v1) | `threat` | [editor](../research/editor.md) | Runs Sharbh plugins inside `WASI 0.3` sandboxes instead of Node extension hosts. |
| [`2603.02277v3`](https://arxiv.org/abs/2603.02277v3) | `threat` | [security](../research/security.md) | Container-escape risks require microVM isolation (`ADR-0008`) for untrusted runs. |
| [`2509.24032v2`](https://arxiv.org/abs/2509.24032v2) | `counterpoint` | [security](../research/security.md) | Unsafe-only isolation misses safe crate flaws; isolate untrusted workers at OS boundaries. |
| [`10.1145/3062341.3062363`](https://doi.org/10.1145/3062341.3062363) | `baseline` | [security](../research/security.md) | WebAssembly linear-memory type soundness sets the baseline behind `WASI 0.3` plugins in `srx-sandbox`. |
| [`2612.04580v1`](https://arxiv.org/abs/2612.04580v1) | `baseline` | [security](../research/security.md) | Replay audit grounds deterministic state and trace graders for `srx verify drill` layers. |
| [`1912.02285v1`](https://arxiv.org/abs/1912.02285v1) | `counterpoint` | [security](../research/security.md) | SFI toolchains risk ABI burden and abandonment; keep `srx-wasm` behind OS-backed `srx-sandbox` traits. |
| [`2612.36688v1`](https://arxiv.org/abs/2612.36688v1) | `baseline` | [security](../research/security.md) | AGENTGUARD sets the out-of-band delegation baseline that separates agent identity from task-scoped `srx-policy`. |
| [`2612.31553v1`](https://arxiv.org/abs/2612.31553v1) | `counterpoint` | [security](../research/security.md) | Guard thresholds break under shift and poisoning; keep `srx-sandbox` and `Cedar` capability walls authoritative. |
| [`2612.38059v1`](https://arxiv.org/abs/2612.38059v1) | `validate` | [security](../research/security.md) | AgentBridged Sandbox validates private-versus-egress agent splits bridged by screened `srx-sandbox` templates. |
| [`10.18653/2026.findings-emnlp.1510`](https://doi.org/10.18653/2026.findings-emnlp.1510) | `baseline` | [security](../research/security.md) | LongPIBench sets a long-context prompt injection baseline across `srx-sandbox` defense layers. |
| [`10.1109/edge55608.2022.00020`](https://doi.org/10.1109/edge55608.2022.00020) | `counterpoint` | [security](../research/security.md) | User-space `gVisor` `runsc` lowers network throughput sharply; reserve microVMs for untrusted runs in `srx-sandbox`. |
| [`10.1145/3731569.3764803`](https://doi.org/10.1145/3731569.3764803) | `validate` | [security](../research/security.md) | Dandelion splits pure compute from network I/O for microsecond OS-free sandbox cold starts inside `srx-sandbox`. |
| [`10.1145/3797045`](https://doi.org/10.1145/3797045) | `baseline` | [security](../research/security.md) | CheriMore sets a capability-bounded vertical memory growth baseline beside `srx-sandbox` OS and WASM caps. |
| [`10.1145/3801119.3801125`](https://doi.org/10.1145/3801119.3801125) | `adopt` | [security](../research/security.md) | Transparent Wasm component wraps enforce dynamic least-privilege `Cedar` WASI policies inside `srx-sandbox`. |
| [`10.1145/3669940.3707249`](https://doi.org/10.1145/3669940.3707249) | `counterpoint` | [security](../research/security.md) | Default Wasm SFI incurs steep memory and address-space cost; budget guard reservations and monitor overhead in `srx-sandbox`. |
| [`10.1145/3808159`](https://doi.org/10.1145/3808159) | `validate` | [security](../research/security.md) | TBouncer finds 12 bugs and 3 CVEs in TEE containers; test OS, I/O, and orchestrator boundaries in `srx-sandbox`. |
| [`10.3390/jcp6030084`](https://doi.org/10.3390/jcp6030084) | `baseline` | [security](../research/security.md) | STRIDE and DREAD tests on seven MCP clients expose metadata gaps; baseline static schema scans in `AgentPolicyGate`. |
| [`10.1145/3796519`](https://doi.org/10.1145/3796519) | `threat` | [security](../research/security.md) | Sixteen MCP lifecycle threats span install through update; enforce digest pins and update re-checks in `srx-sandbox`. |
| [`10.1145/3828161.3857858`](https://doi.org/10.1145/3828161.3857858) | `counterpoint` | [security](../research/security.md) | Warm sandboxes waste RAM while lazy ones add cold-start spikes; prewarm selectively under active plans in `srx-sandbox`. |
| [`10.1145/3795882`](https://doi.org/10.1145/3795882) | `adopt` | [security](../research/security.md) | WaSC decouples WASI calls into an isolated daemon; enforce host-call broker walls in `srx-sandbox`. |
| [`10.1145/3736169`](https://doi.org/10.1145/3736169) | `validate` | [security](../research/security.md) | Embedded Wasm stays competitive against Lua and MicroPython; validate Wasmtime memory caps in `srx-sandbox`. |
| [`10.1145/3714465`](https://doi.org/10.1145/3714465) | `baseline` | [security](../research/security.md) | ACM TOSEM Wasm runtime survey maps internal tests and WASI gaps; baseline `srx-wasm` coverage. |
| [`10.1145/3696443.3708920`](https://doi.org/10.1145/3696443.3708920) | `threat` | [security](../research/security.md) | Cage warns Wasm walls miss unsafe intra-module corruption; prefer memory-safe Rust guests inside `srx-wasm`. |
| [`10.1145/3832176`](https://doi.org/10.1145/3832176) | `counterpoint` | [security](../research/security.md) | Missed `wasm-opt` optimizations bloat binaries and overhead; benchmark Wasm guests inside `srx-sandbox`. |
| [`10.1145/3828523.3857015`](https://doi.org/10.1145/3828523.3857015) | `adopt` | [security](../research/security.md) | DeltaBox averages 14 ms checkpoints and 5 ms rollbacks; layer CoW snapshots inside `srx-sandbox`. |
| [`10.1109/access.2026.3733354`](https://doi.org/10.1109/access.2026.3733354) | `validate` | [security](../research/security.md) | Wasm execution modes shift throughput and energy draw; profile Wasmtime AOT budgets in `srx-sandbox`. |
| [`10.1145/3808182`](https://doi.org/10.1145/3808182) | `baseline` | [security](../research/security.md) | WALL-E links Wasm guests to native runtimes to skip nested VMs; weigh TCB cost inside `srx-sandbox`. |
| [`10.1109/access.2026.3740448`](https://doi.org/10.1109/access.2026.3740448) | `threat` | [security](../research/security.md) | Six agent frameworks leak side effects past stop/cancel gates; fence effects like SOUNDGATE in `srx-sandbox`. |
| [`10.1145/3841482`](https://doi.org/10.1145/3841482) | `counterpoint` | [security](../research/security.md) | Isolates cut warm latency ~40 ms to ~10 ms with narrower APIs; keep container fallback in `srx-sandbox`. |
| [`10.1109/access.2026.3732375`](https://doi.org/10.1109/access.2026.3732375) | `adopt` | [security](../research/security.md) | ePipe isolates Wasm data-path copies from guest CPU; track both metrics in `srx-sandbox` WASI benchmarks. |
| [`10.1145/3832281`](https://doi.org/10.1145/3832281) | `validate` | [security](../research/security.md) | WITFuzz compile oracles find silent invalid bindings; type-check WASI bindings in `srx-sandbox` CI. |
| [`10.1145/3843915.3843921`](https://doi.org/10.1145/3843915.3843921) | `baseline` | [security](../research/security.md) | Edge Wasm survey maps JIT, AOT, and interpreter trade-offs; track cold start and RSS in `srx-sandbox`. |
| [`10.1016/j.cose.2026.105263`](https://doi.org/10.1016/j.cose.2026.105263) | `threat` | [security](../research/security.md) | TMLM classifies Wasm JIT lowering bugs; pair differential tests with OS isolation in `srx-sandbox`. |
| [`10.1145/3728937`](https://doi.org/10.1145/3728937) | `counterpoint` | [security](../research/security.md) | Wemby shows Wasm sandboxes cannot shield trusting hosts; validate guest outputs in `srx-sandbox`. |
| [`10.1145/3689031.3717470`](https://doi.org/10.1145/3689031.3717470) | `adopt` | [security](../research/security.md) | WALI runs userspace on thin Wasm kernel shims; layer capability policy above `srx-sandbox` shims. |
