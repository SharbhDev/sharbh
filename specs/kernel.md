# Normative Specification: Kernel and Store (`srxd`, `srx-kernel`, `srx-store`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9 (Simplified Technical English)
* **Owned Crates:** `srxd`, `srx-kernel`, `srx-store`, `srx-sys`
* **Frozen ADRs:** [ADR-0002](../adr/0002-crdt.md), [ADR-0003](../adr/0003-search.md), [ADR-0006](../adr/0006-transport.md), [ADR-0007](../adr/0007-sandbox.md), [ADR-0008](../adr/0008-microvm.md)
* **Cross-References:** [Workspace Rules](../AGENTS.md) | [Sharbh Brief](../design/sharbh.md) | [ADE Landscape Matrix](../design/landscape.md) | [ADR Index](../adr/README.md) | [Orchestration Spec](../features/orchestration.md) | [Plan Spec](../features/plan.md) | [Defaults Spec](../features/defaults.md) | [Security Spec](../features/security.md) | [VCS Spec](../features/vcs.md) | [Verification Spec](../features/verification.md) | [Compute Spec](../features/compute.md) | [Frontier Spec](../features/frontier.md) | [Workloads Spec](../features/workloads.md) | [Orchestration Research](../research/orchestration.md) | [Verification Research](../research/verification.md) | [Memory Research](../research/memory.md) | [Security Research](../research/security.md)
* **Planned, not in `Cargo.lock`:** `async-nats`, `cedar-policy-symcc`, `k8s-openapi`, `kube`, `mistral.rs`, `ort`.
* **Excluded, not in `Cargo.lock`:** `opencode-ai`.

This specification defines the normative contracts for `srxd`, `srx-kernel`, and `srx-store`. It locks types, traits, SQL schemas, state machines, invariants, and fault-injection gates.

---

## 1. Architecture and Boundaries

### 1.1 Crate Ownership and Compile-Time Dependency Wall

Sharbh separates durable control-plane state from specialized worker runtimes. Three crates own the kernel boundary:

| Crate | Kind | Responsibility | Allowed Direct Runtime Dependencies |
| :--- | :--- | :--- | :--- |
| `srxd` | Binary daemon | Socket host, task scheduler, audit-writer task, broker host, inbox host, ordered shutdown. | `srx-kernel`, `srx-store`, `srx-proto`, `srx-policy`, `srx-sandbox` (supervisor trait facade only), `tokio`, `tracing`, `serde`, `serde_json`, `zeroize` |
| `srx-kernel` | Library crate | Task DAG IR, lease logic, checkpoint state machine, breaker rules, broker math, inbox gate, config resolver. | `srx-proto`, `blake3`, `serde`, `serde_json`, `sha2`, `thiserror`, `toml`, `toml_edit`, `uuid`, `zeroize` |
| `srx-store` | Library crate | Four single-writer SQLite WAL adapters, SQL DDL, outbox relay, hash chain, migration lock. | `srx-kernel`, `srx-proto`, `rusqlite` (bundled SQLite), `sha2`, `serde`, `serde_json`, `thiserror`, `ed25519-dalek` |

`srxd` also hosts the stateless `WaitHandleBroker` (`FF-177`, [sublime.md](../design/sublime.md)) for `srx edit -w` passed OS wait pipes. The broker holds zero open RPC socket slots and keeps zero `srx-editor`, `srx-kit`, `ropey`, or `regex` linkage. Protected human saves append `AuditEventKind::ProtectedEditorSave` through the single-writer `srx-audit.db` task.

CI enforces a compile-time dependency wall across `srxd`, `srx-kernel`, and `srx-store`. Run both `cargo tree --no-default-features` and `cargo tree --all-features` on each crate.

These crate families MUST NOT appear in the dependency graph of `srxd`, `srx-kernel`, or `srx-store`:

* **Kubernetes and cluster crates:** `kube`, `k8s-openapi`, `async-nats`, `spiffe`, `tower-http`, `tonic`.
* **LLM and inference crates:** `opencode-ai`, `mistral.rs`, `candle-core`, `ort`, `llguidance`, `reqwest`.
* **UI and desktop crates:** `gpui`, `ratatui`, `iced`, `floem`, `rune`, `accesskit`, `wgpu`.
* **Forbidden TLS and storage crates:** `openssl-sys`, `tantivy`, `duckdb`.
* **Runtime-isolated engines (never linked into `srxd`):** `wasmtime`, `argon2`, `Firecracker`, and `OPA`. `srx-sandbox` exposes only its supervisor trait facade to `srxd`.

External crates in `srxd`, `srx-kernel`, and `srx-store` MUST satisfy the `AGENTS.md` license allowlist (`MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `Unlicense`, `CC0-1.0`, `Apache-2.0 WITH LLVM-exception`).

All three crates enforce these compiler and lint attributes at crate root:

```rust
#![forbid(unsafe_code)]
#![deny(clippy::await_holding_lock)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
```

Note: OS peer-credential socket calls (`SO_PEERCRED`, `LOCAL_PEERCRED`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN`) and `flock` live in a narrow `srx-proto` or `srx-sys` leaf module. `srxd`, `srx-kernel`, and `srx-store` stay safe Rust.

### 1.2 Resource Budget and Startup Lifecycle

`srxd` runs as a single resident daemon on solo laptops with zero Docker, Kubernetes, `NATS`, `SPIRE`, or SaaS dependencies.

| Component | Idle RSS Budget | Cold-Start Budget | Eviction Policy |
| :--- | :--- | :--- | :--- |
| `srxd` (`srx-kernel` + `srx-store`) | `<50 MiB` | `<150 ms` | Never evicted |
| `srx-pty` (one per workspace group) | `<15 MB` base | `<50 ms` | Never evicted while sessions live |
| `srx-oracle` (isolated mount NS) | `<30 MB` | Lazy on probe | Reclaimed after probe idle TTL |
| `srx-agent` | `<40 MB` | Lazy on turn | Reclaimed after idle TTL |
| `srx-index` (`srx-index.db` writer) | `<30 MB` (`400 MB–2 GB` LSP) | Lazy on query | Evict first (rank 1) |
| `srx-llm` | `<25 MiB` manager + VRAM lease | Lazy on infer | Evict second (rank 2) |
| `srx-verify` | `<40 MB` | Lazy on check | Evict third (rank 3) |
| `srx-wasm` | `<25 MB` | Lazy on invoke | Evict fourth (rank 4) |

`srxd` MUST NOT execute `Argon2id` (`64 MiB+`) in-process. Spawn a short-lived, zeroized KDF helper process and wait for exit so `srxd` stays under `50 MiB` RSS.

`srxd` spawns zero optional workers at startup. All eight lazy workers start at `0 MB` idle RSS until a task or client requests them.

### 1.3 System Architecture Diagram

```mermaid
flowchart TD
    Clients["Clients: srx, srx-tui, srx-ui, srx-web, srx-mobile (Universal and TV)"] --> ClientSock["client.sock (UDS + FD token)"]
    Workers["Lazy Workers: agent, index, llm, verify, wasm, collab, voice, cluster"] --> WorkerSock["state_dir/worker.sock (0600, SocketPlane::Worker); srx-verify uses socketpair"]
    Admin["Operator Admin CLI"] --> AdminSock["admin.sock (UDS + peer cred)"]

    ClientSock --> Daemon["srxd Control Daemon (under 50 MiB RSS, under 150 ms start)"]
    WorkerSock --> Daemon
    AdminSock --> Daemon

    Daemon --> Kernel["srx-kernel: DAG IR, Lease Rules, Checkpoint FSM, 5 Breakers"]
    Daemon --> Broker["Resource Lease Broker (Interactive, Foreground, Batch)"]
    Daemon --> Inbox["Proactive Inbox (Cedar Policy Gate)"]
    Daemon --> Config["Fail-Closed Config Resolver"]
    Daemon --> AuditWriter["Single Audit-Writer Task"]

    Kernel --> KernelDB["srx-kernel.db (WAL + Outbox)"]
    KernelDB -->|"Idempotent Outbox Relay"| AuditWriter
    AuditWriter --> AuditDB["srx-audit.db (Hash-Chained Append-Only)"]

    Oracle["srx-oracle (Separate Mount NS)"] --> OracleDB["srx-oracle.db (Pre-Exec Budget)"]
    Oracle -->|"Mirrored Receipt"| AuditWriter

    IndexWorker["srx-index Worker"] --> IndexDB["srx-index.db (Rebuildable FTS5)"]
```

### 1.4 Clean-Room and Toolchain Baseline

* **License:** `Apache-2.0` (`LICENSE`) with `NOTICE` attribution for allowlisted dependencies.
* **Rust toolchain:** Edition `2024`, Cargo resolver `3`, stable `1.100.x`, rolling MSRV `1.92.0+`.
* **Clean-room wall:** Copy zero code, prompts, templates, or verbatim schemas from incompatible, source-available, copyleft, or proprietary repositories (including omo). Reimplement valid design patterns from public behavior and first principles.
* **No ambient secrets:** Read zero provider API keys from process environment variables inside `srx-kernel` or `srx-store`.

### 1.5 Local-Default Trait Boundary Alignment

`srx-kernel` and `srx-store` host or define local-default traits with opaque IDs and zero `PathBuf` or Kubernetes types:

| Trait | Role in `srx-kernel` / `srx-store` | Local Default | Cluster Extension (`srx-cluster`) |
| :--- | :--- | :--- | :--- |
| `Principal` | Authenticates socket callers and inbox senders | OS peer creds plus FD token | `SPIFFE` SVID |
| `LocalIpcTransport` | Orders frames and passes FDs across sockets | Unix domain sockets plus `SCM_RIGHTS` | Not exported |
| `WorkflowRunner` | Submits and tracks Task DAG IR nodes | SQLite WAL `srx-kernel.db` | `Argo` or `Tekton` |
| `PolicyEngine` | Evaluates inbox and mutation policy gates | In-process `cedar-policy` | `srx-verify` `cedar_smt` + `cvc5` proofs (`cedar-policy-symcc` planned) |
| `ArtifactSigner` | Signs attestations and checkpoint receipts | Offline Ed25519 / `sigstore` | Keyless Fulcio/Rekor/TUF |
| `DbBranchProvider` | Creates and removes database branch snapshots | Local SQLite snapshot | `Dolt`, `DoltgreSQL`, or `Neon` |
| `TelemetrySink` | Emits typed `AdeSpanEvent` spans | Rotated local JSONL | Opt-in `OTLP` |

`SandboxProvider` and `ClusterEventBus` live outside `srx-kernel` inside `srx-sandbox` and `srx-cluster`.

---

## 2. Normative Rust Traits and Data Types

All external-boundary structs MUST declare `#[serde(deny_unknown_fields)]`. All timestamps use UTC Unix nanoseconds (`i64`) named `*_ns`. All currency values use unsigned integer micro-USD (`u64`) where `1_000_000` equals `$1.00`.

### 2.1 Core Identifiers and Value Newtypes

```rust
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// Canonical shared contracts imported from srx-proto (see specs/proto.md).
pub use srx_proto::{
    AutonomyMode, ByteOffset, ChangeId, CharOffset, ContentDigest, EgressTier,
    IdempotencyKey, Oid, RepoHashAlgo, SandboxTier, SessionId, SessionTierOverride,
    Sha256Digest, Sha384Digest, TrustRank, Utf16UnitOffset,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaskId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CampaignId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LeaseId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WorkerId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckpointId(pub Uuid);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OutboxSeq(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Generation(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MicroUsd(pub u64);
```

### 2.2 Task DAG IR and Transactional Idempotency

Every task mutation enters `srx-kernel` through a typed `DagNode` and `IdempotencyKey`. Rework creates a new generation or linked rework node and keeps earlier history intact.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    Plan,
    Edit,
    Build,
    Verify,
    OracleProbe,
    Review,
    RefineryMerge,
    Checkpoint,
    InboxTrigger,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EdgeKind {
    DependsOn,
    BlocksMerge,
    ReworkOf,
    TriggeredBy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeState {
    Pending,
    Ready,
    Leased,
    Succeeded,
    Failed,
    Quarantined,
    Cancelled,
    Skipped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReworkPolicy {
    pub max_generations: u32,
    pub max_attempts_per_generation: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DagNode {
    pub task_id: TaskId,
    pub campaign_id: CampaignId,
    pub change_id: ChangeId,
    pub kind: NodeKind,
    pub state: NodeState,
    pub generation: Generation,
    pub attempt: u32,
    pub rework_of: Option<TaskId>,
    pub rework_policy: ReworkPolicy,
    pub priority: ResourcePriority,
    pub payload_sha256: Sha256Digest,
    pub created_ns: i64,
    pub updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DagEdge {
    pub campaign_id: CampaignId,
    pub from_task: TaskId,
    pub to_task: TaskId,
    pub kind: EdgeKind,
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSubmission {
    pub idempotency_key: IdempotencyKey,
    pub request_sha256: Sha256Digest,
    pub ttl_ns: i64,
    pub node: DagNode,
    pub edges: Vec<DagEdge>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdempotencyOutcome {
    Committed { task_id: TaskId, generation: Generation },
    Replayed { task_id: TaskId, generation: Generation },
    Conflict { existing_sha256: Sha256Digest },
}

#[derive(Debug, thiserror::Error)]
pub enum KernelError {
    #[error("idempotency conflict for key {0:?}")]
    IdempotencyConflict(IdempotencyKey),
    #[error("cycle detected in task dag for campaign {0:?}")]
    DagCycle(CampaignId),
    #[error("task {0:?} already holds an active lease")]
    LeaseHeld(TaskId),
    #[error("lease {0:?} expired or fenced")]
    LeaseFenced(LeaseId),
    #[error("worker {0:?} is quarantined until {1}")]
    WorkerQuarantined(WorkerId, i64),
    #[error("circuit breaker {0:?} is open")]
    BreakerOpen(BreakerKind),
    #[error("checkpoint {0:?} is not committed")]
    CheckpointNotCommitted(CheckpointId),
    #[error("policy denied action: {0}")]
    PolicyDenied(String),
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    #[error("configuration cannot weaken security key: {0}")]
    ConfigWeakenDenied(String),
    #[error("storage fault: {0}")]
    Storage(String),
}

pub trait DagStore: Send + Sync {
    fn submit_task(&self, sub: &TaskSubmission, now_ns: i64) -> Result<IdempotencyOutcome, KernelError>;
    fn get_node(&self, task_id: TaskId) -> Result<Option<DagNode>, KernelError>;
    fn transition_node(
        &self,
        task_id: TaskId,
        expected: NodeState,
        next: NodeState,
        lease_id: Option<LeaseId>,
        now_ns: i64,
    ) -> Result<DagNode, KernelError>;
    fn spawn_rework(
        &self,
        original_task: TaskId,
        new_node: &DagNode,
        idempotency_key: &IdempotencyKey,
        request_sha256: Sha256Digest,
        now_ns: i64,
    ) -> Result<IdempotencyOutcome, KernelError>;
    fn list_ready(&self, campaign_id: CampaignId, limit: usize) -> Result<Vec<DagNode>, KernelError>;
}

pub trait WorkflowRunner: Send + Sync {
    fn enqueue_campaign(&self, campaign_id: CampaignId, nodes: &[DagNode], edges: &[DagEdge], now_ns: i64) -> Result<(), KernelError>;
    fn cancel_campaign(&self, campaign_id: CampaignId, actor: &str, now_ns: i64) -> Result<(), KernelError>;
}
```

`submit_task` MUST validate DAG acyclicity before commit. `submit_task` MUST insert the `idempotency_key`, `request_sha256`, `DagNode`, `DagEdge` rows, and `audit_outbox` intent inside one SQLite transaction. RPC handlers map `IdempotencyOutcome::Conflict` to `KernelError::IdempotencyConflict`.

### 2.3 Single-Active Lease and Worker Health Types

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecord {
    pub lease_id: LeaseId,
    pub task_id: TaskId,
    pub worker_id: WorkerId,
    pub generation: Generation,
    pub fencing_token: u64,
    pub acquired_ns: i64,
    pub expires_ns: i64,
    pub heartbeat_ns: i64,
    pub released_ns: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerState {
    Idle,
    Active,
    Backoff,
    Quarantined,
    Evicted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerHealth {
    pub worker_id: WorkerId,
    pub role: String,
    pub state: WorkerState,
    pub crash_timestamps_ns: Vec<i64>, // sliding 60 s window
    pub backoff_step: u8,              // 0=200ms, 1=2s, 2=10s, 3=30s cap
    pub next_eligible_ns: i64,
    pub quarantine_reason: Option<String>,
}

pub trait TaskLeaseStore: Send + Sync {
    fn claim_lease(
        &self,
        task_id: TaskId,
        worker_id: WorkerId,
        ttl_ns: i64,
        now_ns: i64,
    ) -> Result<LeaseRecord, KernelError>;
    fn renew_lease(&self, lease_id: LeaseId, fencing_token: u64, ttl_ns: i64, now_ns: i64) -> Result<LeaseRecord, KernelError>;
    fn release_lease(&self, lease_id: LeaseId, fencing_token: u64, outcome: NodeState, now_ns: i64) -> Result<(), KernelError>;
    fn reclaim_expired(&self, now_ns: i64) -> Result<u64, KernelError>;
    fn record_worker_crash(&self, worker_id: WorkerId, reason: &str, now_ns: i64) -> Result<WorkerHealth, KernelError>;
    fn clear_quarantine(&self, worker_id: WorkerId, operator_actor: &str, now_ns: i64) -> Result<(), KernelError>;
}
```

### 2.4 Four-Database Storage and Transactional Outbox Traits

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditCategory {
    TaskLifecycle,
    LeaseEvent,
    CheckpointEvent,
    BreakerEvent,
    OracleReceipt,
    PolicyDecision,
    InboxEvent,
    WorkerHealth,
    OperatorOverride,
    ConfigDrift,
    Attestation,
    Tombstone,
    BlobTransfer,
    PluginEvent,
    OfflineTransfer,
    ProximityDtn,
    MeshEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditOutboxEntry {
    pub outbox_seq: OutboxSeq,
    pub event_id: Uuid,
    pub category: AuditCategory,
    pub actor: String,
    pub payload_jcs: String, // RFC 8785 canonical JSON
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub seq: u64,
    pub event_id: Uuid,
    pub category: AuditCategory,
    pub actor: String,
    pub payload_jcs: String,
    pub prev_row_hash: Sha256Digest,
    pub row_hash: Sha256Digest,
    pub created_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbBranchSnapshot {
    pub provider: String, // "sqlite" | "dolt" | "neon"
    pub branch_ref: String,
    pub base_digest: Sha256Digest,
    pub created_ns: i64,
}

pub trait AuditLedger: Send + Sync {
    fn append_idempotent(&self, entry: &AuditOutboxEntry) -> Result<AuditEvent, KernelError>;
    fn verify_chain(&self, from_seq: u64, to_seq: Option<u64>) -> Result<u64, KernelError>;
    fn head_hash(&self) -> Result<(u64, Sha256Digest), KernelError>;
}

pub trait OutboxRelay: Send + Sync {
    fn drain_batch(&self, limit: usize, now_ns: i64) -> Result<u64, KernelError>;
    fn pending_count(&self) -> Result<u64, KernelError>;
}

pub trait OracleBudgetStore: Send + Sync {
    fn reserve_probe(&self, campaign_id: CampaignId, suite_id: &str, now_ns: i64) -> Result<u64, KernelError>;
    fn record_receipt(&self, campaign_id: CampaignId, suite_id: &str, verdict_jcs: &str, now_ns: i64) -> Result<Uuid, KernelError>;
}

pub trait IndexCacheStamp: Send + Sync {
    fn verify_or_mark_rebuild(
        &self,
        expected_schema: u32,
        expected_vec_version: &str,
        expected_tokenizer: u32,
    ) -> Result<bool, KernelError>;
}

pub trait DbBranchProvider: Send + Sync {
    fn create_snapshot(&self, tag: &str) -> Result<DbBranchSnapshot, KernelError>;
    fn restore_snapshot(&self, snap: &DbBranchSnapshot) -> Result<(), KernelError>;
    fn delete_snapshot(&self, snap: &DbBranchSnapshot) -> Result<(), KernelError>;
    fn list_orphans(&self, active_refs: &[String]) -> Result<Vec<DbBranchSnapshot>, KernelError>;
}
```

### 2.5 Two-Phase `HolisticCheckpoint` Types and State Machine

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckpointPhase {
    Preparing,
    Committed,
    RollingBack,
    Reverted,
    Degraded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectClass {
    Reversible,
    NonReversible,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HolisticCheckpoint {
    pub checkpoint_id: CheckpointId,
    pub parent_checkpoint_id: Option<CheckpointId>,
    pub campaign_id: CampaignId,
    pub change_id: ChangeId,
    pub worktree_oid: Oid,
    pub session_log_offset: ByteOffset,
    pub sqlite_snapshot_id: String,
    pub db_branch: Option<DbBranchSnapshot>,
    pub effect_class: EffectClass,
    pub phase: CheckpointPhase,
    pub created_ns: i64,
    pub updated_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcReport {
    pub removed_db_branches: u64,
    pub removed_sqlite_snapshots: u64,
    pub removed_shadow_trees: u64,
    pub removed_cas_blobs: u64,
    pub marked_degraded: u64,
    pub skipped_active: u64,
}

pub trait CheckpointCoordinator: Send + Sync {
    fn begin_checkpoint(&self, draft: &HolisticCheckpoint, now_ns: i64) -> Result<HolisticCheckpoint, KernelError>;
    fn commit_checkpoint(&self, id: CheckpointId, now_ns: i64) -> Result<HolisticCheckpoint, KernelError>;
    fn revert_to_checkpoint(&self, id: CheckpointId, actor: &str, now_ns: i64) -> Result<HolisticCheckpoint, KernelError>;
    fn mark_degraded(&self, id: CheckpointId, reason: &str, now_ns: i64) -> Result<HolisticCheckpoint, KernelError>;
    fn run_orphan_gc(&self, now_ns: i64) -> Result<GcReport, KernelError>;
}
```

State transitions follow this strict Mermaid diagram:

```mermaid
flowchart LR
    Start["Begin Checkpoint"] --> Preparing["Preparing"]
    Preparing -->|"All 4 stores durable"| Committed["Committed"]
    Preparing -->|"Crash or step error"| RollingBack["RollingBack"]
    Committed -->|"Revert request"| RollingBack
    RollingBack -->|"Cleanup complete"| Reverted["Reverted"]
    RollingBack -->|"Partial error or NonReversible"| Degraded["Degraded"]
    Preparing -->|"Startup orphan GC"| Reverted
    Degraded -->|"Operator inspect and repair"| Reverted
```

Note: `Committed` records are the ONLY valid restore targets for `revert_to_checkpoint`. `srx-audit.db`, breaker states, and `srx-oracle.db` NEVER rewind during any state transition.

### 2.6 Five Non-Rewindable Circuit Breakers

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BreakerKind {
    AttemptCap,
    TaskUsdCap,
    CampaignUsdCap,
    SystemicFaultStreak,
    RollingCleanRate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BreakerStatus {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakerConfig {
    pub attempt_cap: u32,
    pub task_usd_cap: MicroUsd,
    pub campaign_usd_cap: MicroUsd,
    pub systemic_fault_streak: u32,
    pub rolling_clean_rate_min: f64,
    pub rolling_window_n: u32,
    pub rolling_min_samples: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakerState {
    pub scope_id: String, // task UUID, campaign UUID, or "global"
    pub kind: BreakerKind,
    pub status: BreakerStatus,
    pub current_value: f64,
    pub threshold_value: f64,
    pub sample_count: u32,
    pub trip_reason: Option<String>,
    pub updated_ns: i64,
}

pub trait BreakerLedger: Send + Sync {
    fn check_dispatch_allowed(&self, campaign_id: CampaignId, task_id: TaskId) -> Result<(), KernelError>;
    fn record_attempt(&self, task_id: TaskId, generation: Generation, now_ns: i64) -> Result<BreakerState, KernelError>;
    fn record_spend(&self, campaign_id: CampaignId, task_id: TaskId, cost: MicroUsd, now_ns: i64) -> Result<Vec<BreakerState>, KernelError>;
    fn record_fault(&self, campaign_id: CampaignId, is_rate_limit: bool, reason: &str, now_ns: i64) -> Result<BreakerState, KernelError>;
    fn clear_fault_streak(&self, campaign_id: CampaignId, now_ns: i64) -> Result<(), KernelError>;
    fn record_task_outcome(&self, campaign_id: CampaignId, clean: bool, now_ns: i64) -> Result<BreakerState, KernelError>;
    fn operator_reset(&self, scope_id: &str, kind: BreakerKind, actor: &str, reason: &str, now_ns: i64) -> Result<BreakerState, KernelError>;
}
```

### 2.7 Host-Wide Resource Lease Broker

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum ResourcePriority {
    Batch = 1,
    Foreground = 2,
    Interactive = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ResourceClass {
    CpuRssBytes,
    GpuVramBytes,
    CodecSlots,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PressureLevel {
    Nominal,
    Elevated,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRequest {
    pub holder_id: WorkerId,
    pub task_id: Option<TaskId>,
    pub priority: ResourcePriority,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub ttl_ns: i64,
    pub parent_grant_id: Option<Uuid>,
    pub enqueued_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceGrant {
    pub grant_id: Uuid,
    pub holder_id: WorkerId,
    pub effective_priority: ResourcePriority,
    pub cpu_rss_bytes: u64,
    pub gpu_vram_bytes: u64,
    pub codec_slots: u32,
    pub parent_grant_id: Option<Uuid>,
    pub expires_ns: i64,
    pub soft_unload_sent_ns: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotDecision {
    Granted(ResourceGrant),
    Denied,
    PreemptRequired { victims: Vec<ResourceGrant> },
}

pub trait ResourceLeaseBroker: Send + Sync {
    fn request_slot(&self, req: &ResourceRequest, now_ns: i64) -> Result<Option<ResourceGrant>, KernelError>;
    fn request_slot_or_preempt(
        &self,
        req: &ResourceRequest,
        origin: LeaseOrigin,
        now_ns: i64,
    ) -> Result<SlotDecision, KernelError>;
    fn release_slot(&self, grant_id: Uuid, now_ns: i64) -> Result<(), KernelError>;
    fn update_pressure(&self, level: PressureLevel, now_ns: i64) -> Result<Vec<WorkerId>, KernelError>;
    fn reclaim_expired_donations(&self, now_ns: i64) -> Result<u64, KernelError>;
    fn promote_aged_batch(&self, now_ns: i64) -> Result<u64, KernelError>;
}
```

### 2.8 Proactive Always-On Inbox (`KAIROS`-Class) and Policy Hook

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxSource {
    ScheduledBrief,
    Webhook,
    McpPush,
    VcsEvent,
    LocalTimer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InboxDisposition {
    Accepted,
    AwaitingApproval,
    Denied,
    Deduplicated,
    Expired,
}

// Canonical shared types imported from srx-proto (no duplicate inline definitions).
pub use srx_proto::{ApprovalReceipt, ConfigLayer, IncidentAlert};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InboxEvent {
    pub event_id: Uuid,
    pub idempotency_key: IdempotencyKey,
    pub source: InboxSource,
    pub sender_id: String,
    pub tainted_external: bool,
    pub payload_sha256: Sha256Digest,
    pub payload_ref: String, // content-addressed digest, never raw secret
    pub incident_alert: Option<IncidentAlert>,
    pub expires_ns: i64,
    pub received_ns: i64,
}

// PolicyEngine and canonical PolicyVerdict are defined once in `srx-policy` (see specs/sandbox.md).
pub use srx_policy::{PolicyEngine, PolicyVerdict};

pub trait ProactiveInbox: Send + Sync {
    fn ingest(&self, event: &InboxEvent, now_ns: i64) -> Result<InboxDisposition, KernelError>;
    fn approve(&self, event_id: Uuid, operator_actor: &str, now_ns: i64) -> Result<TaskId, KernelError>;
    fn expire_stale(&self, now_ns: i64) -> Result<u64, KernelError>;
}
```

### 2.9 Fail-Closed Sensible-Defaults Configuration Resolver

```rust
pub trait ConfigResolver: Send + Sync {
    fn resolve(
        &self,
        org_mdm_jcs: Option<&str>,
        cli_jcs: Option<&str>,
        trusted_repo_head_jcs: Option<&str>,
        user_global_jcs: Option<&str>,
        repo_trusted: bool,
    ) -> Result<SecurityAxes, KernelError>;
    fn explain_defaults(&self) -> Vec<(String, String, ConfigLayer)>;
}
```

### 2.10 Dynamic Per-Worktree Port Registry (`W-02`)

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortLease {
    pub lease_id: LeaseId,
    pub worktree_id: String,
    pub port: u16,
    pub env_var: String, // prefix "SRX_PORT_"
    pub allocated_ns: i64,
    pub released_ns: Option<i64>,
}

pub trait PortLeaseRegistry: Send + Sync {
    fn allocate_port(
        &self,
        worktree_id: &str,
        env_var: &str,
        now_ns: i64,
    ) -> Result<PortLease, KernelError>;
    fn release_port(&self, lease_id: LeaseId, now_ns: i64) -> Result<(), KernelError>;
    fn release_worktree(&self, worktree_id: &str, now_ns: i64) -> Result<u64, KernelError>;
    fn list_active(&self, worktree_id: &str) -> Result<Vec<PortLease>, KernelError>;
}
```

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 Four Single-Writer SQLite WAL Databases

Sharbh isolates mutable workflow state, append-only ledgers, rebuildable caches, and blind holdout budgets into four distinct SQLite files. Each file has exactly one writer process or task.

| Database | Default Location | Exclusive Writer | Mode | Mount Boundary | `synchronous` | Rewindable? | Recovery Strategy |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `srx-kernel.db` | `$XDG_DATA_HOME/srx/srx-kernel.db` | `srxd` kernel task | `0600` | Control plane | `FULL` | Yes (via `HolisticCheckpoint`) | Backup + transactional migration |
| `srx-audit.db` | `$XDG_DATA_HOME/srx/srx-audit.db` | `srxd` audit-writer task | `0600` | Control plane | `FULL` | **Never** | Append-only hash chain verify |
| `srx-index.db` | `$XDG_CACHE_HOME/srx/srx-index.db` | `srx-index` worker | `0600` | Worker cache | `NORMAL` | Yes (cache) | Drop and rebuild on stamp mismatch |
| `srx-oracle.db` | Isolated oracle data dir | `srx-oracle` process | `0600` | Separate mount NS | `FULL` | **Never** | Unreachable by `srx-agent` |

Every connection MUST set these SQLite pragmas at open time:

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA temp_store = MEMORY;
PRAGMA cache_size = -6144; -- Role-scaled: kernel 6 MiB, audit 2 MiB, index 4 MiB (16 MiB active), oracle 4 MiB
PRAGMA mmap_size = 0;
PRAGMA trusted_schema = OFF;
```

Set `mmap_size = 0` to eliminate `SIGBUS` crashes when external tools truncate files. Scale idle page caches by role: `srx-kernel.db` `6 MiB`, `srx-audit.db` `2 MiB`, `srx-index.db` `4 MiB` (`16 MiB` active), and `srx-oracle.db` `4 MiB`. Invoke `PRAGMA shrink_memory` on pressure so `srxd` stays under `50 MiB` RSS.

### 3.2 Normative SQL DDL

#### 3.2.1 `srx-kernel.db`

```sql
CREATE TABLE schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) STRICT;

CREATE TABLE dag_nodes (
    task_id BLOB PRIMARY KEY CHECK (length(task_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'Pending','Ready','Leased','Succeeded','Failed','Quarantined','Cancelled','Skipped'
    )),
    generation INTEGER NOT NULL CHECK (generation >= 1),
    attempt INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
    rework_of BLOB NULL REFERENCES dag_nodes(task_id),
    max_generations INTEGER NOT NULL CHECK (max_generations >= 1),
    max_attempts_per_generation INTEGER NOT NULL CHECK (max_attempts_per_generation >= 1),
    priority INTEGER NOT NULL CHECK (priority IN (1, 2, 3)),
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_dag_nodes_campaign_state ON dag_nodes (campaign_id, state, priority DESC, created_ns ASC);

CREATE TABLE dag_edges (
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    from_task BLOB NOT NULL REFERENCES dag_nodes(task_id),
    to_task BLOB NOT NULL REFERENCES dag_nodes(task_id),
    kind TEXT NOT NULL CHECK (kind IN ('DependsOn','BlocksMerge','ReworkOf','TriggeredBy')),
    created_ns INTEGER NOT NULL,
    PRIMARY KEY (from_task, to_task, kind),
    CHECK (from_task <> to_task)
) STRICT;

CREATE TABLE idempotency_keys (
    idempotency_key BLOB PRIMARY KEY CHECK (length(idempotency_key) = 16),
    request_sha256 BLOB NOT NULL CHECK (length(request_sha256) = 32),
    task_id BLOB NOT NULL REFERENCES dag_nodes(task_id),
    generation INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_idempotency_expires ON idempotency_keys (expires_ns);

-- Single-active lease exclusivity enforced directly by SQLite.
-- Unified ORCA Dispatch proof: (task_id, lease_id, fencing_token) settles worker_done.
CREATE TABLE task_leases (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    task_id BLOB NOT NULL REFERENCES dag_nodes(task_id),
    worker_id BLOB NOT NULL CHECK (length(worker_id) = 16),
    parent_dispatch_id BLOB NULL CHECK (parent_dispatch_id IS NULL OR length(parent_dispatch_id) = 16),
    nesting_depth INTEGER NOT NULL DEFAULT 0 CHECK (nesting_depth BETWEEN 0 AND 4),
    worker_lifecycle TEXT NOT NULL DEFAULT 'Active' CHECK (worker_lifecycle IN ('Active','EndedResumable','DestroyedConfirmed')),
    target_host_id TEXT NULL,
    generation INTEGER NOT NULL,
    fencing_token INTEGER NOT NULL UNIQUE,
    acquired_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL,
    heartbeat_ns INTEGER NOT NULL,
    released_ns INTEGER NULL
) STRICT;

CREATE UNIQUE INDEX uq_task_leases_active
    ON task_leases (task_id)
    WHERE released_ns IS NULL;

CREATE TABLE worker_health (
    worker_id BLOB PRIMARY KEY CHECK (length(worker_id) = 16),
    role TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('Idle','Active','Backoff','Quarantined','Evicted')),
    crash_timestamps_json TEXT NOT NULL,
    backoff_step INTEGER NOT NULL DEFAULT 0 CHECK (backoff_step BETWEEN 0 AND 3),
    next_eligible_ns INTEGER NOT NULL DEFAULT 0,
    quarantine_reason TEXT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE holistic_checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    parent_checkpoint_id BLOB NULL REFERENCES holistic_checkpoints(checkpoint_id),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    -- Canonical srx_proto::Oid.bytes (trailing bytes past algo.byte_len() MUST be zero).
    worktree_oid BLOB NOT NULL CHECK (length(worktree_oid) = 32),
    session_log_offset INTEGER NOT NULL CHECK (session_log_offset >= 0),
    sqlite_snapshot_id TEXT NOT NULL,
    db_branch_json TEXT NULL,
    effect_class TEXT NOT NULL CHECK (effect_class IN ('Reversible','NonReversible')),
    phase TEXT NOT NULL CHECK (phase IN ('Preparing','Committed','RollingBack','Reverted','Degraded')),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_checkpoints_phase ON holistic_checkpoints (phase, updated_ns);

CREATE TABLE audit_outbox (
    outbox_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    category TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_jcs TEXT NOT NULL,
    created_ns INTEGER NOT NULL,
    mirrored_ns INTEGER NULL
) STRICT;

CREATE INDEX idx_outbox_unmirrored ON audit_outbox (mirrored_ns, outbox_seq) WHERE mirrored_ns IS NULL;

CREATE TABLE inbox_events (
    event_id BLOB PRIMARY KEY CHECK (length(event_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    source TEXT NOT NULL CHECK (source IN ('ScheduledBrief','Webhook','McpPush','VcsEvent','LocalTimer')),
    sender_id TEXT NOT NULL,
    tainted_external INTEGER NOT NULL CHECK (tainted_external IN (0, 1)),
    payload_sha256 BLOB NOT NULL CHECK (length(payload_sha256) = 32),
    payload_ref TEXT NOT NULL,
    incident_alert_json TEXT NULL,
    disposition TEXT NOT NULL CHECK (disposition IN ('Accepted','AwaitingApproval','Denied','Deduplicated','Expired')),
    expires_ns INTEGER NOT NULL,
    received_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE resource_grants (
    grant_id BLOB PRIMARY KEY CHECK (length(grant_id) = 16),
    holder_id BLOB NOT NULL CHECK (length(holder_id) = 16),
    effective_priority INTEGER NOT NULL CHECK (effective_priority IN (1, 2, 3)),
    cpu_rss_bytes INTEGER NOT NULL CHECK (cpu_rss_bytes >= 0),
    gpu_vram_bytes INTEGER NOT NULL CHECK (gpu_vram_bytes >= 0),
    codec_slots INTEGER NOT NULL CHECK (codec_slots >= 0),
    parent_grant_id BLOB NULL REFERENCES resource_grants(grant_id),
    expires_ns INTEGER NOT NULL,
    soft_unload_sent_ns INTEGER NULL
) STRICT;

-- Mutable operational tables owned by srx-kernel.db (never placed in append-only srx-audit.db).
CREATE TABLE cache_ledger (
    target_id TEXT NOT NULL,
    cache_key TEXT NOT NULL,
    owner_marker TEXT NOT NULL CHECK (owner_marker = 'srx-compute-v1'),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    last_used_ns INTEGER NOT NULL,
    PRIMARY KEY (target_id, cache_key)
) STRICT;

CREATE TABLE cloud_leases (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    client_token TEXT NOT NULL UNIQUE,
    provider TEXT NOT NULL,
    instance_id TEXT NULL,
    region TEXT NOT NULL,
    spend_cap_micro_usd INTEGER NOT NULL CHECK (spend_cap_micro_usd >= 0),
    state TEXT NOT NULL CHECK (state IN ('provisioning','active','reaping','terminated')),
    reap_attempts INTEGER NOT NULL DEFAULT 0 CHECK (reap_attempts >= 0),
    started_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL
) STRICT;

-- Moved from srx-audit.db because occurrence_count updates in place.
CREATE TABLE rule_rejection_counts (
    signature_sha256 BLOB PRIMARY KEY CHECK (length(signature_sha256) = 32),
    rule_hint TEXT NOT NULL,
    occurrence_count INTEGER NOT NULL CHECK (occurrence_count >= 1),
    promoted_rule_id TEXT NULL,
    last_seen_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE rolling_clean_window (
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    task_id BLOB NOT NULL CHECK (length(task_id) = 16),
    clean INTEGER NOT NULL CHECK (clean IN (0, 1)),
    completed_ns INTEGER NOT NULL,
    PRIMARY KEY (campaign_id, task_id)
) STRICT;

-- Agent durable tables (canonical behavior in specs/agent.md; UTC *_ns timestamps).
CREATE TABLE sessions (
    session_id BLOB PRIMARY KEY CHECK (length(session_id) = 16),
    parent_session_id BLOB NULL CHECK (parent_session_id IS NULL OR length(parent_session_id) = 16),
    project_id BLOB NULL CHECK (project_id IS NULL OR length(project_id) = 16),
    repo_id TEXT NOT NULL,
    autonomy_mode TEXT NOT NULL,
    agent_mode TEXT NOT NULL DEFAULT 'Build' CHECK (agent_mode IN ('Build','Plan','General','Explore')),
    sandbox_tier TEXT NOT NULL,
    egress_tier TEXT NOT NULL,
    tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
    archived_ns INTEGER NULL,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE session_nodes (
    node_id BLOB PRIMARY KEY CHECK (length(node_id) = 16),
    session_id BLOB NOT NULL REFERENCES sessions(session_id),
    parent_node_id BLOB NULL REFERENCES session_nodes(node_id),
    turn_index INTEGER NOT NULL CHECK (turn_index >= 0),
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    tainted INTEGER NOT NULL DEFAULT 0 CHECK (tainted IN (0, 1)),
    payload_cas BLOB NOT NULL CHECK (length(payload_cas) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE file_turn_checkpoints (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    turn_index INTEGER NOT NULL CHECK (turn_index >= 0),
    file_path TEXT NOT NULL,
    pre_image_cas BLOB NOT NULL CHECK (length(pre_image_cas) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE cas_pins (
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    owner_kind TEXT NOT NULL,
    owner_id BLOB NOT NULL CHECK (length(owner_id) = 16),
    pinned_ns INTEGER NOT NULL,
    PRIMARY KEY (digest, owner_kind, owner_id)
) STRICT;

CREATE TABLE pre_compress_snapshots (
    snapshot_id BLOB PRIMARY KEY CHECK (length(snapshot_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    invariants_json TEXT NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE llm_accounts (
    account_id BLOB PRIMARY KEY CHECK (length(account_id) = 16),
    provider TEXT NOT NULL,
    handle_label TEXT NOT NULL,
    auth_kind TEXT NOT NULL,
    token_epoch INTEGER NOT NULL DEFAULT 0 CHECK (token_epoch >= 0),
    status TEXT NOT NULL CHECK (status IN ('healthy','cooldown','auth_expired','quarantined')),
    cooldown_until_ns INTEGER NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE llm_prefix_pins (
    prefix_hash BLOB PRIMARY KEY CHECK (length(prefix_hash) = 32),
    account_id BLOB NOT NULL REFERENCES llm_accounts(account_id),
    pinned_ns INTEGER NOT NULL,
    expires_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE tool_exec_journal (
    exec_id BLOB PRIMARY KEY CHECK (length(exec_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    tool_name TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('dispatched','completed','aborted','unknown')),
    cas_result BLOB NULL CHECK (cas_result IS NULL OR length(cas_result) = 32),
    updated_ns INTEGER NOT NULL
) STRICT;

-- Pure CQRS canonical tables (rebuilt into disposable srx-index.db).
CREATE TABLE imported_transcript_manifests (
    manifest_id BLOB PRIMARY KEY CHECK (length(manifest_id) = 16),
    source_tool TEXT NOT NULL,
    cas_digest BLOB NOT NULL CHECK (length(cas_digest) = 32),
    trust_rank INTEGER NOT NULL CHECK (trust_rank = 0),
    imported_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE memory_facts (
    fact_id BLOB PRIMARY KEY CHECK (length(fact_id) = 16),
    repo_id TEXT NOT NULL,
    fact_text TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    valid_from_ns INTEGER NOT NULL,
    valid_to_ns INTEGER NULL,
    retired INTEGER NOT NULL DEFAULT 0 CHECK (retired IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE debug_hypotheses (
    hypothesis_id BLOB PRIMARY KEY CHECK (length(hypothesis_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    statement TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('open','confirmed','refuted')),
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE worktree_ops (
    op_id BLOB PRIMARY KEY CHECK (length(op_id) = 16),
    worktree_path TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('staging','bootstrapping','committing','active','aborted')),
    updated_ns INTEGER NOT NULL
) STRICT;

-- Non-rewindable device pairing, revocation, and approval nonce tables (excluded from HolisticCheckpoint snapshots).
CREATE TABLE paired_devices (
    device_id BLOB PRIMARY KEY CHECK (length(device_id) = 16),
    node_id BLOB NOT NULL UNIQUE CHECK (length(node_id) = 32),
    bio_p256_spki BLOB NULL,
    surface_kind INTEGER NOT NULL,
    role INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
    revoked_ns INTEGER NULL,
    paired_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE pairing_nonces (
    nonce BLOB PRIMARY KEY CHECK (length(nonce) = 32),
    expires_ns INTEGER NOT NULL,
    consumed_ns INTEGER NULL
) STRICT;

CREATE TABLE approval_nonces (
    nonce BLOB PRIMARY KEY CHECK (length(nonce) = 32),
    request_id BLOB NOT NULL CHECK (length(request_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    expires_ns INTEGER NOT NULL,
    consumed_ns INTEGER NULL
) STRICT;

CREATE TABLE session_inbox (
    inbox_id INTEGER PRIMARY KEY,
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    mode TEXT NOT NULL CHECK (mode IN ('steer','queue')),
    payload_json TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    enqueued_ns INTEGER NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0 CHECK (consumed IN (0, 1))
) STRICT;

CREATE TABLE instruction_blob (
    sha256 BLOB PRIMARY KEY CHECK (length(sha256) = 32),
    byte_len INTEGER NOT NULL CHECK (byte_len >= 0),
    body_zstd BLOB NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE instruction_state (
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    slot_key TEXT NOT NULL,
    sha256 BLOB NOT NULL REFERENCES instruction_blob(sha256),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (session_id, slot_key)
) STRICT;

CREATE TABLE debug_probes (
    probe_id BLOB PRIMARY KEY CHECK (length(probe_id) = 16),
    session_id BLOB NOT NULL CHECK (length(session_id) = 16),
    file_id TEXT NOT NULL,
    line_no INTEGER NOT NULL CHECK (line_no >= 1),
    is_source_marker INTEGER NOT NULL CHECK (is_source_marker IN (0, 1)),
    marker_digest BLOB NULL CHECK (marker_digest IS NULL OR length(marker_digest) = 32),
    removed INTEGER NOT NULL DEFAULT 0 CHECK (removed IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

-- VCS and collaboration durable tables (canonical behavior in specs/collab.md; UTC *_ns timestamps).
-- Zero raw prompt text enters ai_blame_spans; raw prompts stay in the local encrypted vault.
CREATE TABLE ai_blame_spans (
    span_id BLOB PRIMARY KEY CHECK (length(span_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    oid_bytes BLOB NOT NULL CHECK (length(oid_bytes) = 32),
    file_path TEXT NOT NULL,
    line_start INTEGER NOT NULL CHECK (line_start >= 1),
    line_end INTEGER NOT NULL CHECK (line_end >= line_start),
    patch_hash BLOB NOT NULL CHECK (length(patch_hash) = 32),
    author_kind TEXT NOT NULL CHECK (author_kind IN ('Human','Agent','Mixed')),
    model_id TEXT NULL,
    session_id BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16),
    turn_seq INTEGER NULL CHECK (turn_seq IS NULL OR turn_seq >= 0),
    prompt_digest BLOB NULL CHECK (prompt_digest IS NULL OR length(prompt_digest) = 32),
    verification_tier TEXT NULL,
    recorded_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_ai_blame_file_oid ON ai_blame_spans (file_path, oid_algo, oid_bytes);
CREATE INDEX idx_ai_blame_change ON ai_blame_spans (change_id);

-- Unified ORCA-core orchestration, review, and local automation tables (user_version = 1).
CREATE TABLE orchestration_runs (
    run_id BLOB PRIMARY KEY CHECK (length(run_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    workspace_kind TEXT NOT NULL CHECK (workspace_kind IN ('GitWorktree','PlainFolder')),
    card_status TEXT NOT NULL DEFAULT 'todo' CHECK (card_status IN ('todo','in_progress','in_review','completed')),
    coordinator_session_id BLOB NOT NULL REFERENCES sessions(session_id),
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE run_mailbox (
    msg_id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id BLOB NOT NULL REFERENCES orchestration_runs(run_id),
    recipient_selector TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    envelope_bytes BLOB NOT NULL,
    delivered_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE decision_gates (
    gate_id BLOB PRIMARY KEY CHECK (length(gate_id) = 16),
    run_id BLOB NOT NULL REFERENCES orchestration_runs(run_id),
    task_id BLOB NOT NULL REFERENCES dag_nodes(task_id),
    prompt_text TEXT NOT NULL,
    resolution_json TEXT NULL,
    resolved_by TEXT NULL,
    resolved_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE diff_annotations (
    annotation_id BLOB PRIMARY KEY CHECK (length(annotation_id) = 16),
    file_path TEXT NOT NULL,
    base_oid BLOB NOT NULL CHECK (length(base_oid) = 32),
    line_start INTEGER NOT NULL CHECK (line_start >= 1),
    line_end INTEGER NOT NULL CHECK (line_end >= line_start),
    line_blake3_prefix BLOB NOT NULL CHECK (length(line_blake3_prefix) = 8),
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    body TEXT NOT NULL,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE local_automations (
    automation_id BLOB PRIMARY KEY CHECK (length(automation_id) = 16),
    repo_root TEXT NOT NULL,
    cron_expr TEXT NOT NULL,
    prompt_text TEXT NOT NULL,
    autonomy_mode INTEGER NOT NULL DEFAULT 1,
    egress_tier INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    last_run_ns INTEGER NULL,
    created_ns INTEGER NOT NULL
) STRICT;

-- Self-hosted bot trigger and trust-ranked memory tables (v0.2.0, user_version = 2).
CREATE TABLE bot_triggers (
    trigger_id BLOB PRIMARY KEY CHECK (length(trigger_id) = 16),
    bot_id TEXT NOT NULL,
    source_kind TEXT NOT NULL CHECK (source_kind IN ('webhook','schedule','slack','linear','github')),
    filter_expr TEXT NOT NULL,
    autonomy_mode INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE bot_memory_index (
    entry_id BLOB PRIMARY KEY CHECK (length(entry_id) = 16),
    bot_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    trust_rank INTEGER NOT NULL CHECK (trust_rank BETWEEN 0 AND 4),
    content_sha256 BLOB NOT NULL CHECK (length(content_sha256) = 32),
    updated_ns INTEGER NOT NULL
) STRICT;

-- Non-checkpointed v0.1.0 thread rail and shared pin-order tables (user_version = 1; excluded from HolisticCheckpoint rewind).
CREATE TABLE workspace_threads (
    thread_id BLOB PRIMARY KEY CHECK (length(thread_id) = 16),
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    worktree_path TEXT NOT NULL,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE thread_pins (
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    thread_id BLOB NOT NULL CHECK (length(thread_id) = 16),
    pin_rank TEXT NOT NULL,
    pinned_rev INTEGER NOT NULL CHECK (pinned_rev >= 0),
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, thread_id)
) STRICT;

CREATE TABLE ghost_commits (
    checkpoint_id BLOB PRIMARY KEY CHECK (length(checkpoint_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    tree_oid BLOB NOT NULL CHECK (length(tree_oid) = 32),
    shadow_ref TEXT NOT NULL,
    phase TEXT NOT NULL CHECK (phase IN ('Preparing','Committed','RollingBack','Reverted','Degraded')),
    updated_ns INTEGER NOT NULL,
    CHECK (oid_algo = 2 OR substr(tree_oid, 21, 12) = zeroblob(12))
) STRICT;

CREATE TABLE refinery_queue (
    queue_id INTEGER PRIMARY KEY AUTOINCREMENT,
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    oid_algo INTEGER NOT NULL CHECK (oid_algo IN (1, 2)),
    head_oid BLOB NOT NULL CHECK (length(head_oid) = 32),
    worktree_slug TEXT NOT NULL,
    target_branch TEXT NOT NULL,
    required_lanes TEXT NOT NULL DEFAULT '[]',
    batch_id INTEGER,
    bisect_depth INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('Queued','Batched','Rebasing','Verifying','Bisecting','ConflictWaiting','ReadyToLand','Landed','Rejected')),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    enqueued_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL,
    CHECK (oid_algo = 2 OR substr(head_oid, 21, 12) = zeroblob(12))
) STRICT;

CREATE TABLE taste_diff_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    decision TEXT NOT NULL,
    file_path TEXT NOT NULL,
    unified_hunk TEXT NOT NULL,
    decided_ns INTEGER NOT NULL
) STRICT;

-- Dynamic per-worktree port registry (W-02).
CREATE TABLE worktree_ports (
    lease_id BLOB PRIMARY KEY CHECK (length(lease_id) = 16),
    worktree_id TEXT NOT NULL,
    port INTEGER NOT NULL CHECK (port BETWEEN 1024 AND 65535),
    env_var TEXT NOT NULL,
    allocated_ns INTEGER NOT NULL,
    released_ns INTEGER NULL
) STRICT;

CREATE UNIQUE INDEX uq_worktree_ports_active
    ON worktree_ports (port)
    WHERE released_ns IS NULL;

CREATE UNIQUE INDEX uq_worktree_ports_worktree_env_active
    ON worktree_ports (worktree_id, env_var)
    WHERE released_ns IS NULL;

-- Offline SQLite sync-later queue (W-13).
CREATE TABLE sync_queue (
    queue_id BLOB PRIMARY KEY CHECK (length(queue_id) = 16),
    idempotency_key BLOB NOT NULL UNIQUE CHECK (length(idempotency_key) = 16),
    target_kind TEXT NOT NULL,
    payload_digest BLOB NOT NULL CHECK (length(payload_digest) = 32),
    conflict_policy TEXT NOT NULL CHECK (conflict_policy IN ('Ours','Theirs','BranchIsolate','PromptHuman')),
    state TEXT NOT NULL CHECK (state IN ('Pending','Synced','Conflict','Quarantined')),
    created_ns INTEGER NOT NULL,
    synced_ns INTEGER NULL
) STRICT;

CREATE INDEX idx_sync_queue_state ON sync_queue (state, created_ns);

-- Generalized atomic spend reservations covering LLM and remote compute legs.
CREATE TABLE spend_reservations (
    leg_id TEXT PRIMARY KEY,
    reservation_kind TEXT NOT NULL CHECK (reservation_kind IN ('llm','compute')),
    campaign_id BLOB NULL CHECK (campaign_id IS NULL OR length(campaign_id) = 16),
    task_id BLOB NULL CHECK (task_id IS NULL OR length(task_id) = 16),
    session_id BLOB NULL CHECK (session_id IS NULL OR length(session_id) = 16),
    request_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    reserved_micro_usd INTEGER NOT NULL CHECK (reserved_micro_usd >= 0),
    settled_micro_usd INTEGER NULL,
    settled_estimated INTEGER NOT NULL DEFAULT 0 CHECK (settled_estimated IN (0, 1)),
    state TEXT NOT NULL CHECK (state IN ('reserved', 'settled', 'released')),
    expires_ns INTEGER NOT NULL,
    created_ns INTEGER NOT NULL,
    updated_ns INTEGER NOT NULL
) STRICT;
```

#### 3.2.2 `srx-audit.db` (Append-Only Hash Chain)

```sql
CREATE TABLE audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    category TEXT NOT NULL,
    actor TEXT NOT NULL,
    payload_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_audit_no_update BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db audit_events is append-only');
END;

CREATE TRIGGER trg_audit_no_delete BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db audit_events is append-only');
END;

CREATE TABLE breaker_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    event_id BLOB NOT NULL UNIQUE CHECK (length(event_id) = 16),
    scope_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN (
        'AttemptCap','TaskUsdCap','CampaignUsdCap','SystemicFaultStreak','RollingCleanRate'
    )),
    status TEXT NOT NULL CHECK (status IN ('Closed','Open','HalfOpen')),
    current_value REAL NOT NULL,
    threshold_value REAL NOT NULL,
    sample_count INTEGER NOT NULL CHECK (sample_count >= 0),
    delta_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_breaker_no_update BEFORE UPDATE ON breaker_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db breaker_events is append-only');
END;

CREATE TRIGGER trg_breaker_no_delete BEFORE DELETE ON breaker_events
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db breaker_events is append-only');
END;

CREATE TABLE oracle_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    receipt_id BLOB NOT NULL UNIQUE CHECK (length(receipt_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    suite_id TEXT NOT NULL,
    verdict_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_oracle_receipt_no_update BEFORE UPDATE ON oracle_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db oracle_receipts is append-only');
END;

CREATE TRIGGER trg_oracle_receipt_no_delete BEFORE DELETE ON oracle_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db oracle_receipts is append-only');
END;

CREATE TABLE attestations (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    attestation_id BLOB NOT NULL UNIQUE CHECK (length(attestation_id) = 16),
    subject_digest BLOB NOT NULL CHECK (length(subject_digest) = 32),
    dsse_envelope_jcs TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_attest_no_update BEFORE UPDATE ON attestations
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db attestations is append-only');
END;

CREATE TRIGGER trg_attest_no_delete BEFORE DELETE ON attestations
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db attestations is append-only');
END;

CREATE TABLE tombstones (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    tombstone_id BLOB NOT NULL UNIQUE CHECK (length(tombstone_id) = 16),
    target_table TEXT NOT NULL,
    target_event_id BLOB NOT NULL CHECK (length(target_event_id) = 16),
    reason TEXT NOT NULL,
    actor TEXT NOT NULL,
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_tombstone_no_update BEFORE UPDATE ON tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db tombstones is append-only');
END;

CREATE TRIGGER trg_tombstone_no_delete BEFORE DELETE ON tombstones
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db tombstones is append-only');
END;

CREATE TABLE compute_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    receipt_id BLOB NOT NULL UNIQUE CHECK (length(receipt_id) = 16),
    idempotency_key BLOB NOT NULL CHECK (length(idempotency_key) = 16),
    leg_id TEXT NOT NULL DEFAULT 'primary',
    request_digest BLOB NOT NULL CHECK (length(request_digest) = 32),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    class TEXT NOT NULL,
    target_id TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    platform_os TEXT NOT NULL,
    platform_arch TEXT NOT NULL,
    input_digest BLOB NOT NULL CHECK (length(input_digest) = 32),
    output_digest BLOB NULL CHECK (output_digest IS NULL OR length(output_digest) = 32),
    exit_code INTEGER NULL,
    availability_hold INTEGER NOT NULL DEFAULT 0 CHECK (availability_hold IN (0, 1)),
    duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
    llm_ms INTEGER NOT NULL CHECK (llm_ms >= 0),
    remote_compute_ms INTEGER NOT NULL CHECK (remote_compute_ms >= 0),
    queue_ms INTEGER NOT NULL CHECK (queue_ms >= 0),
    human_wait_ms INTEGER NOT NULL CHECK (human_wait_ms >= 0),
    local_tool_ms INTEGER NOT NULL CHECK (local_tool_ms >= 0),
    cost_micro_usd INTEGER NOT NULL CHECK (cost_micro_usd >= 0),
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL,
    UNIQUE (idempotency_key, leg_id)
) STRICT;

CREATE TRIGGER trg_compute_receipt_no_update BEFORE UPDATE ON compute_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db compute_receipts is append-only');
END;

CREATE TRIGGER trg_compute_receipt_no_delete BEFORE DELETE ON compute_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db compute_receipts is append-only');
END;

CREATE INDEX idx_compute_receipts_change_id ON compute_receipts (change_id);

CREATE TABLE verify_receipts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    schema_ver INTEGER NOT NULL DEFAULT 1,
    envelope_id BLOB NOT NULL UNIQUE CHECK (length(envelope_id) = 16),
    change_id BLOB NOT NULL CHECK (length(change_id) = 16),
    lane TEXT NOT NULL,
    bucket TEXT NOT NULL,
    evidence_tier INTEGER NOT NULL,
    assurance_rank INTEGER NOT NULL,
    disposition INTEGER NOT NULL,
    status_tag TEXT NOT NULL,
    verdict TEXT NOT NULL,
    attribution TEXT NOT NULL,
    read_only_ok INTEGER NOT NULL CHECK (read_only_ok IN (0, 1)),
    pre_tree_sha384 BLOB NOT NULL CHECK (length(pre_tree_sha384) = 48),
    post_tree_sha384 BLOB NOT NULL CHECK (length(post_tree_sha384) = 48),
    ext_jcs TEXT NOT NULL DEFAULT '{}',
    prev_row_hash BLOB NOT NULL CHECK (length(prev_row_hash) = 32),
    row_hash BLOB NOT NULL CHECK (length(row_hash) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TRIGGER trg_verify_receipt_no_update BEFORE UPDATE ON verify_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db verify_receipts is append-only');
END;

CREATE TRIGGER trg_verify_receipt_no_delete BEFORE DELETE ON verify_receipts
BEGIN
    SELECT RAISE(ABORT, 'srx-audit.db verify_receipts is append-only');
END;

CREATE INDEX idx_verify_receipts_change_id ON verify_receipts (change_id);
```

Hash-chain computation rule (all seven append-only tables in `srx-audit.db`):

* Row 1 uses `prev_row_hash = [0u8; 32]`.
* Each row computes `row_hash = SHA-256(concat(prev_row_hash, JCS(row_without_row_hash)))` using RFC 8785 canonical JSON.
* Store all JSON payload fields in RFC 8785 canonical JSON form before hash computation.
* Corrections append a new row to `tombstones` that names the superseded `target_event_id`. Never delete or alter prior rows.
* Read current `BreakerState` from the highest `seq` row per `(scope_id, kind)` in `breaker_events`.

#### 3.2.3 `srx-index.db` (Reference Summary; Sole DDL Owner: `specs/agent.md`)

`srx-index` owns `srx-index.db` exclusively per [ADR-0003](../adr/0003-search.md). Canonical 7-table DDL (including `index_meta`: `index_schema_version`, `sqlite_vec_version`, `embedding_model`, `embedding_model_license`, `embedding_dim`, `merkle_root_sha256`, `rebuilt_ns`) lives in [agent.md](./agent.md) Section 3.1. `srx-store` provides only a stamp-check helper. If any version field differs from the active binary, drop and rebuild `srx-index.db`.

#### 3.2.4 `srx-oracle.db` (Reference Summary; Sole DDL Owner: `specs/pty.md`)

`srx-oracle.db` resides inside a separate OS mount namespace on Linux (`0600`, unreachable by `srx-agent`). The canonical 3-table DDL (`probe_budgets`, `probe_executions`, `detector_liveness`) is owned by [pty.md](./pty.md) Section 3.5. `srx-oracle` decrements probe budgets and commits a `reserved` row before probe execution so crashes never grant free retries.

#### 3.2.5 Enterprise Lease, Freeze, and FinOps `ext_jcs` Extensions (`SEAM-03`, `SEAM-04` — Implemented)

This subsection records the enterprise storage contracts from [design/enterprise.md](../design/enterprise.md). Both `SEAM-03` (`KERNEL_V8_USER_VERSION = 8` `org_policy_state` in `crates/srx-store/src/ddl.rs` and `crates/srx-store/src/kernel_db.rs`) and `SEAM-04` (`FinOpsExtV1`) are implemented. `srx-audit.db` remains frozen at `7` tables (`14` triggers).

* **`srx-audit.db` stays frozen:** Keep `srx-audit.db` at `7` append-only tables (`14` triggers). Do not add columns or tables for FinOps or enterprise leases.
* **`srx-kernel.db` rollback-anchor rule (`SEAM-03`, `SEAM-04`):** `spend_reservations` stays non-rewindable across `HolisticCheckpoint` reverts (`KERNEL_V8_USER_VERSION = 8` unchanged). `KernelStore` exposes `reserve_spend`, `settle_spend`, `release_spend`, `sum_task_spend_micro_usd`, `sum_target_spend_micro_usd`, and `expire_stale_spend_reservations` to back `srx-llm::SpendLeaseLedger` without deleting historical rows. `KERNEL_V8_USER_VERSION = 8` adds one non-rewindable `STRICT` table `org_policy_state` (keyed by `org_scope`, `BEFORE DELETE` abort trigger `trg_org_policy_state_no_delete`).

`org_policy_state` columns (`srx-kernel.db` `v8`, implemented in `crates/srx-store/src/ddl.rs`):

| Column | Type | Constraint | Purpose |
| :--- | :--- | :--- | :--- |
| `org_scope` | `TEXT` | `PRIMARY KEY` | Scoped organization identifier (`<= 128` bytes). |
| `signer_set_epoch` | `INTEGER` | `NOT NULL CHECK (>= 0)` | Monotonic signer-set epoch for `2-of-3` rotation. |
| `policy_epoch` | `INTEGER` | `NOT NULL CHECK (>= 0)` | Monotonic overlay and freeze epoch (`anti-rollback`). |
| `not_after_ns` | `INTEGER` | `NOT NULL` | Wall-clock UTC lease expiry anchor (`i64`). |
| `max_wall_ns` | `INTEGER` | `NOT NULL CHECK (>= 0)` | Monotonic elapsed-time lease ceiling so reboots never reset leases. |
| `elapsed_wall_ns` | `INTEGER` | `NOT NULL DEFAULT 0 CHECK (>= 0)` | Accumulated elapsed nanoseconds persisted on tick and shutdown. |
| `freeze_active` | `INTEGER` | `NOT NULL DEFAULT 0 CHECK (IN (0, 1))` | Sticky freeze flag cleared only by `2-of-3` `CMD_ORG_FREEZE_CLEAR`. |
| `freeze_epoch` | `INTEGER` | `NOT NULL DEFAULT 0 CHECK (>= 0)` | Epoch of the active sticky freeze frame. |
| `updated_ns` | `INTEGER` | `NOT NULL` | Last verified state update timestamp. |

Dual-anchor offline lease and capability-segmented grace defaults (`SEAM-03`):

* Expire an offline lease when **either** `wall_now_ns > not_after_ns` **or** `elapsed_wall_ns > max_wall_ns`.
* Detect backwards wall-clock jumps (`wall_now_ns < last_seen_wall_ns - skew_budget_ns`). On jump, tighten immediately to grace-expired mode and append an audit event.
* During offline grace after expiry, keep local read and edit operations active. Tighten cloud egress, `InjectSecret`, `InstallPlugin`, `CallMcp`, `CallA2a`, `ApproveRepoPlugin`, `FetchBlob`, `SeedBlob`, `DispatchMeshJob`, `OffloadInference`, `ServeInferenceShard`, and `ForcePush` to deny inside `DaemonRuntime::evaluate_and_audit`.
* Flush monotonic `elapsed_wall_ns` increments inside `DaemonRuntime::flush_org_elapsed_wall` on `CMD_SHUTDOWN` and daemon `Drop`.
* Keep `freeze_active = 1` sticky across daemon restarts, reboots, and `CMD_ORG_MDM_RELOAD` frames until a valid `2-of-3` `CMD_ORG_FREEZE_CLEAR` matches or exceeds `freeze_epoch`.

`compute_receipts.ext_jcs` `v1` FinOps namespace (`SEAM-04` — Implemented via `srx_kernel::FinOpsExtV1` and `srx_store::AuditStore`):

* Reuse the existing `compute_receipts.ext_jcs` column (`MAX_AUDIT_EXT_JCS_BYTES = 65_536` in `crates/srx-store/src/audit_db.rs:28`). Place FinOps metadata under JSON key `"srx_finops_v1"` so it coexists with `MeshHopTrailer`.
* Validate with `#[serde(deny_unknown_fields)]` and canonicalize with RFC 8785 JCS before `prev_row_hash` computation:
  * `schema_ver`: integer literal `1` (required).
  * `bucket`: `"llm"`, `"compute"`, or `"oracle"` (required).
  * `estimated`: boolean (required).
  * `cost_center`: optional string (`<= 64` bytes).
  * `pricing_rev`: optional 64-char lowercase `SHA-256` hex digest of `srx-pricing.yaml`.
  * `route_attestation_sha256`: optional 64-char lowercase `SHA-256` hex digest of `X-Srx-Route-Attestation`.
  * `spend_lease_id`: optional UUIDv7 hex string.
  * `traceparent`: optional W3C Trace Context string derived from `EXT_TAG_TRACE_CTX` (see [proto.md](./proto.md) §3.3.2).
  * `billing_tags`: optional sorted string map (max `8` entries, key `<= 32` bytes, value `<= 64` bytes).
* **Fail-closed overflow:** Reject any serialized `ext_jcs` payload above `65_536` bytes before SQLite insert. Never silently truncate `ext_jcs` or skip `row_hash` chaining.
* **Live `srx-llm serve` producer:** `srx-llm serve` accepts optional `--org-roots`, `--pricing-card` (`--min-pricing-epoch`), `--spend-lease`, and `--cost-center` flags and verifies them fail-closed before socket connect. Every emitted `ComputeReceiptDto` populates `"srx_finops_v1"` (`traceparent`, `route_attestation_sha256`, `pricing_rev`, `spend_lease_id`, `cost_center`) plus `"finops"` local offload counters for `srx audit roi`.
* **Daemon boundary:** Keep pricing tables and budget math out of `srxd` (`<50 MiB` idle RSS). Run FinOps logic inside `srx-llm` or `srx-control`.
* **Reserve before dispatch:** `srx-llm` writes one `spend_reservations` row before each provider call. It settles the row after output and releases it when the call returns no output. A free local call writes a zero-cost row. `LlmRouter::new` requires a `SpendReservationSink`. `srx-llm serve` and `srx-llm chat` write rows through `CMD_LLM_SPEND` (see [proto.md](./proto.md) Section 5.3). If the daemon cannot write the row, the call fails and `srx-llm` does not send the request. A row that no process closes stays `reserved` and counts as spend.

### 3.3 Transactional Outbox and Cross-DB Mirror

SQLite WAL `ATTACH` does NOT commit atomically across two separate database files. A crash between file syncs splits state. Sharbh solves this with a single-writer transactional outbox inside `srx-kernel.db`:

```mermaid
flowchart LR
    Mut["Kernel State Mutation"] --> Tx["One Transaction in srx-kernel.db"]
    Tx --> Domain["Update dag_nodes or task_leases"]
    Tx --> Outbox["Insert audit_outbox (mirrored_ns IS NULL)"]
    Outbox --> Relay["srxd Outbox Relay Task"]
    Relay --> Audit["Idempotent Insert into srx-audit.db (UNIQUE event_id)"]
    Audit --> Chain["Verify prev_row_hash and Commit"]
    Chain --> Ack["Update mirrored_ns in srx-kernel.db"]
    Ack -.->|"Crash replay on restart"| Relay
```

If `srxd` dies after the `srx-audit.db` commit and before the `mirrored_ns` update, the next startup replays that row. The `UNIQUE (event_id)` constraint in `srx-audit.db` deduplicates it without duplicate hash-chain entries.

### 3.4 Two-Phase `HolisticCheckpoint` Write Order and Orphan GC

`CheckpointCoordinator` writes stores in this mandatory order:

1. Insert `holistic_checkpoints` row with `phase = 'Preparing'`.
2. Create `DbBranchSnapshot` through `DbBranchProvider` (`sqlite`, `dolt`, or `neon`).
3. Create VCS shadow snapshot and record `worktree_oid` (`srx_proto::Oid`).
4. Record `session_log_offset` and write the SQLite memory snapshot inside `sqlite_snapshot_id`.
5. Update `phase = 'Committed'` and append a `CheckpointEvent` row to `audit_outbox`.

External side effects carry `EffectClass::NonReversible`. Mark `git push`, chat sends, `OpenClaw` messages, and cloud triggers as `NonReversible`. A revert logs a warning and refuses silent rollback of `NonReversible` effects.

On `srxd` startup, `run_orphan_gc` runs before any worker claims a lease:

1. Select `Preparing` rows (incomplete captures with zero committed owner) separately from `RollingBack` rows (interrupted reverts with a target `Committed` snapshot).
2. Delete unreferenced DB branches via `DbBranchProvider::delete_snapshot` and remove unreferenced `sqlite_snapshot_id` snapshots.
3. Delete unreferenced shadow-Git trees and unreferenced `CasStore` blobs with no `Committed` owner.
4. Transition cleaned `Preparing` and `RollingBack` rows to `Reverted`, or mark partial failures `Degraded`.
5. Emit one `GcReport` row into `audit_outbox`.

### 3.5 Five Circuit Breakers and Worker Quarantine

All five circuit breakers persist monotonically inside `srx-audit.db`. Daemon restarts and `HolisticCheckpoint` reverts NEVER reset tripped breakers.

| Breaker (`BreakerKind`) | Frozen Default | Scope | Evaluation Rule | Excludes |
| :--- | :--- | :--- | :--- | :--- |
| `AttemptCap` | `3` attempts | `(task_id, generation)` | Trip when `attempt >= 3` without clean pass. | Operator-approved new generation |
| `TaskUsdCap` | `5_000_000` (`$5.00`) | `task_id` | Trip when cumulative spend reaches or exceeds `$5.00`. | None |
| `CampaignUsdCap` | `50_000_000` (`$50.00`) | `campaign_id` | Trip when cumulative spend reaches or exceeds `$50.00`. | None |
| `SystemicFaultStreak` | `3` consecutive faults | `campaign_id` | Trip on 3 back-to-back systemic faults; reset streak on clean pass. | HTTP `429` and transient rate limits |
| `RollingCleanRate` | `< 0.65` | `campaign_id` | Window `N = 20` completed tasks, `min_samples = 8`; trip when `clean / total < 0.65`. | Cancelled tasks |

Only an authenticated `admin.sock` operator call executes `operator_reset`. That call appends a new `OperatorOverride` row and keeps the prior `Open` row intact.

Worker crash backoff and quarantine rules:

* Track crash timestamps inside a `60 s` time window per `WorkerId`.
* Apply exponential restart backoff: `200 ms`, `2 s`, `10 s`, then `30 s` cap.
* Set `WorkerState::Quarantined` when crash count reaches `5` inside `60 s`.
* Block new lease claims for quarantined workers until an operator runs `clear_quarantine`.

#### Swarm Lifecycle and `UserGlobal` Config Reconciliation (`design/swarm.md`)

* **Table counts and revert safety:** `srx-kernel.db` holds `91` tables at `KERNEL_SCHEMA_VERSION = 20` (`KERNEL_V20_USER_VERSION`; versions `1..=16` in [ADR-0041](../adr/0041-schema.md); `V20` in [ADR-0044](../adr/0044-multica.md)). Version `1` holds `46` of them. Keep `srx-audit.db` frozen at `7` tables (`14` triggers). `spend_reservations` lives in `srx-kernel.db` and survives checkpoint reverts.
* **`DagNode.generation` vs `attempt`:** Map `/loop` iterations onto `DagNode.generation` (`max_generations = 10..50`) and inner retries onto `attempt` (`AttemptCap = 3` per `(TaskId, Generation)`). Record only terminal `/loop` outcomes in `rolling_clean_window`. Create a synthetic `NodeKind::Plan` `dag_nodes` row for standalone `/hyperplan` runs.
* **`cas_pins` lifecycle:** Unpin `hyperplan_run` payloads on batch settle or discard, and sweep stale pins after `7 d` inside `run_orphan_gc`.
* **`UserGlobal` config validation (`K-INV-13`):** Validate `[aliases]`, `[presets.<name>]`, and `[roles]` inside `crates/srx-kernel/src/config.rs` with `#[serde(deny_unknown_fields)]`. Reject repo-scoped definitions in `.srx/config.toml` with `ConfigWeakenDenied`. Expand aliases before `Cedar`, forbid `--autonomy`, `--sandbox`, `--egress`, and `--tier3-override` flags inside alias values, and obey `OrgMdm` tighten-only locks.

### 3.6 Host-Wide Resource Lease Broker Protocol

The broker controls four dimensions across all local workers: CPU RSS bytes, GPU VRAM (or unified memory), codec slots, and priority (`Interactive > Foreground > Batch`).

```mermaid
flowchart TD
    Req["ResourceRequest (priority, RSS, VRAM, codec, TTL)"] --> Check["Check Host Pressure (Linux PSI / macOS memorystatus)"]
    Check -->|"Nominal"| Fit{"Fits Budget?"}
    Fit -->|"Yes"| Grant["Issue ResourceGrant + TTL"]
    Fit -->|"No"| Age["Queue + Batch Aging Timer"]
    Check -->|"Elevated or Critical"| Evict["Evict Lowest Rank: 1 index/LSP, 2 voice/collab, 3 llm, 4 verify, 5 wasm"]
    Evict --> Soft["Send 5 s Soft Unload Ack (GPU Workers)"]
    Soft --> Force["Force Kill on Timeout"]
    Age -->|"Wait 30 s or more"| Promote["Promote Batch +1 Level (Cap: Foreground)"]
    Promote --> Fit
```

* **Linux pressure input:** Read `/proc/pressure/memory` (`some avg10 >= 10.0` is `Elevated`; `full avg10 >= 5.0` or `some avg10 >= 25.0` is `Critical`).
* **macOS pressure input:** Subscribe to `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` (`WARNING` is `Elevated`; `CRITICAL` is `Critical`) and `memorystatus` levels.
* **Batch aging rule:** Promote a queued `Batch` request to `Foreground` after `30 s` of queue wait. Never promote `Batch` above `Foreground`, so `Interactive` latency stays protected.
* **Nested slot donation:** When `srx-agent` spawns `srx-llm` or `srx-verify`, set `parent_grant_id` to donate parent quota. Attach a finite `ttl_ns` (default `60 s`) so a crashed child releases the slot back to its parent.
* **Soft unload and `GrantState`:** Use `GrantState::{Active, Revoking, Released}` (`500 ms` `Critical`, `5 s` `Nominal`). A worker exit due to `WorkerExitReason::BrokerEvicted` records zero crash strikes.
* **Topology accounting:** Track `Unified` (Apple Silicon / AMD APU) vs `Discrete` VRAM pools separately.
* **Eviction order:** Evict in order: (0) `Dormant`/idle third-party plugins (`ADR-0015`), (1) idle `srx-index` and LSP, (2) idle `srx-voice` and `srx-collab`, (3) idle `srx-llm`, (4) `srx-verify`, (5) `srx-wasm`. `srxd` is never evicted.
* **Dual-priority `srx-audit.db` writer:** Group-commit low-risk allow rows every `10 ms` or `64` rows for `>10,000` rows/s sustained. Flush forbids, mutations, receipts, and revocations (`AuditCategory::PluginEvent`) with immediate `FULL` sync.
* **Non-rewindable control-plane tables:** `HolisticCheckpoint` SQLite snapshots exclude `audit_outbox`, `workspace_threads`, `thread_pins`, `sync_queue`, `paired_devices`, `pairing_nonces`, `approval_nonces`, `project_groups`, `multi_repo_projects`, `workspace_env_refs`, `activity_events`, `plan_exec_links`, `plugin_revocations`, and `plugin_taps` (`ADR-0015`). After restore, reconcile `plugins_installed` and `plugin_repo_approvals` against restored `HEAD` `.srx/plugins.lock` (demoting mismatches to `Dormant`), and ensure `run_orphan_gc` protects every digest referenced by `plugins_installed` directly.
* **Encrypted collaboration store (`srx-collab.db`):** Owned exclusively by `srx-collab` (`v0.4.0`) to persist OS-keyring-encrypted MLS ratchet trees, consumed watermarks, and `mailbox_pending`.

### 3.7 Proactive Always-On Inbox (`KAIROS`-Class)

`srxd` runs an embedded, low-memory inbox queue with zero extra daemon processes.

* Default external policy: deny all external `Webhook` and `McpPush` events unless a `Cedar` rule explicitly permits the sender.
* Read `@advice("require_approval")` from `PolicyEngine` via `diagnostics.reason()` so approval advice dominates bare `permit`.
* Mark every external payload with `tainted_external = 1`. Tainted inbox events cannot promote tasks that widen egress without explicit human approval.
* Bound the queue to `1024` queued events and `24 h` default TTL. Drop expired events with an `AuditCategory::InboxEvent` row.
* Deduplicate retries by `idempotency_key` before policy evaluation.
* Map webhook `IncidentAlert` payloads (`W-11`) to `TrustRank::UntrustedExternal` and set `tainted_external = 1`.
* Store `alert_source`, `trace_id`, `span_id`, `error_digest`, and `release_sha` on each `IncidentAlert`.
* Allow `IncidentAlert` events to create `Cedar`-gated draft fix tasks only; never auto-merge changes.

### 3.8 Fail-Closed Sensible-Defaults Configuration Resolver

Precedence order from highest to lowest: `Cli` (`3`), `TrustedRepoHead` (`2`), `UserGlobal` (`1`), `BuiltIn` (`0`). Security, sandbox, egress, and budget keys obey tighten-only monotonicity against `UserGlobal`. Repository config loads strictly from committed Git `HEAD`.

| Setting Group | Built-In Sensible Default | Allowed in `.srx/config.toml`? | Rule |
| :--- | :--- | :--- | :--- |
| `autonomy` | `PairXp` | Tighten only | Cannot escalate toward `DarkFactory` |
| `sandbox` | `Tier2OsSandbox` | Tighten only | Cannot weaken to `Tier3WorktreeOnly` |
| `egress` | `AirgapLocal` | Tighten only | Cannot widen to `LanVpnMesh` or `InternetRelay` |
| `tier3_override` | `None` | **Forbidden** | Reject with `ConfigWeakenDenied`; requires signed `SessionTierOverride` |
| `llm.base_url`, `mcp.endpoints` | Empty / user-global only | **Forbidden** | Reject with `ConfigWeakenDenied` |
| `breakers.*` | Frozen table in Section 3.5 | Tighten only | Cannot raise caps or lower `rolling_clean_rate_min` |
| `telemetry.otlp.enabled` | `false` | **Forbidden** | Reject with `ConfigWeakenDenied` |
| `hooks.fail_closed` | `true` | **Forbidden** | Reject with `ConfigWeakenDenied` |
| `config_version` | `1` | **Forbidden** | Future config tables warn and stay inactive |
| `style.*`, `editor.*`, `ste.glossary`, `relay.*` | Standard CUA, `.srx/ste-glossary.toml`, `srx-relay.toml` | Yes | Style and user-global relay keys only |

Untrusted repositories ignore `.srx/config.toml` security keys. A repository becomes `TrustedRepoHead` only after explicit operator approval or a verified signature digest bound to the repo path and committed Git `HEAD`.

`srx config show --defaults` prints each resolved key, its effective value, its selected `ConfigLayer`, and a `tightened` flag.

### 3.9 Daemon Socket Split and IPC Reference

`srxd` binds three named Unix domain sockets (`client.sock`, `worker.sock`, and `admin.sock`, each mode `0600`) inside a `0700` runtime directory (`state_dir/worker.sock` serves `SocketPlane::Worker`). `srx-verify` stays on anonymous `socketpair` FDs only (inherited handles on Windows).

* Inference and supervision commands use `rpc_kind` `0x0310..=0x0328`: `CMD_LEASE_REQUEST` (`0x0310`), `CMD_LEASE_RELEASE` (`0x0311`), `CMD_LEASE_STATUS` (`0x0312`), `CMD_PRESSURE_UPDATE` (`0x0313`), `CMD_LLM_POOL_SYNC` (`0x0314`), `CMD_AUDIT_ENVELOPE` (`0x0315`), `CMD_BUILD_STATE` (`0x0316`), `CMD_LLM_INFER` (`0x0317`), `CMD_LLM_STATUS` (`0x0318`), `CMD_LLM_ROUTE_EXPLAIN` (`0x0319`), `CMD_LLM_MODEL_IMPORT` (`0x031A`), `CMD_LLM_RESET_QUARANTINE` (`0x031B`), `CMD_LLM_ROLLBACK` (`0x031C`), `CMD_LLM_DOCTOR_LOCAL` (`0x031D`), `CMD_LLM_REGISTER` (`0x031E`), `CMD_WORKER_INFER` (`0x031F`), `CMD_WORKER_CANCEL` (`0x0320`), `CMD_WORKER_LEASE_REVOKE` (`0x0321`), `CMD_WORKER_HEADROOM` (`0x0322`), `CMD_WORKER_LOAD` (`0x0323`), `CMD_SUP_SPAWN_LLAMA` (`0x0324`), `CMD_SUP_STOP_WORKER` (`0x0325`), `CMD_SUP_VERIFY_PORT` (`0x0326`), `CMD_SUP_SPAWN_LOCAL` (`0x0327`), and `CMD_LLM_CANCEL` (`0x0328`).

* Authenticate every connection with OS peer credentials (`SO_PEERCRED` on Linux; `LOCAL_PEERCRED`, `LOCAL_PEERPID`, `LOCAL_PEERTOKEN` on macOS).
* Require ephemeral capability tokens delivered through inherited `socketpair` FDs only for `client.sock` and the `worker` plane. Store zero tokens on disk or in environment variables.
* Pass payloads larger than `64 KiB` via `memfd_create` (`F_SEAL_SHRINK | F_SEAL_GROW`) or `shm_open` plus immediate `shm_unlink` over `SCM_RIGHTS`.
* Maintain `N-1` `proto_minor` skew. Reject `N-2` or `proto_major` mismatches with a clear drain-or-restart error.
* Store the daemon-to-shim (`srx-pty`) reconnect secret in the OS keyring, separate from ephemeral client and worker tokens.
* Full frame wire encoding belongs to [proto.md](./proto.md).

### 3.10 Schema Migration and Startup Sequence

On startup, `srxd` executes these steps in order:

1. Acquire an exclusive advisory lock (`flock`) on `srxd.lock`. Then each SQLite store acquires its own `<db_path>.lock` (`O_NOFOLLOW | O_NONBLOCK`, mode `0600`, `File::try_lock()`). Never unlink `<db_path>.lock` on drop.
2. Pre-create or enforce mode `0600` on `<db_path>`, `-wal`, and `-shm` before `Connection::open` with `Section 3.1` pragmas.
3. Run `VACUUM INTO` backup copies before any schema change.
4. Check `PRAGMA user_version`. Partition `srx-kernel.db` monotonically up to `KERNEL_SCHEMA_VERSION` (`KERNEL_V19_USER_VERSION`, `19`). [ADR-0041](../adr/0041-schema.md) records versions `1..=16`. A new database runs all DDL in one transaction, so release labels do not gate tables. Version `1` (`v0.1.0`) holds `46` active tables (`refinery_queue`, `rule_rejection_counts`, `imported_transcript_manifests`, `memory_facts`, `project_groups`, `multi_repo_projects`, `workspace_env_refs`, `activity_events`, `plan_exec_links`). Version `2` (`v0.2.0`) adds `6` tables (`taste_diff_events`, `bot_triggers`, `bot_memory_index`, `file_edit_intents`, `unified_loop_runs`, `local_usage_events`). Version `3` (`v0.3.0`) adds `1` table (`sync_queue`). Version `4` (`v0.4.0`) adds `4` tables (`cache_ledger`, `cloud_leases`, `debug_hypotheses`, `debug_probes`, plus `srx-collab.db`). Version `5` (`ADR-0015`, `FF-168`) adds `5` `STRICT` plugin tables (`plugins_installed`, `plugin_repo_approvals`, `plugin_revocations` with `target_kind CHECK (target_kind IN ('PluginId','BundleDigest','SignerKeyPin'))`, ephemeral `plugin_health`, `plugin_taps`). Version `6` (`KERNEL_V6_USER_VERSION = 6`, [ADR-0017](../adr/0017-airgap.md), `FF-197`) adds `2` non-rewindable `STRICT` tables (`consumed_receipts` with `BEFORE UPDATE`/`BEFORE DELETE` `ABORT` triggers, and `quarantine_imports` with length and range `CHECK` constraints). Version `7` (`KERNEL_V7_USER_VERSION = 7`, [design/mesh.md](../design/mesh.md), `FF-209`) adds `resource_grants.lease_origin` (`INTEGER NOT NULL DEFAULT 0 CHECK (lease_origin IN (0, 1, 2))`) and `1` `STRICT` table (`mesh_peer_trust` with `ON DELETE RESTRICT` foreign key to `paired_devices`). Version `8` (`KERNEL_V8_USER_VERSION = 8`, `SEAM-03`) adds `1` non-rewindable `STRICT` table (`org_policy_state` with `BEFORE DELETE` `ABORT` trigger `trg_org_policy_state_no_delete`). Versions `9` to `16` bring the total from `66` to `85` tables. Version `17` (`KERNEL_V17_USER_VERSION = 17`, `RFC-B`) adds `contract_batches` and `contract_batch_repos` and swaps `review_unit_proofs` to add `'NarrowPrecondition'` (`87` tables). Version `18` (`KERNEL_V18_USER_VERSION = 18`) adds `best_effort_acknowledgments` (`88` tables). Version `19` (`KERNEL_V19_USER_VERSION = 19`, `RFC-C1`) adds `incident_reproducers` (`89` tables). Version `20` (`KERNEL_V20_USER_VERSION = 20`, [ADR-0044](../adr/0044-multica.md)) adds `wakeup_rules` and `wakeup_windows` plus additive columns on `plan_exec_links`, `local_automations`, and `worktree_ports`, reaching `91` tables. Apply one transaction per bump and refuse `user_version > BINARY_MAX`. Restore backups on any error and fail closed.
5. Verify the `srx-audit.db` hash chain tail incrementally (`verify_chain` from the last persisted checkpoint cursor). Run a full genesis-to-tip scan inside `srx doctor`. On mismatch, halt dispatch and emit an `admin.sock` alert.
6. Run `run_orphan_gc` for `Preparing` and `RollingBack` checkpoints.
7. Reclaim expired `task_leases`, orphaned `worktree_ports`, and donated `resource_grants`.
8. Drain unmirrored `audit_outbox` rows into `srx-audit.db`.
9. Bind `client.sock`, `worker.sock`, and `admin.sock` (mode `0600`), keep `srx-verify` on anonymous `socketpair`, and start the event loop.

### 3.11 Port Lease Registry (`W-02`) and Offline Sync Queue (`W-13`)

`PortLeaseRegistry` allocates deterministic non-colliding ports in `1024..=65535` for `SRX_PORT_*` environment variables. Partial unique index `uq_worktree_ports_active` allows at most one active lease per port. `srxd` releases active port leases on worktree removal, worker crash, or startup reclaim.

`sync_queue` persists deferred remote mutations inside `srx-kernel.db` while offline. On reconnect, `srxd` replays `Pending` rows in `(created_ns, queue_id)` order. Replay deduplicates each row by `idempotency_key` and verifies `payload_digest`. Each row moves to `Synced`, `Conflict`, or `Quarantined` per `conflict_policy`. `srxd` never drops conflicted or quarantined rows without operator action.

---

## 4. Security, Privacy, and Failure Invariants

### 4.1 Normative Invariants

* **`K-INV-01` (Single-active lease):** At most one row in `task_leases` exists per `task_id` with `released_ns IS NULL`. Enforced by SQLite partial unique index `uq_task_leases_active`.
* **`K-INV-02` (Transactional idempotency):** Every `submit_task` with a stored `idempotency_key` and identical `request_sha256` returns `Replayed`. Any payload hash mismatch returns `IdempotencyConflict` with zero side effects.
* **`K-INV-03` (Append-only ledger immutability):** `UPDATE` and `DELETE` fail with `ABORT` on all seven `srx-audit.db` tables. `prev_row_hash` links every row continuously from the zero genesis digest.
* **`K-INV-04` (Non-rewindable governance):** `HolisticCheckpoint` reverts never rewind `srx-audit.db`, `breaker_events`, `oracle_receipts`, `attestations`, `compute_receipts`, `verify_receipts`, `consumed_receipts`, `quarantine_imports`, or `srx-oracle.db`.
* **`K-INV-05` (Committed-only restore):** `revert_to_checkpoint` rejects any checkpoint whose `phase` is not `Committed`.
* **`K-INV-06` (Outbox crash completeness):** Every committed state mutation in `srx-kernel.db` produces an `audit_outbox` row in the same SQLite transaction. Relay retries deduplicate via `UNIQUE (event_id)`.
* **`K-INV-07` (Pre-execution oracle decrement):** `srx-oracle.db` commits a decremented `remaining` count and `Reserved` ledger row before any probe executes.
* **`K-INV-08` (Oracle isolation):** `srx-oracle.db` sits outside `srx-agent`'s mount namespace and permissions. `srx-agent` never reads holdout probe counts or assertion internals.
* **`K-INV-09` (Breaker persistence):** Tripped breakers stay `Open` across daemon crashes, restarts, and checkpoint reverts until an authenticated `admin.sock` `operator_reset` appends an override row.
* **`K-INV-10` (Quarantine containment):** A worker with `5` crashes inside `60 s` enters `Quarantined` and claims zero leases until `clear_quarantine`.
* **`K-INV-11` (Same-UID defense-in-depth):** `srxd` sets `PR_SET_DUMPABLE=0` (Linux), documents Yama `ptrace_scope`, and uses macOS Hardened Runtime. Unsandboxed `SandboxTier 3` processes inherit zero sockets or capability tokens. On hosts without same-UID `ptrace` isolation, `srxd` logs residual `SandboxTier 3` compromise risk to `srx-audit.db`.
* **`K-INV-12` (Zero secrets in storage):** Neither SQLite databases, `audit_outbox`, `inbox_events`, nor JSONL logs store bearer API keys or raw credentials.
* **Proximity configuration and rollups ([ADR-0018](../adr/0018-proximity.md)):** `ProximityConfig` (`[collab.proximity]`) defaults to `posture = Disabled`, `default_ttl_secs = 14_400`, `max_ttl_secs = 86_400`, `max_payload_bytes = 262_144`, and `confirm_large_threshold_bytes = 65_536`. Untrusted or lower layers cannot widen caps or enable proximity. `AuditCategory::ProximityDtn` appends aggregated counter rollups only while keeping `srx-audit.db` frozen at `user_version = 1` (`7` tables, `14` triggers).
* **Compute mesh configuration, decoupled preemption, and audit ([design/mesh.md](../design/mesh.md)):** `MeshConfig` (`[mesh]`) defaults to `enabled = false`, `donor_profile = DonorProfile::Off`, `private_scope = MeshPrivateScope::LocalOnly`, `relay_transfer_cap_mib = 16`, `relay_daily_cap_mib = 256`, `probe_timeout_ms = 250`, `max_mesh_retries = 2`, and `cooldown_secs = 60`. Lower layers cannot enable mesh, widen `private_scope`, or raise caps. `KernelStore::request_slot_or_preempt` returns `SlotDecision::PreemptRequired { victims }` without OS signals inside `srx-store`. `srxd` sends `SIGKILL` to each victim `pid`, reaps it within `500 ms`, marks the grant released, and keeps a `60 s` cooldown in RAM. `AuditCategory::MeshEvent` records redacted events while `srx-audit.db` stays frozen at `user_version = 1` (`7` tables, `14` triggers).
* **`K-INV-13` (Fail-closed config):** `.srx/config.toml` cannot weaken sandbox tiers, widen egress, inject LLM or MCP URLs, disable hooks, raise breaker caps, or enable telemetry.
* **`K-INV-14` (Taint non-amplification):** Tainted external `InboxEvent` payloads cannot escalate `EgressTier` or bypass `Cedar` `@advice("require_approval")` gates.
* **`K-INV-15` (Compile-time isolation):** Zero Kubernetes, LLM, UI, or `openssl-sys` crates exist in the `cargo tree` graphs of `srxd`, `srx-kernel`, or `srx-store`.
* **`K-INV-16` (Lossy telemetry backpressure):** Telemetry emission never blocks kernel transactions or fills heap memory. Dropped spans increment `dropped_spans_total` and keep `srxd` under `50 MB` RSS.
* **`K-INV-17` (Authoritative approval receipt, `U-08`):** Once `srxd` verifies an operator Ed25519 `ApprovalReceipt`, backend classifiers MUST NOT override or re-block that exact `(request_id, action_digest)` before `expires_ns`. Expired, tampered, or mismatched receipts fail closed.
* **`K-INV-18` (Orphan MCP and worktree hygiene, `V-KRN-REAP-01`):** Place every `stdio` `srx-mcp` child inside its session cgroup v2 leaf, PGID, or Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`). On `SIGKILL` or `srxd` restart, reap orphans within `2 s` and release stale `worktree_ports`. Verify PID `start_time_ns` before signaling. `srx clean` (`v0.2.0`) offers trash-first removal of abandoned unleased staging dirs.
* **Additive `v0.2.0` tables (`user_version = 2`):** Reserve TTL-leased advisory `file_edit_intents` for `v0.2.0` (zero pessimistic locks, zero shared mutable agent memory). Reserve read-only `SafeOutput` automation staging (`gh-aw` pattern), keeping the version `1` DDL frozen.

### 4.2 Failure Mode Matrix

| Failure Mode | Detection Signal | Fail-Closed Action | Operator Recovery |
| :--- | :--- | :--- | :--- |
| `srx-audit.db` hash-chain break | Startup `verify_chain` mismatch | Halt task dispatch; keep `admin.sock` read-only | Inspect broken `seq`, verify backup, append signed incident record |
| `srx-kernel.db` migration error | Non-zero DDL error inside transaction | Roll back transaction, restore `VACUUM INTO` backup, exit non-zero | Fix migration bug or run `srx doctor` |
| `srx-index.db` version mismatch | `index_meta` stamp mismatch | Drop and rebuild `srx-index.db` in background | Automatic; zero durable data loss |
| Orphaned `Preparing` checkpoint | Startup `idx_checkpoints_phase` scan | Clean DB branch and shadow tree; mark `Reverted` or `Degraded` | Inspect `Degraded` rows via `srx checkpoint list` |
| Lease holder crash | `expires_ns < now_ns` sweep | Release expired lease, increment attempt, reschedule | Automatic up to `AttemptCap` breaker |
| Donated resource slot leak | Child TTL expiry check | Reclaim slot to parent grant | Automatic via `reclaim_expired_donations` |
| `srxd` `SIGKILL` mid-outbox | Unmirrored `audit_outbox` rows on restart | Replay queued rows idempotently into `srx-audit.db` | Automatic |
| Worker crash loop | `5` crashes within `60 s` | Move worker to `Quarantined`; refuse leases | `srx worker clear-quarantine <id>` |
| Untrusted repo weaken attempt | `ConfigResolver` lattice check | Reject key with `ConfigWeakenDenied`; audit `ConfigDrift` | Run `srx config show --defaults` |
| Host memory `Critical` pressure | Linux PSI / macOS `memorystatus` | Evict rank 1–4 idle workers; `5 s` soft GPU unload | Automatic; `srx diag top` reports state |

---

### Task commit and recovery

P0 requirements for [task admission](../plan/tasks/t-ade-continuity.md).

* `srxd` must authenticate the principal before any lookup. Scope a request key to that principal and command.
* For a known key and identical payload, return the recorded result after an access check. Reject a changed payload.
* For a new request, compare the expected task revision inside the transaction. On mismatch, return the current revision without mutation.
* `srx-kernel` must distinguish task, revision, attempt, turn, effect and worker generation. A new goal creates a revision.
* `srx-store` must commit the revision, request result and dispatch intent together. Use an outbox for other stores.
* Before dispatch, check the lease generation and [grant](./agent.md#effect-authority). Persist the invocation identity before any external effect.
* Accept one result per invocation. Retain stale worker evidence for diagnosis only. Reject stale transitions.
* After restart, reconcile outstanding intents with the recipient. Block automatic retry if an effect might have occurred.
* Keep an unknown outcome visible until evidence resolves it. A human can authorize a distinct attempt after review.

For [P2](../plan/tasks/t-ade-parallel.md), intersect child scopes with parent grants. Reserve budget before launch. Return only unused capacity.
For [P4](../plan/tasks/t-ade-schedules.md), persist one occurrence per schedule and due instant before dispatch.
Record owner, host, target, time zone, overlap rule, cost limit and policy revision.
Recheck grants at run time. Skip missed runs by default. Retain prior results after disablement.


## 5. Verification and Fault-Injection Matrix

Every normative invariant maps to deterministic tests. Each detector obeys `two-halves` liveness: it passes a clean control fixture and catches a planted positive fault before it judges real runs.

| Target / Invariant | VerifyLane | Tool / Harness | Fault Injected or Test Case | Pass Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `K-INV-15` (dep wall) | `Lane0` | `cargo tree` + `cargo-deny` | Run `--no-default-features` and `--all-features` on all 3 crates | Zero forbidden crates and zero non-allowlisted licenses |
| RSS and start budget | `Lane0` | `ADEMark` / test harness | Cold-start `srxd` in empty `HOME` with zero config | Idle RSS `<50 MB`, start `<150 ms`, zero errors |
| `K-INV-01` (single lease) | `Lane1` | `turmoil` + SQLite | 32 concurrent workers race `claim_lease` on one `task_id` | Exactly 1 succeeds; 31 return `LeaseHeld` |
| `K-INV-02` (idempotency) | `Lane1` | `proptest` | Replay same key; mutate 1 byte of payload | Match returns `Replayed`; mismatch returns `IdempotencyConflict` |
| `K-INV-03` (immutability) | `Lane0` | `cargo test` | Run raw `UPDATE` and `DELETE` on all 7 `srx-audit.db` tables; flip 1 hash byte | All triggers raise `ABORT`; `verify_chain` detects flipped byte |
| `K-INV-04` (non-rewind) | `Lane1` | Integration test | Trip breaker, record oracle receipt, revert to prior `Committed` checkpoint | Code/kernel rewind; audit, breaker, and oracle rows stay intact |
| `K-INV-05` (checkpoint FSM) | `Lane1` | `turmoil` crash matrix | Inject `SIGKILL` after each write step 1–4 in Section 3.4 | `revert_to_checkpoint` rejects `Preparing`; orphan GC cleans all leftovers |
| `K-INV-06` (outbox relay) | `Lane1` | `turmoil` / `tear` DST | Inject `SIGKILL` between `srx-audit.db` commit and `mirrored_ns` update | Restart replays row once; zero duplicate `audit_events` rows |
| `K-INV-07` / `K-INV-08` | `Lane1` | Sandbox integration | Crash probe mid-run; open `srx-oracle.db` from `srx-agent` namespace | Budget decremented permanently; `srx-agent` gets `EACCES` or `ENOENT` |
| `K-INV-09` (5 breakers) | `Lane0` | Unit + restart tests | Hit each cap; send HTTP `429` streak; test `N=20` window boundary (`12/20` vs `13/20`) | HTTP `429` excluded; `12/20` trips (`0.60 < 0.65`); `13/20` stays closed; restart stays `Open` |
| `K-INV-10` (quarantine) | `Lane0` | Virtual-clock tests | Inject 4 crashes in `60 s`, then 5th crash at `59 s` vs `61 s` | `59 s` quarantines; `61 s` stays active in backoff |
| Broker priority & aging | `Lane1` | Virtual-clock sim | Flood `Batch` requests for `35 s` under `Elevated` and `Critical` pressure | `Batch` promotes to `Foreground` after `30 s`; `Interactive` stays unblocked; GPU gets `5 s` soft unload |
| `K-INV-11` (same-UID) | `Lane1` | OS security test | Spawn `SandboxTier 3` child; inspect inherited FDs and environment | Zero socket FDs and zero capability tokens inherited |
| `K-INV-12` (zero secrets) | `Lane0` | Secret-canary scan | Inject canary bearer token via mock provider; inspect DBs and logs | Zero canary matches in all 4 DBs and JSONL output |
| `K-INV-13` (fail-closed) | `Lane0` | Config test suite | Supply untrusted `.srx/config.toml` setting `Tier3WorktreeOnly`, custom URL, higher cap | All unsafe keys fail with `ConfigWeakenDenied` and log `ConfigDrift` |
| `K-INV-14` (inbox gate) | `Lane1` | `Cedar` + `cedar-policy-symcc` | Send tainted webhook against bare `permit` plus `@advice("require_approval")` | Disposition equals `AwaitingApproval`; egress escalation blocked |
| `K-INV-16` (telemetry) | `Lane1` | Load test | Flood 1M span events while disk sink stalls | `dropped_spans_total` increments; `srxd` RSS stays `<50 MB` |
| `K-INV-17` (`U-08` receipt) | `Lane0` | Ed25519 + policy test | Verify signed `ApprovalReceipt`; re-run classifier before and after `expires_ns` | Unchanged before `expires_ns`; tampered or expired receipt fails closed |
| `K-INV-19` (`airgap_ledger`, `ADR-0017`) | `Lane0` | `srx-store` integration test | Run `UPDATE`/`DELETE` on `consumed_receipts`; insert duplicate `receipt_id`; check `srx-audit.db` `user_version = 1` and `v5 -> v6` migration | `ABORT` triggers block mutation; duplicates fail closed; `srx-audit.db` stays frozen at `7` tables / `14` triggers with `AuditCategory::OfflineTransfer` rows |
| `K-INV-20` (`proximity_audit`, `ADR-0018`) | `Lane0` | `srx-store` + config test | Test `ProximityConfig` tighten-only rules and `CarrierRelay` refusal; append aggregated `AuditCategory::ProximityDtn` rollup | `CarrierRelay` and widening layers fail closed; `srx-audit.db` stays frozen at `user_version = 1` (`7` tables / `14` triggers) |
| `K-INV-21` (`mesh_broker_v7`, `FF-209`) | `Lane0` | `srx-store` + `srxd` test | Migrate `v6 -> v7`, test `mesh_peer_trust` FK restrict, trigger `SlotDecision::PreemptRequired`, test tighten-only `MeshConfig`, and verify `AuditCategory::MeshEvent` | `srx-kernel.db` reaches `65` tables (`v7`); `srx-store` sends zero OS signals; `srxd` reaps victims in `<= 500 ms`; `srx-audit.db` stays frozen at `user_version = 1` |
| `K-INV-22` (`db_custody_lock`) | `Lane0` | `srx-store` + `srxd` test | Open one DB in parent and attempt second write open in child process; inspect sidecar modes before and after open | `<db_path>.lock` blocks second writer with `WouldBlock`; counter increments; sidecars stay mode `0600`; lock file stays on disk on drop |
| `W-02` (port leases) | `Lane0` | Unit + restart test | Race 16 allocations; remove worktree and simulate crash | Zero port collisions; `SRX_PORT_*` set; leases release on crash or removal |
| `W-11` (incident alert) | `Lane1` | `Cedar` + inbox test | Send OTLP/Sentry webhook `IncidentAlert` against auto-merge request | Maps to `TrustRank::UntrustedExternal`; creates gated draft task; never auto-merges |
| `W-13` (sync queue) | `Lane1` | Reconnect replay test | Queue offline mutations; duplicate `idempotency_key`; inject digest conflict | Deterministic replay order; deduplicates retries; applies `conflict_policy` without silent loss |
| `adebench` memory recall | `Lane2` | External `adebench` | Run 55-point recall, update, temporal order, and abstention suite | Deterministic score regression gate passes in CI |

### 5.1 `/egm-draft` Exit Gate

`specs/kernel.md` passes `/egm-draft` when cold Goldfish reviewers verify these four conditions:

1. Every crate boundary, SQL column, partial index, trigger, and trait signature matches `design/sharbh.md` and `adr/`.
2. All 18 invariants (`K-INV-01` through `K-INV-18`) have deterministic pass criteria and `two-halves` liveness fixtures.
3. Zero forbidden licenses, forbidden dependencies, or copied third-party code patterns appear.
4. All prose passes ASD-STE100 Issue 9 checks (`srx-lint` once built) with zero broken links.

---

## 6. Feature-Freeze Parity Additions (`srx-sys`, `user_version = 1` DDL, MDM, `ProviderRelay`, and `PlanEngine`)

These additions complete the `v0.1.0` kernel contracts mapped in [features/freeze.md](../features/freeze.md) and [features/plan.md](../features/plan.md). A new `srx-kernel.db` holds `91` tables at `user_version = 20` (versions `1..=16` in [ADR-0041](../adr/0041-schema.md); `V17` to `V20` in `KERNEL_V17_DDL` to `KERNEL_V20_DDL`). `srx-audit.db` holds `7` frozen tables.

### 6.1 Additional `STRICT` Tables (`user_version = 1`)

```sql
CREATE TABLE project_groups (
    group_id BLOB PRIMARY KEY CHECK (length(group_id) = 16),
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE multi_repo_projects (
    project_id BLOB PRIMARY KEY CHECK (length(project_id) = 16),
    group_id BLOB NULL CHECK (group_id IS NULL OR length(group_id) = 16)
        REFERENCES project_groups(group_id) ON DELETE SET NULL,
    root_path TEXT NOT NULL,
    repo_rel_paths_json TEXT NOT NULL,
    icon_digest BLOB NULL CHECK (icon_digest IS NULL OR length(icon_digest) = 32),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE TABLE workspace_env_refs (
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    env_name TEXT NOT NULL,
    secret_backend TEXT NOT NULL CHECK (secret_backend IN ('keychain','dpapi','oo7')),
    secret_ref TEXT NOT NULL,     -- Reference only; zero plaintext secret values
    updated_ns INTEGER NOT NULL,
    PRIMARY KEY (workspace_id, env_name)
) STRICT;

CREATE TABLE activity_events (
    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    workspace_id BLOB NULL CHECK (workspace_id IS NULL OR length(workspace_id) = 16),
    origin_node_id BLOB NOT NULL CHECK (length(origin_node_id) = 32),
    causal_seq INTEGER NOT NULL CHECK (causal_seq >= 0),
    kind TEXT NOT NULL,
    summary_text TEXT NOT NULL,   -- Secret-redacted summary
    read_state INTEGER NOT NULL DEFAULT 0 CHECK (read_state IN (0, 1)),
    cleared_state INTEGER NOT NULL DEFAULT 0 CHECK (cleared_state IN (0, 1)),
    created_ns INTEGER NOT NULL
) STRICT;

CREATE INDEX idx_activity_workspace_seq ON activity_events (workspace_id, event_seq);

CREATE TABLE plan_exec_links (
    plan_item_id BLOB NOT NULL CHECK (length(plan_item_id) = 16),
    workspace_id BLOB NOT NULL CHECK (length(workspace_id) = 16),
    campaign_id BLOB NOT NULL CHECK (length(campaign_id) = 16),
    task_id BLOB NOT NULL CHECK (length(task_id) = 16) REFERENCES dag_nodes(task_id),
    run_id BLOB NOT NULL CHECK (length(run_id) = 16) REFERENCES orchestration_runs(run_id),
    frontmatter_sha256 BLOB NOT NULL CHECK (length(frontmatter_sha256) = 32),
    content_blake3 BLOB NOT NULL CHECK (length(content_blake3) = 32),
    link_state TEXT NOT NULL CHECK (link_state IN ('Active','Settled','Reverted')),
    linked_ns INTEGER NOT NULL,
    PRIMARY KEY (plan_item_id, task_id)
) STRICT;

CREATE INDEX idx_plan_exec_links_task ON plan_exec_links (task_id);
CREATE INDEX idx_plan_exec_links_run ON plan_exec_links (run_id);
CREATE UNIQUE INDEX uq_plan_exec_active ON plan_exec_links (plan_item_id) WHERE link_state = 'Active';
```

### 6.2 `srx-sys` API, `MdmPolicyLoader`, `ProviderRelay`, and `PlanEngine`

```rust
use async_trait::async_trait;
use bytes::Bytes;
use srx_proto::{Oid, SeqId, SessionId};
use tokio::sync::mpsc;

/// Opaque validated directory root handle for confined filesystem access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedDir(String);

pub trait OsClock: Send + Sync { fn now_ns(&self) -> i64; }
pub trait OsFs: Send + Sync {
    fn read_capped_under(&self, root: &ConfinedDir, rel_path: &str, max_bytes: u64) -> Result<Vec<u8>, SysError>;
    fn write_atomic_under(&self, root: &ConfinedDir, rel_path: &str, bytes: &[u8]) -> Result<(), SysError>;
}
pub trait OsEnv: Send + Sync { fn get(&self, key: &str) -> Option<String>; }
pub trait FileLock: Send + Sync { fn try_lock_exclusive(&self, path: &str) -> Result<bool, SysError>; }
pub trait CowClone: Send + Sync { fn clone_tree(&self, src: &str, dst: &str) -> Result<(), SysError>; }
pub trait PortScanner: Send + Sync { fn list_loopback_ports(&self) -> Result<Vec<u16>, SysError>; }
pub trait TarArchive: Send + Sync { fn write_deterministic(&self, root: &str, dst: &str) -> Result<(), SysError>; }
pub trait EventCoalescer: Send + Sync { fn push_path(&mut self, rel_path: String, now_ns: i64) -> Vec<String>; }

#[derive(Debug, thiserror::Error)]
pub enum SysError {
    #[error("path escaped allowed root: {0}")]
    PathTraversal(String),
    #[error("filesystem error: {0}")]
    Io(String),
    #[error("platform capability unavailable: {0}")]
    Unsupported(String),
}

/// Loads OS root-owned MDM policy (`ConfigLayer::OrgMdm = 4`).
/// Enforces POSIX `uid == 0` and mode `0o022` checks, plus Windows
/// `SYSTEM`/`Administrators` owner SID and non-admin write-ACE DACL verification
/// (`crates/srx-proto-sys/src/mdm_acl.rs`, `crates/srx-kernel/src/mdm.rs`).
pub trait MdmPolicyLoader: Send + Sync {
    fn load_org_policy(&self) -> Result<Option<String>, KernelError>;
}

/// Hosts child agent transports inside srxd so UI restarts keep runs active.
#[async_trait]
pub trait ProviderRelay: Send + Sync {
    async fn attach_client(
        &self,
        session_id: SessionId,
        client_id: &str,
        from_seq_id: SeqId,
    ) -> Result<(u64, mpsc::Receiver<Bytes>), KernelError>;
    async fn detach_client(&self, session_id: SessionId, subscriber_id: u64) -> Result<(), KernelError>;
    fn active_subscriber_count(&self, session_id: SessionId) -> usize;
}

/// Pure in-memory Git-native project management engine (zero PathBuf, zero HTTP, zero YAML).
pub trait PlanEngine: Send + Sync {
    /// Parses the top `<!-- srx:plan:meta -->` fenced `toml` block capped at 8 KiB.
    fn parse_meta_slice(&self, expected_key: &str, bytes: &[u8]) -> Result<srx_proto::PlanItemSummary, KernelError>;
    /// Runs Tarjan SCC cycle detection, flags cyclic edges, and keeps all valid nodes.
    fn validate_graph(
        &self,
        items: &[srx_proto::PlanItemSummary],
        edges: &[srx_proto::PlanEdge],
    ) -> Vec<srx_proto::PlanDiagnostic>;
    /// Emits deterministic guarded `<!-- srx:plan:start:* -->` blocks (`<= 40` nodes, `<= 32 KiB`).
    fn render_readme_blocks(
        &self,
        items: &[srx_proto::PlanItemSummary],
        edges: &[srx_proto::PlanEdge],
    ) -> Result<String, KernelError>;
    /// Applies one `PlanOp` after `expected_blake3` match and preserves `[ext]`, body bytes, and line endings.
    /// Dependency ops (`AddDep`, `RemoveDep`) go through `apply_dep_op_with_keys`, which resolves the blocker id to its plan key.
    fn apply_plan_op(
        &self,
        raw_doc: &[u8],
        expected_blake3: srx_proto::ContentDigest,
        op: &srx_proto::PlanOp,
    ) -> Result<Vec<u8>, KernelError>;
}
```

* **Desktop feature gate:** `srx-sys` gates GUI shell APIs (`tray`, `notifications`, `power`, `clipboard`) behind a default-off `desktop` Cargo feature. `srxd` compiles with zero GUI or HTTP crates.
* **Native config format:** `.srx/config.toml` and `.worktreeinclude` are the sole native config files in `srx-kernel`. No YAML parser enters `srx-kernel`.
* **Root-confined `OsFs` and lock path:** On Linux, resolve paths with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`. On POSIX, walk components with `openat(..., O_NOFOLLOW | O_DIRECTORY | O_NONBLOCK)` and require `fstat` `S_ISREG`. On Windows, use `FILE_FLAG_OPEN_REPARSE_POINT`, `GetFinalPathNameByHandleW` prefix checks, and `\\?\` paths. Stage atomic writes with `O_CREAT | O_EXCL | O_NOFOLLOW` temp files under `.git/srx-tmp/` outside `plan/`. Share an advisory `FileLock` at `$XDG_RUNTIME_DIR/srx/<profile_hash>/<repo_hash>.plan.lock` between CLI and `srxd`.
* **`PlanEngine` parse and dispatch pin:** Scan raw bytes for line-1 `<!-- srx:plan:meta -->`, line-2 ```` ```toml ````, and closing ```` ``` ```` before UTF-8 decode. Reject `filename_stem != key` and Windows reserved device keys (`con`, `prn`, `aux`, `nul`, `com1`–`com9`, `lpt1`–`lpt9`). Map lowercase TOML strings through an internal DTO. Bound `[ext]` to depth `<= 4`, `<= 32` keys, and `<= 2 KiB`; apply recursive `K-INV-13` checks and drop `[ext]` from `srxd` RAM after parse. Cap `title <= 256 B`, `labels <= 16 x 48 B`, and `depends_on <= 64`. On `DispatchPlanTask`, read `<= 256 KiB` once, pin those bytes in CAS, bind `DeclassificationReceipt.source_digest` to `content_blake3`, and emit `PlanOverlayMismatch` on frontmatter or body drift.
* **Profile namespacing (`FF-013`):** Namespace sockets, Named Pipes, `srxd.lock`, `<db_path>.lock`, and OS-keyring entries by an 8-hex `profile_hash` (keep Unix `sun_path <= 104 B`).
* **Unified rollback (`FF-004`):** Delete duplicate shadow-Git traits. Reuse `FileTurnCheckpoint` (per-turn undo) and `CheckpointCoordinator::revert_to_checkpoint` backed by `VcsWriter::write_ghost_commit` with an `expected_tree_oid: Oid` guard so rollback never overwrites uncommitted user edits silently.
* **Zero plaintext secrets (`K-INV-12`):** `workspace_env_refs` holds backend reference names only (`keychain`, `dpapi`, `oo7`). Resolution occurs strictly inside `srx-proxy --broker` for `ConfigLayer::UserGlobal` dev tools, never for agent panes.
* **Federated dispatch slot (`FF-122`):** Reserve nullable `target_host_id TEXT NULL` on `task_leases` in `user_version = 1` for `v0.4.0` cross-host dispatch.
* **Existing inbox and cut note:** `session_inbox` (`steer` or `queue`) stays active in `user_version = 1`. `instruction_blob` Zstd sync stays cut for `v0.1.0` per `specs/agent.md` Section 5.1.

### 6.3 Feature-Freeze Verification Additions

| Target ID | Crate | Fault / Test Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `KRN-FF-01` | `srx-store` | Insert plaintext canary into `workspace_env_refs` validator | Rejects non-reference values before SQLite write. |
| `KRN-FF-02` | `srx-kernel` | Supply malformed MDM policy file | Fails closed to strict deny and logs `ConfigDrift`. |
| `KRN-FF-03` | `srx-kernel`, `srx-vcs` | Call `revert_to_checkpoint` after user modifies tracked file | Refuses overwrite on `expected_tree_oid: Oid` mismatch. |
| `KRN-FF-04` | `srxd` | Disconnect and reconnect UI client mid-turn | `ProviderRelay` keeps the session active and replays from `from_seq_id`. |
| `KRN-FF-05` | `srx-sys` | Scan loopback ports and run `TarArchive` extract on `../escape` | Blocks traversal; binds loopback only without LAN grant. |
| `KRN-FF-06` | `srx-sys`, `srxd` | Launch two concurrent profile roots with traversal name | Isolates sockets, locks, and keyring slots; rejects traversal. |
| `KRN-FF-07` | `srx-store` | Store artifacts past workspace quota | Evicts oldest unpinned BLAKE3 entries cleanly. |
| `KRN-FF-08` | `srx-store` | Attempt `HolisticCheckpoint` revert with new `activity_events` and concurrent `plan_exec_links` | All five Section 6.1 non-rewindable tables stay excluded from snapshot overwrite; only the reverted campaign's active `plan_exec_links` rows transition to `Reverted`. |
| `KRN-FF-09` | `srx-sys`, `srx-kernel` | Feed `5,000` plan files, parent-dir symlink (`plan/tasks -> ~/.ssh`), FIFO, `con` key, `9 KiB` header, and `A -> B -> A` cycle | Rejects symlink, FIFO, and reserved key; caps header at `8 KiB`; quarantines cycle; keeps `srxd` RAM `< 2 MB`. |
| `KRN-FF-10` | `srx-kernel`, `srx-vcs` | Merge two parallel branches; drift frontmatter or body while lease stays active; supply stale `expected_blake3` | `Refinery` outputs byte-identical `plan/README.md`; emits `PlanOverlayMismatch` on frontmatter or body drift; rejects stale write. |
| `KRN-FF-11` | `srx-kernel`, `srx-store`, `srxd` | Hold `UiEffects` `Batch (1)` lease past `30 s`; stream `CMD_UI_PRESSURE_PUSH`; inject repo `[surface]`/`[ui]` keys | `UiEffects` stays `Batch (1)` with `single_gpu_cap = 0`; `client.sock` delivers `0x032A` push frames; repo `[surface]`/`[ui]` keys fail with `ConfigWeakenDenied`. |

### 6.4 Sharbh Identity Store, Audit, and Cedar Rules ([ADR-0025](../adr/0025-identity.md), [ADR-0027](../adr/0027-vaults.md), [ADR-0031](../adr/0031-federation.md))

* **Audit category:** Appends `AuditCategory::IdentityEvent` to `srx-kernel`, `audit_db.rs`, and `kernel_db.rs`. Keeps `srx-audit.db` frozen at `user_version = 1` (`7` tables, `14` triggers).
* **Schema evolution (`srx-identity.db`):** `IDENTITY_V1_DDL` (`user_version = 1`, `0600` mode, `O_NOFOLLOW`) creates `identity_root`, `id_log_entries`, `vault_epochs`, and `vault_dek_wraps` with `ABORT` triggers on `id_log_entries`. `IDENTITY_V2_DDL` (`user_version = 2`) adds `vault_purge_tombstones` with `trg_purge_tombstones_no_update` and `trg_purge_tombstones_no_delete`, plus `RecoveryKeySet` rotation persistence. `IDENTITY_V3_DDL` (`user_version = 3`) adds `federated_bindings` with `trg_federated_bindings_no_delete` for revoke-only bindings.
* **Profile isolation:** `validate_profile_slug` accepts lowercase ASCII slugs only (`[a-z0-9][a-z0-9_-]{0,31}`). `resolve_profile_state_dir` maps profiles to `<state_dir>/profiles/<slug>` and rejects traversal and symlinks with `ProfileIsolationViolation`.
* **Cedar and redaction:** `srx.cedarschema` adds `entity SyncVault` and actions `SyncVaultRead`, `SyncVaultWrite`, `BindIdentity`, and `BindFederation`. `inv-6` permits `TvKiosk` `SyncVaultRead` on `AppearanceWallboard` only. `inv-16a`–`inv-16d` block Vault `1` TV access, TV writes, `AirgapLocal` sync, and untrusted `BindIdentity` calls. `inv-16e` requires an `ApprovalReceipt` for `SecurityPolicy` writes. `inv-16f` requires attestation for `Secrets` and blocks `TvKiosk` and `AirgapLocal`. `inv-16g` blocks `BindFederation` under `sourceTrustRank < 4`, `AirgapLocal`, and `TvKiosk`. `SECRET_PREFIXES` redacts `SRX-RK1-`.
* **Daemon wall (`K-INV-15`):** `srxd` handles `0x0D70..=0x0D7F` on `client.sock` with zero HTTP, TLS, `iroh`, `webpki-roots`, `landlock`, `seccompiler`, `argon2`, or `srx-pqc-sys` edges. `srxd` permits `ring` strictly for stateless `0x00CF` P-256 and `ES256`/`ES384`/`RS256`/`PS256` OIDC JWKS verification. `DaemonStatus` adds `#[serde(default)] pub identity_active: bool`.

### 6.5 Quota State Schema (`KERNEL_V9_DDL`) and Non-Serial Lanes ([ADR-0030](../adr/0030-quota.md))

* **Schema migration:** `KERNEL_V9_USER_VERSION = 9` (`KERNEL_V9_TABLE_COUNT = 67`) creates a `VACUUM INTO` `.pre-v9.bak` backup, deduplicates legacy `(provider, handle_label)` rows, adds `idx_llm_accounts_provider_label`, and creates `STRICT` table `llm_account_quota_state` with `ON DELETE CASCADE` and monotonic `pool_epoch`.
* **Rollback safety:** Keep `llm_accounts.status` within its 4-value `CHECK` constraint and keep `srx-audit.db` frozen at `user_version = 1` (`7` tables, `14` triggers).
* **Concurrency fencing:** Use `cas_advance_llm_token_epoch` to serialize credential refreshes between `srxd` and `srx-llm serve`.
* **RPC lanes:** Route session I/O, list, and resize RPCs to `Lane::Pty` (`8` permits), usage/quota/pool RPCs to `Lane::Quota` (`4` permits), and `CMD_LLM_POOL_HYDRATE` to `Lane::Relay`.

### 6.6 Contract Saga, Best-Effort, and Reproducer Schema (`KERNEL_V17_DDL`–`KERNEL_V19_DDL`)

* **Contract saga (`V17`, `RFC-B`):** `KERNEL_V17_USER_VERSION = 17` (`KERNEL_V17_TABLE_COUNT = 87`) adds `contract_batches` and `contract_batch_repos` and swaps `review_unit_proofs` to add `'NarrowPrecondition'`. Run `PRAGMA foreign_keys = OFF` outside `BEGIN IMMEDIATE`, check `PRAGMA foreign_key_check`, and restore `PRAGMA foreign_keys = ON`.
* **Best-effort acknowledgment (`V18`):** `KERNEL_V18_USER_VERSION = 18` (`KERNEL_V18_TABLE_COUNT = 88`) adds non-rewindable `STRICT` table `best_effort_acknowledgments` scoped to `UserGlobal`.
* **Incident reproducers (`V19`, `RFC-C1`):** `KERNEL_V19_USER_VERSION = 19` (`KERNEL_V19_TABLE_COUNT = 89`) adds `STRICT` table `incident_reproducers` linked to `replay_turns_v2` and `review_units`. Keep `srx-audit.db` frozen at `user_version = 1` (`7` tables, `14` triggers).

### 6.7 Multica Solo Workflow Parity Schema (`KERNEL_V20_DDL`, [ADR-0044](../adr/0044-multica.md))

* **Schema migration:** `KERNEL_V20_USER_VERSION = 20` (`KERNEL_V20_TABLE_COUNT = 91`) adds `STRICT` tables `wakeup_rules` (`WatermarkMerge`) and `wakeup_windows` (`NonRewindable`). It also adds Step Fence columns plus `uq_plan_exec_active_task` on `plan_exec_links`, cron columns on `local_automations`, and `owner_pid`/`ttl_secs` on `worktree_ports`.
* **Context receipt namespace:** Store `ContextReceiptExtV1` under `"srx_context_receipt_v1"` (`<= 2048` bytes sub-object cap) beside `"srx_finops_v1"` inside `compute_receipts.ext_jcs`. Keep `srx-audit.db` frozen at `user_version = 1` (`7` tables, `14` triggers).

### 6.8 Edge Ingress Scheduled Grant Schema (`KERNEL_V22_DDL` + `KERNEL_V23_DDL`, [ADR-0046](../adr/0046-ingress.md))

* **Schema migration (`v22` historical, `v23` live):** `KERNEL_V22_USER_VERSION = 22` (`KERNEL_V22_TABLE_COUNT = 95`) adds `STRICT` table `scheduled_grants` (`TableRewindClass::NonRewindable`) and index `idx_scheduled_grants_auto`. `KERNEL_V23_USER_VERSION = 23` (`KERNEL_V23_TABLE_COUNT = 96`) adds `scheduled_grant_daily_spend` (`NonRewindable`), scope columns plus `trg_scheduled_grants_monotonic` on `scheduled_grants`, and `spend_reservations` `'grant'` kind with `uq_spend_res_grant_req`. A `HolisticCheckpoint` rollback keeps `revoked_ns`, `runs_used`, and daily spend intact.
* **Grant contract:** `ScheduledGrantV1` serializes to canonical little-endian binary bytes prefixed with domain `"srx.scheduled_grant.v1\0"` and carries an Ed25519 signature. It enforces `max_runs >= 1`, `sandbox_tier >= Tier2`, `not_before_ns >= 0`, `allow_head_drift == true` clamped to `ReadOnly`, and lifetime caps of `7 d` (`RepoScoped`) or `24 h` (`ExternalOnly`).
* **Audit receipt namespace:** Store `ScheduledGrantReceiptExtV1` under `"srx_scheduled_grant_v1"` (`<= 2048` bytes sub-object cap) beside `"srx_finops_v1"` inside `ext_jcs`. Keep `srx-audit.db` frozen at `user_version = 1` (`7` tables, `14` triggers).

---

### 6.9 Offline Host Discovery and Shadow Defaults ([autodetect.md](../design/autodetect.md))

* **Policy clamps:** `HostDiscoveryConfig` defines three default-`true` booleans and opt-in `allow_session_usage_scan` (default `false`) under `[host_discovery]`. Repository configs fail closed with `ConfigWeakenDenied` when they relax any clamp.
* **Probe trait:** `HostProbeEnv` abstracts filesystem metadata, environment names, and safe path checks. `NativeHostProbeEnv` uses `srx-sys::fs` (`O_NOFOLLOW | O_NONBLOCK`) with zero token reads.
* **Shadow defaults:** `srx-kernel::discovery` parses bounded Git and SSH INI files (depth `<= 2`, zero `gix-config` dependency). It strips RFC 3986 proxy `userinfo@` and runs `SecretMatcher::redact`.
* **Inventory:** `ShadowAccountInventory` stores non-PII `account_fp` entries in memory only. It separates `ObservedState` from query-time `PolicyVerdict`. It adds zero SQLite migrations (`srx-kernel.db` stays at `user_version = 26`).
* **Offline usage rollups (`v1.1`/`v1.2`):** `srx-kernel::usage_rollup` runs strictly when `allow_session_usage_scan` is `true`.
  It scans `~/.claude/projects` and `~/.codex/sessions` JSONL files with incremental byte offsets (`16 MiB` scan cap, `256 KiB` line cap).
  It also parses Gemini CLI (`chats/session-*.json`, `gemini_json`) and OpenCode (`storage/message/*.json`, `opencode_json`) with a `2 MiB` file cap and zero auth reads.

---

### Release Updater Rollback and `UpdateRelease` Policy (`ADR-0043`)

* **Sidecar state:** Prefix-scoped `<prefix>/.srx-update-state.toml` (`0600` / user DACL, `<= 64 KiB`, atomic writes) tracks `UpdatePhase`, `active_version`, `previous_version`, `active_schema_version`, `previous_schema_version`, `boot_attempts`, `boot_healthy`, `last_verified_utc_secs`, `min_allowed_semver`, `active_root_json`, and monotonic `TUF` counters outside `srx-kernel.db`.
* **Five-table rollback replay:** When `active_schema_version > previous_schema_version`, `srx-store::rollback_kernel_db_with_security_replay` acquires `DbCustodyLock`, truncates WAL, writes and `fsync`s `security-rollback-journal.bin` (`0600`, `<= 16 MiB`), validates `.pre-v<N>.bak` read-only, removes `-wal`/`-shm`/`-journal` sidecars, swaps the backup, replays `plugin_revocations`, `plugin_taps`, `consumed_receipts`, `org_policy_state`, and `paired_devices.revoked` with monotonic lattice joins on a raw no-migration connection, and removes the journal. `KernelStore::open_at` refuses to open while the journal exists. `srx-audit.db` stays untouched.
* **Backup retention:** `finalize_migration_backup_with_exempt` preserves the active `N-1` backup across the `24 h` GC window.
* **Cedar gate:** `Srx::Action::"UpdateRelease"` enforces human `User` principal, `belowMinSemver == false`, and `updateFromDir == true` under `AirgapLocal`.

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`2308.00352v7`](https://arxiv.org/abs/2308.00352v7) | `baseline` | [orchestration](../research/orchestration.md) | MetaGPT supplies the baseline for SOP-guided multi-agent orchestration workflows. |
| [`2503.13657v3`](https://arxiv.org/abs/2503.13657v3) | `threat` | [orchestration](../research/orchestration.md) | Multi-agent failure taxonomy motivates deterministic Task DAG leases and `Refinery` gates. |
| [`2611.12856v1`](https://arxiv.org/abs/2611.12856v1) | `validate` | [orchestration](../research/orchestration.md) | WorkflowArena validates executable workflow orchestration checks across task graphs. |
| [`2611.19140v1`](https://arxiv.org/abs/2611.19140v1) | `validate` | [orchestration](../research/orchestration.md) | Coordination-overhead analysis bounds parallel worker fan-out inside agentic swarms. |
| [`2611.35056v1`](https://arxiv.org/abs/2611.35056v1) | `validate` | [orchestration](../research/orchestration.md) | Design-intent capture supports Git-native `plan/` specifications before code edits. |
| [`10.18653/v1/2024.acl-long.810`](https://doi.org/10.18653/v1/2024.acl-long.810) | `baseline` | [orchestration](../research/orchestration.md) | ChatDev informs phased role decomposition while `srx-kernel` enforces deterministic Task DAG gates. |
| [`2611.29942v1`](https://arxiv.org/abs/2611.29942v1) | `baseline` | [orchestration](../research/orchestration.md) | Requires full integration builds inside `Refinery` instead of isolated module diffs. |
| [`2612.24280v1`](https://arxiv.org/abs/2612.24280v1) | `counterpoint` | [orchestration](../research/orchestration.md) | Keeps `EGM` Goldfish reviewers cold-context and isolated until final synthesis. |
| [`2612.24188v1`](https://arxiv.org/abs/2612.24188v1) | `baseline` | [orchestration](../research/orchestration.md) | Ranks and suppresses low-signal `EGM` findings before showing inline annotations. |
| [`10.1109/icse.2015.76`](https://doi.org/10.1109/icse.2015.76) | `adopt` | [orchestration](../research/orchestration.md) | Tricorder grounds low-noise analyzer gates and suppression logs across `EGM` and `Refinery`. |
| [`10.1145/3183519.3183525`](https://doi.org/10.1145/3183519.3183525) | `validate` | [orchestration](../research/orchestration.md) | Empirical code-review findings validate small, atomic `Refinery` batches across parallel worktrees. |
| [`2612.06202v1`](https://arxiv.org/abs/2612.06202v1) | `adopt` | [orchestration](../research/orchestration.md) | Compose contract orchestration clusters recurring multi-repository edits for batch review in `Refinery`. |
| [`10.1145/2465351.2465386`](https://doi.org/10.1145/2465351.2465386) | `adopt` | [orchestration](../research/orchestration.md) | Omega shared-state optimistic scheduling informs single-active-lease guards inside `srx-kernel` Task DAGs. |
| [`2502.09977v2`](https://arxiv.org/abs/2502.09977v2) | `counterpoint` | [memory](../research/memory.md) | Neither RAG nor long context wins uniformly; route dynamically between `srx-index` and full files. |
| [`2612.09306v1`](https://arxiv.org/abs/2612.09306v1) | `counterpoint` | [orchestration](../research/orchestration.md) | External acceptance checks induce livelocks; enforce stagnation detection and bounded retries in `srx-kernel`. |
| [`10.1145/2741948.2741964`](https://doi.org/10.1145/2741948.2741964) | `baseline` | [orchestration](../research/orchestration.md) | Borg admission control, task packing, and failure-domain recovery set baseline `srx-daemon` scheduling trade-offs. |
| [`2612.02273v1`](https://arxiv.org/abs/2612.02273v1) | `adopt` | [orchestration](../research/orchestration.md) | Training-free read-only delegation lowers median `srx-kernel` orchestration cost without pass-rate loss. |
| [`10.1145/3712003`](https://doi.org/10.1145/3712003) | `baseline` | [orchestration](../research/orchestration.md) | ACM TOSEM multi-agent SE review sets the lifecycle-wide evaluation baseline for `srx-kernel` teams. |
| [`2612.37946v1`](https://arxiv.org/abs/2612.37946v1) | `threat` | [orchestration](../research/orchestration.md) | Prompt infection bypasses single-agent IFC; propagate global taint labels and opaque `CAS` handles across `srx-kernel` IPC. |
| [`2612.38007v1`](https://arxiv.org/abs/2612.38007v1) | `counterpoint` | [orchestration](../research/orchestration.md) | LLM verifiers exhibit high extraction variance; keep `Refinery` merge and safety gates deterministic. |
| [`10.1109/icsme64153.2025.00057`](https://doi.org/10.1109/icsme64153.2025.00057) | `adopt` | [orchestration](../research/orchestration.md) | Predictive merge-queue ordering raises CI throughput; prioritize ready `Refinery` batches with fairness caps. |
| [`10.1145/3611643.3616255`](https://doi.org/10.1145/3611643.3616255) | `adopt` | [orchestration](../research/orchestration.md) | Dynamic batch sizing from queue depth cuts redundant `Refinery` test runs inside `srx-kernel`. |
| [`10.18653/v1/2026.acl-long.270`](https://doi.org/10.18653/v1/2026.acl-long.270) | `threat` | [orchestration](../research/orchestration.md) | Generative Montage deceives 74.4% of models with truthful fragments; require deterministic artifacts in `Refinery`. |
| [`10.18653/v1/2026.findings-eacl.268`](https://doi.org/10.18653/v1/2026.findings-eacl.268) | `counterpoint` | [orchestration](../research/orchestration.md) | Multi-agent debates drift on 76% to 89% of generative tasks; cap turn counts and pin acceptance criteria in `srx-kernel`. |
| [`10.1109/tcc.2026.3685862`](https://doi.org/10.1109/tcc.2026.3685862) | `validate` | [orchestration](../research/orchestration.md) | HASE uses live hardware telemetry to cut co-location interference and makespan in `srx-kernel` dispatch queues. |
| [`10.1145/3623278.3624755`](https://doi.org/10.1145/3623278.3624755) | `adopt` | [orchestration](../research/orchestration.md) | DataFlower decouples data-ready triggers for 35.4% lower P99 latency and 3.8x throughput inside `srx-kernel` DAGs. |
| [`10.1145/3754598.3754640`](https://doi.org/10.1145/3754598.3754640) | `adopt` | [orchestration](../research/orchestration.md) | Decision Shuffle pre-plans push-based DAG artifact routes to cut contention before `srx-kernel` batch fan-out. |
| [`10.1109/icsa66085.2026.00014`](https://doi.org/10.1109/icsa66085.2026.00014) | `threat` | [orchestration](../research/orchestration.md) | Mutable GitHub workflow tags enable silent rug pulls; pin external actions and WASI plugins to content digests in `srx-flow`. |
| [`10.3389/frobt.2026.1877762`](https://doi.org/10.3389/frobt.2026.1877762) | `counterpoint` | [orchestration](../research/orchestration.md) | Multi-agent flows add tokens and latency without clear gains; default to one agent on bounded tasks in `srx-flow`. |
| [`10.18653/v1/2026.acl-long.581`](https://doi.org/10.18653/v1/2026.acl-long.581) | `validate` | [orchestration](../research/orchestration.md) | LLM-as-Scheduler cuts tokens 43% and latency over 36%; route simple steps past heavy critique in `srx-kernel`. |
| [`10.1145/3774904.3792240`](https://doi.org/10.1145/3774904.3792240) | `baseline` | [orchestration](../research/orchestration.md) | DAAO scales multi-agent depth by task difficulty; compare `srx-kernel` DAG routes against fixed static pipelines. |
| [`10.1038/s44387-026-00128-9`](https://doi.org/10.1038/s44387-026-00128-9) | `threat` | [orchestration](../research/orchestration.md) | Seven cross-domain multi-agent risks include collusion and drift; enforce lease scopes and cold review in `srx-kernel`. |
| [`10.18653/v1/2025.acl-long.421`](https://doi.org/10.18653/v1/2025.acl-long.421) | `counterpoint` | [orchestration](../research/orchestration.md) | No single multi-agent topology dominates every task; select minimal DAG shapes per task class in `srx-kernel`. |
| [`10.18653/v1/2026.findings-acl.250`](https://doi.org/10.18653/v1/2026.findings-acl.250) | `adopt` | [memory](../research/memory.md) | EMA MemDecider cuts token use by 11.48% with higher accuracy; gate memory writes inside `srx-memory`. |
| [`10.18653/2026.emnlp-demos.37`](https://doi.org/10.18653/2026.emnlp-demos.37) | `adopt` | [orchestration](../research/orchestration.md) | TraceForge freezes agent traces into immutable DAGs (1.39x faster); gate workflow freezes in `srx-flow`. |
| [`10.18653/v1/2025.findings-acl.989`](https://doi.org/10.18653/v1/2025.findings-acl.989) | `validate` | [memory](../research/memory.md) | MemBench splits factual and reflective recall beside capacity limits; score both tiers in `srx-memory`. |
| [`10.18653/2026.aacl-long.44`](https://doi.org/10.18653/2026.aacl-long.44) | `validate` | [orchestration](../research/orchestration.md) | AgentArch tests 18 configs (70.8% simple, 35.3% complex); default bounded tasks to native calls in `srx-flow`. |
| [`10.18653/v1/2025.emnlp-main.1318`](https://doi.org/10.18653/v1/2025.emnlp-main.1318) | `baseline` | [memory](../research/memory.md) | MemoryOS paged tiers lift F1 49.11% on LoCoMo; baseline SQLite and CAS memory tiers in `srx-memory`. |
| [`10.18653/2026.emnlp-main.659`](https://doi.org/10.18653/2026.emnlp-main.659) | `baseline` | [orchestration](../research/orchestration.md) | AgentJudgeBench caps six judges at 77–82% on hard DAGs; log difficulty ceilings in `srx-flow`. |
| [`10.18653/2026.findings-emnlp.1312`](https://doi.org/10.18653/2026.findings-emnlp.1312) | `threat` | [memory](../research/memory.md) | AMIA poisons LLM memory stores with few queries; tag `srx-memory` entries with signed origin taint. |
| [`10.18653/v1/2026.acl-long.1819`](https://doi.org/10.18653/v1/2026.acl-long.1819) | `threat` | [orchestration](../research/orchestration.md) | BlindGuard flags unknown multi-agent propagation attacks; record inter-agent message graphs inside `srx-kernel`. |
| [`10.18653/2026.realm-1.16`](https://doi.org/10.18653/2026.realm-1.16) | `counterpoint` | [memory](../research/memory.md) | Imperfect stale-fact resolvers lose 0.18 accuracy on hard drops; tombstone `srx-memory` entries instead. |
| [`10.18653/2026.emnlp-main.52`](https://doi.org/10.18653/2026.emnlp-main.52) | `counterpoint` | [orchestration](../research/orchestration.md) | Safety defense training stalls up to 99% of benign tasks; rely on Cedar walls in `srx-kernel`. |
| [`10.18653/v1/2026.acl-long.1096`](https://doi.org/10.18653/v1/2026.acl-long.1096) | `adopt` | [memory](../research/memory.md) | Mnemis pairs BM25/vector search with hierarchical graph traversal; adopt dual-route recall inside `srx-memory`. |
| [`10.1145/3801920.3861029`](https://doi.org/10.1145/3801920.3861029) | `adopt` | [orchestration](../research/orchestration.md) | Typed dataflow graphs with suspendable inference nodes run live, async, or batch inside `srx-flow`. |
| [`10.18653/2026.findings-emnlp.1637`](https://doi.org/10.18653/2026.findings-emnlp.1637) | `validate` | [memory](../research/memory.md) | MSCE links reusable skills to trace evidence; bind `srx-memory` skill records to verified receipts. |
| [`10.18653/v1/2026.acl-long.790`](https://doi.org/10.18653/v1/2026.acl-long.790) | `validate` | [orchestration](../research/orchestration.md) | MAJ-EVAL debate personas align judges with experts; validate Goldfish critique panels in `srx-flow`. |
| [`10.18653/v1/2026.acl-long.588`](https://doi.org/10.18653/v1/2026.acl-long.588) | `baseline` | [memory](../research/memory.md) | LightMem gains ~2.5 F1 over A-MEM at 83 ms median retrieval; track `srx-memory` online lookup budgets. |
| [`10.18653/2026.findings-emnlp.156`](https://doi.org/10.18653/2026.findings-emnlp.156) | `baseline` | [orchestration](../research/orchestration.md) | ProgRouter beats static cascades with step-wise progress scores; baseline `srx-flow` routing schedules. |
| [`10.18653/2026.emnlp-main.2296`](https://doi.org/10.18653/2026.emnlp-main.2296) | `threat` | [memory](../research/memory.md) | Retrieval-only filters miss persistent memory poisoning; enforce provenance and rollback in `srx-memory`. |
| [`10.1145/3837083`](https://doi.org/10.1145/3837083) | `threat` | [orchestration](../research/orchestration.md) | 24-threat taxonomy spans injection, tool misuse, and cascades; enforce least privilege in `srx-flow`. |
| [`10.14778/3827998.3828037`](https://doi.org/10.14778/3827998.3828037) | `counterpoint` | [memory](../research/memory.md) | Naive chunking degrades stateful recall up to 30%; use versioned event-entity records in `srx-memory`. |
| [`10.18653/v1/2026.acl-long.1354`](https://doi.org/10.18653/v1/2026.acl-long.1354) | `counterpoint` | [orchestration](../research/orchestration.md) | SILO-BENCH collapses to zero past 50 agents on shuffle tasks; keep `srx-flow` reducers deterministic. |
| [`10.18653/v1/2026.acl-long.1600`](https://doi.org/10.18653/v1/2026.acl-long.1600) | `adopt` | [memory](../research/memory.md) | GAM decouples event graphs and topic networks; split active logs from topic graphs inside `srx-memory`. |
| [`10.1145/3802046`](https://doi.org/10.1145/3802046) | `adopt` | [orchestration](../research/orchestration.md) | Helium DAG query plans speed workflows up to 1.56x; pass `srx-flow` DAG metadata to `srxd` caches. |
| [`10.18653/2026.findings-emnlp.1245`](https://doi.org/10.18653/2026.findings-emnlp.1245) | `validate` | [memory](../research/memory.md) | ProMem typed extraction beats one-shot summaries; store typed records with checks inside `srx-memory`. |
| [`10.18653/2026.findings-emnlp.1862`](https://doi.org/10.18653/2026.findings-emnlp.1862) | `validate` | [orchestration](../research/orchestration.md) | Top LLM scores 42.79% CCM on Agent-Trident; track judgment, plan, and execution errors in `srx-flow`. |
| [`10.18653/v1/2026.findings-acl.2069`](https://doi.org/10.18653/v1/2026.findings-acl.2069) | `baseline` | [memory](../research/memory.md) | Memory survey splits storage, reflection, and experience; separate those tiers inside `srx-memory`. |
| [`10.1007/s10462-026-11700-9`](https://doi.org/10.1007/s10462-026-11700-9) | `baseline` | [orchestration](../research/orchestration.md) | Multi-tool survey requires deferred search and step caps; apply both inside `srx-flow` orchestration. |
| [`10.1109/access.2026.3693560`](https://doi.org/10.1109/access.2026.3693560) | `threat` | [memory](../research/memory.md) | Poisoned memories persist and trigger later; enforce provenance, expiry, and write checks in `srx-memory`. |
| [`10.1109/ojcs.2026.3664314`](https://doi.org/10.1109/ojcs.2026.3664314) | `threat` | [orchestration](../research/orchestration.md) | MCP-Secure replaces static allowlists; default `srx-kernel` MCP sessions to read-only with approval gates. |
| [`10.1145/3786609`](https://doi.org/10.1145/3786609) | `counterpoint` | [memory](../research/memory.md) | Fragmented NIAH tests skew RAG comparisons; benchmark `srx-memory` with one position-swept harness. |
| [`10.1109/access.2026.3683900`](https://doi.org/10.1109/access.2026.3683900) | `counterpoint` | [orchestration](../research/orchestration.md) | Single-framework stacks degrade at scale; keep `srx-flow` coordination modular behind traits. |
| [`10.18653/v1/2026.acl-long.1607`](https://doi.org/10.18653/v1/2026.acl-long.1607) | `adopt` | [memory](../research/memory.md) | NEMORI distills memory via prediction error; score `srx-memory` writes by novelty before storage. |
| [`10.1109/ictai70596.2026.00143`](https://doi.org/10.1109/ictai70596.2026.00143) | `adopt` | [orchestration](../research/orchestration.md) | VERA signs edge-scoped delegation revocation; prune `srx-flow` grants by graph reachability. |
