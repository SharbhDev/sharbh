# Normative Specification: VCS, Collaboration, and Voice (`srx-vcs`, `srx-collab`, `srx-voice`)

* **Author:** Sarvex (`sarvex.jatasra@gmail.com`)
* **Date:** 2026-12-19
* **Version:** `0.0.1`
* **Status:** Normative (Pre-Code Freeze)
* **Standard:** ASD-STE100 Issue 9
* **Owned Crates:** `srx-vcs`, `srx-collab`, `srx-voice` (plus optional self-hosted `srx-relay` binary)
* **Frozen ADRs:** [ADR-0001](../adr/0001-ui.md), [ADR-0002](../adr/0002-crdt.md), [ADR-0003](../adr/0003-search.md)
* **Cross-References:** [Workspace Rules](../AGENTS.md) | [Sharbh Concept Brief](../design/sharbh.md) | [Iconography](../brand/ICONOGRAPHY.md) | [VCS Feature Spec](../features/vcs.md) | [Collaboration Feature Spec](../features/collaboration.md) | [Surfaces Feature Spec](../features/surfaces.md) | [Defaults Feature Spec](../features/defaults.md) | [Frontier Feature Spec](../features/frontier.md) | [CRDT Research Brief](../research/crdt.md) | [Transport Research Brief](../research/transport.md) | [Voice Research Brief](../research/voice.md) | [Git 3.0](../dossiers/git-3-0/README.md) | [Jujutsu](../dossiers/jujutsu/README.md) | [iroh](../dossiers/iroh/README.md) | [Radicle](../dossiers/radicle/README.md) | [rqbit and mtorrent](../dossiers/rqbit-mtorrent/README.md) | [OpenTunnel](../dossiers/opentunnel/README.md) | [webrtc-rs](../dossiers/webrtc-rs/README.md) | [git-bug](../dossiers/git-bug/README.md) | [git-appraise](../dossiers/git-appraise/README.md) | [Silero VAD](../dossiers/silero-vad/README.md) | [Parakeet TDT 0.6B ONNX](../dossiers/parakeet-tdt-0-6b-onnx/README.md) | [Kokoro-82M TTS](../dossiers/kokoro-82m-tts/README.md)
* **Planned, not in `Cargo.lock`:** `async-nats`, `jj-lib`, `kube`, `loqui-g2p`, `mls-rs`, `mls-rs-crypto-rustcrypto`, `ort`, `ssh-key`, `str0m`, `webrtc-rs`.
* **Excluded, not in `Cargo.lock`:** `librqbit`, `loro`, `sherpa-onnx`.

This document defines normative architecture, Rust contracts, wire schemas, security invariants, and verification gates for `srx-vcs`, `srx-collab`, and `srx-voice`. All code targets stable Rust Edition `2024`, Cargo resolver `3`, compiler `1.100.x`, and rolling MSRV `1.92.0+`.

Core Sharbh code stays under `Apache-2.0` (`LICENSE`). Cargo dependencies follow the allowlist in [AGENTS.md](../AGENTS.md). Zero code, prompts, templates, or schemas come from incompatible, source-available, copyleft, or proprietary repositories (including omo).

---

## 1. Architecture and Boundaries

### 1.1 Crate Ownership and Resource Budgets

| Crate | Runtime Role | Process Topology | Idle RSS Target | Active Limit | License Boundary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `srx-vcs` | Read/write VCS, CoW worktrees, AI Blame, `ghost_commit`, Refinery queue, taste diff feed | Library linked by `srxd` and workers | Part of `srxd` (`<50 MB`) | Bounded worktree slots | `Apache-2.0`; `gix` `MIT OR Apache-2.0`; out-of-process `git` (`GPL-2.0`) and `jj` (`Apache-2.0`) |
| `srx-collab` | `LocalCrdtStore` CRDT store, Git COBs, `BlobSwarm`, `iroh` mesh, blind-TLS fallback, A/V, `/teleport` and `/handoff` | Lazy disposable worker outside `srx-sandbox` | `<40 MB` | Host lease capped | `Apache-2.0`; `iroh` / planned `webrtc-rs` `MIT OR Apache-2.0`; `blob-bt` clean-room `Apache-2.0` |
| `srx-relay` | `v0.1.0` (`0E`): self-hosted `serve` relay + lazy host-side `srx-relay bridge` (`iroh` pairing, optional APNs/FCM push; keeps `rustls`/`iroh` out of `srxd`) | Standalone / lazy host binary | `<25 MB` (`0 MB` idle in `AirgapLocal`) | Per-tenant connection cap | `Apache-2.0`; `rustls` workspace TLS only |
| `srx-voice` | `v0.4.0`: `Silero VAD` gate, `Parakeet INT8` STT, `Kokoro-82M` TTS, PTT, safety confirm gate | Lazy disposable worker with lease broker | `10–15 MB` (VAD only) | `1.5–2 GB` active (`Parakeet INT8` / `Kokoro-82M`) | `Apache-2.0`; `Silero` weights `MIT`; `Parakeet` weights `CC-BY-4.0`; `Kokoro` weights `Apache-2.0`; zero `GPL-3.0` `espeak-ng` linkage |

### 1.2 Subsystem Dataflow

```mermaid
flowchart TD
    Surfaces["Six Surfaces: CLI, GUI, Web, Mobile, Tablet, TV"] --> Kernel["srxd Kernel (srx-proto RPC, Resource Lease Broker)"]
    Kernel --> Vcs["srx-vcs (gix Reads, git or jj Writes, Refinery)"]
    Vcs --> Repo["Git 3.0 Repo (SHA-1 or SHA-256, reftable)"]
    Vcs --> Cow["CoW Worktrees (clonefile or FICLONE)"]
    Vcs --> Taste[".srx/taste.md Diff Feed (srx-dream)"]
    Kernel --> Collab["srx-collab (under 40 MB Idle)"]
    Collab --> Crdt["CrdtStore (LocalCrdtStore)"]
    Crdt --> Cobs["Git Refs: docs, plan (subsumes issues/boards), reviews"]
    Collab --> Swarm["BlobSwarm (BEP 52, BEP 27 private=1)"]
    Collab --> Mesh["iroh QUIC P2P + Blind Mailboxes"]
    Mesh --> Relay["Blind-TLS TCP/443 SNI (srx-relay)"]
    Collab --> Av["webrtc-rs Data and Media (opt collab-livekit)"]
    Kernel --> Voice["srx-voice (10-15 MB VAD, 1.5-2 GB Active)"]
    Voice --> Vad["CPU Silero VAD (512 or 256 Samples)"]
    Vad --> Stt["Parakeet INT8 STT (CC-BY-4.0 External)"]
    Voice --> Tts["Kokoro-82M TTS (No GPL espeak-ng)"]
    Voice --> Gate["Non-Reversible Confirmation Gate"]
```

### 1.3 `srx-vcs` Boundaries

* `srx-vcs` uses `gix 0.90/0.91` (`default-features = false`, zero HTTP, TLS, or curl crates) in-process for lock-free object reads, graph walks, and diff queries. It uses hardened `git for-each-ref` for `reftable` reads (no `gix-reftable` crate exists).
* Windows `v0.1.0` CoW worktrees probe Dev Drive ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE`. On NTFS, they fall back to parallel `git worktree add` plus safe `.worktreeinclude` copy (`\\?\` long paths and CRLF index stat patching).
* `srx-vcs` delegates every mutation, merge, submodule update, sparse checkout, LFS call, and `reftable` write to out-of-process `git` or `jj`.
* Sharbh never bundles `git` (`GPL-2.0`) inside release archives. `srx doctor` discovers host `git` and optional `jj` (`Apache-2.0`) binaries.
* `srx-vcs` never links unpinned `jj-lib` by default. An optional feature may pin `jj-lib = "0.48"` in the workspace `Cargo.toml` only after profiles prove CLI latency exceeds budgets.
* `srx-vcs` never reads `.git/HEAD`, `.git/refs/*`, or `.git/packed-refs` as raw files. All ref access flows through `gix-reftable` or `git for-each-ref`.
* New repositories default to `SHA-1` unless the user passes `srx init --sha256` or probes select `SHA-256`.
* `srx-vcs` exposes a read-only `TasteDiffFeed` of accepted and rejected hunks for `srx-dream` and `.srx/taste.md`.
* **Combined-wave `Refinery` rehearsal (`v0.2.0`):** Before updating `main`, merge a wave's ready branches onto one detached temporary CoW worktree and pass `VerifyLane::Lane0`/`Lane1` (`fanout` pattern). Catch cross-branch compile and type breaks before landing.

### 1.4 `srx-collab` Boundaries

* `srx-collab` runs outside `srx-sandbox` and outside `srx-pty` process groups. Relay retries and TLS handshakes never stall live terminals.
* Solo local work does not spawn `srx-collab`. The daemon starts `srx-collab` only when a user opens a room, remote link, or swarm manifest.
* Per [ADR-0040](../adr/0040-convergence.md), `CrdtStore` is the clean-room `LocalCrdtStore` (`crates/srx-collab/src/crdt.rs`). It has no `loro` dependency.
* [ADR-0002](../adr/0002-crdt.md) first chose `loro`, which uses `Eg-walker` ([2409.14252v1](https://arxiv.org/abs/2409.14252v1)). Later `loro` text in this document records that design.
* Sharbh never links `automerge` or `yrs` inside `srx-collab`. External Yjs interop uses a JSON or OT edge bridge only.
* If `loro` breaks wire rules or exceeds `<40 MB` idle RSS, Sharbh forks `loro` or builds clean-room `srx-crdt` from [2409.14252v1](https://arxiv.org/abs/2409.14252v1) and `ESBT` ([2607.28101v1](https://arxiv.org/abs/2607.28101v1)).
* `srx-collab` holds Git-backed Collaborative Objects (COBs) under `refs/sharbh/*` and signs each operation with `SSHSIG`.
* Per [ADR-0016](../adr/0016-blobs.md), `BlobSwarm` wraps `iroh-blobs` (`tls-ring-ml-kem`) by default and excludes `librqbit`. Only `<= 4 KiB` `.srx/blobs/<name>.toml` pointers enter Git.
* `iroh` QUIC provides the primary encrypted P2P mesh and blind offline mailboxes.
* When firewalls block UDP/QUIC, `srx-collab` falls back to pure-Rust blind-TLS over TCP/443 SNI via self-hosted `srx-relay`.
* `webrtc-rs` provides default pure-Rust data channels and lightweight A/V transport. The default-off `collab-livekit` feature isolates `livekit-webrtc` for multi-party simulcast, FlexFEC, and AEC/NS rooms.
* `srx-collab` owns bidirectional `/teleport` and `/handoff` transfers across all six surfaces and optional `srx-cluster` nodes.

### 1.5 `srx-voice` Boundaries

* `srx-voice` keeps only CPU `Silero VAD` (`10–15 MB` RSS, single thread) resident during voice standby.
* `srx-voice` requests a Host Resource Lease Broker slot before it loads `Parakeet INT8` STT or `Kokoro-82M` TTS (`1.5–2 GB` active).
* `srx-voice` yields memory within `5 s` after a soft unload signal from the lease broker.
* `srx-voice` (`v0.4.0`) runs `Silero VAD`, `Parakeet INT8`, and `Kokoro-82M` through the shared workspace `srx-onnx` pin (`ort = "=2.0.0-rc.15"`), cutting default `sherpa-onnx`.
* `srx-voice` excludes `GPL-3.0` `espeak-ng` and `piper-phonemize` from every build, archive, and linked library.
* `srx-voice` enforces the `Non-Reversible` confirmation gate on every voice-initiated mutation across desktop, mobile, tablet, and TV surfaces.

### 1.6 Transport Fallback and Handoff Flow

```mermaid
flowchart LR
    PeerA["Peer or Surface A (Ed25519 NodeID)"] --> Probe{"Direct UDP QUIC OK?"}
    Probe -->|"Yes"| Iroh["iroh QUIC P2P Stream"]
    Probe -->|"No, Symmetric NAT"| RelayCheck{"Egress Allows Relay?"}
    RelayCheck -->|"LanVpnMesh or InternetRelay"| Blind["Blind-TLS TCP/443 SNI (srx-relay)"]
    RelayCheck -->|"AirgapLocal"| MailboxLocal["Degraded-Queued Local Store"]
    Iroh --> Sync["CrdtStore Delta + TransferManifest Sync"]
    Blind --> Sync
    Sync --> PeerB["Peer or Surface B (Target Surface)"]
    PeerB -->|"Peer Offline"| Mailbox["Encrypted Blind Offline Mailbox"]
```

### 1.7 Voice Wake, Synthesis, and Safety Flow

```mermaid
flowchart LR
    Mic["Audio Input (CoreAudio, PipeWire, ALSA, Mobile)"] --> Ring["Lock-Free PCM Ring (512 or 256 Samples)"]
    Ring --> Vad["CPU Silero VAD (10-15 MB, 1 Thread)"]
    Vad -->|"Speech Onset + Hysteresis"| Lease["Lease Broker Acquire (5 s Unload Ack)"]
    Vad -->|"Barge-In During TTS"| Cancel["Control Frame: Abort TTS Audio"]
    Lease --> Stt["Parakeet INT8 STT (CC-BY-4.0 Weights)"]
    Stt --> Preview["Transcript Preview + Confidence Flags"]
    Preview --> Classify{"Action Risk Class?"}
    Classify -->|"Read-Only or Edit Draft"| Stage["Stage in Prompt or Diff Preview"]
    Classify -->|"Non-Reversible Action"| Confirm["Visual or Biometric Confirmation Gate"]
    Confirm -->|"Human Approved"| Exec["Dispatch to srxd Kernel"]
    Confirm -->|"Denied or TV Remote"| Drop["Reject and Write Audit Event"]
    Exec --> Pre["Code-Aware Text Normalizer"]
    Pre --> G2p["Permissive Rule and Dictionary G2P"]
    G2p --> Tts["Kokoro-82M TTS (Apache-2.0 Weights)"]
    Tts --> Out["Interruptible Audio Output"]
```

### 1.8 Technical Names (`TN`) and Verbs

Declared Technical Names exempt from the 3-word noun-cluster cap (`SessionManifest` stays reserved exclusively for `srx-pty` reconnect in `specs/proto.md` and `specs/pty.md`):

* **VCS and collaboration TNs:** `ChangeId`, `Oid`, `RepoHashAlgo`, `SessionId`, `IdempotencyKey`, `ContentDigest`, `VerificationEnvelope`, `RepoFormat`, `HolisticCheckpoint`, `TasteDiffFeed`, `WorktreeBootstrapSpec`, `CrdtStore`, `CobStore`, `BlobSwarm`, `TransferManifest`, `MailboxEntry`, `RelayRoute`, `PeerIdentity`, `ConflictPolicy`.
* **Voice and protocol TNs:** `VoiceLease`, `VadFrame`, `TranscriptDraft`, `VoiceActionClass`, `VoiceVocab`, `Non-Reversible`, `Silero VAD`, `Parakeet INT8`, `Kokoro-82M`, `Eg-walker`, `ESBT`, `BEP 52`, `BEP 27`, `BEP 14`, `BEP 5`, `SSHSIG`, `Resource Lease Broker`, `Egress Tier`.

---

## 2. Normative Rust Traits and Data Types

All public wire and config structs carry `#[serde(deny_unknown_fields)]`. All fallible boundaries return typed errors with zero `unwrap()` calls in library code.

### 2.1 `srx-vcs` Traits and Types

```rust
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use srx_proto::{ChangeId, IdempotencyKey, Oid, RepoHashAlgo};
use std::path::Path;

/// Supported repository reference storage backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefBackend {
    Files,
    Reftable,
}

/// Strategy used to provision an isolated task worktree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorktreeStrategy {
    Clonefile,
    Ficlone,
    SparseCheckout,
    StandardWorktree,
}

/// Link mode for one `.worktreeinclude` entry (W-01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BootstrapLinkKind {
    Copy,
    Symlink,
}

/// Single cache, template, or build-artifact entry in `.worktreeinclude` (W-01).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapEntry {
    pub relative_path: String,
    pub link_kind: BootstrapLinkKind,
    pub sandbox_template: bool,
}

/// Declarative worktree bootstrap manifest read from committed Git HEAD (W-01).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorktreeBootstrapSpec {
    pub head_oid: Oid,
    pub manifest_path: String, // Always ".worktreeinclude"
    pub entries: Vec<BootstrapEntry>,
}

/// Line-level AI provenance record for a source range.
/// Stores digests only; raw prompts remain in the local encrypted vault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiBlameSpan {
    pub change_id: ChangeId,
    pub commit_oid: Oid,
    pub file_path: String,
    pub line_start: u32,
    pub line_end: u32,
    pub author_kind: AuthorKind,
    pub model_id: Option<String>,
    pub session_id: Option<[u8; 16]>,
    pub turn_seq: Option<u32>,
    pub prompt_digest: Option<[u8; 32]>,
    pub patch_hash: [u8; 32],
    pub verification_tier: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthorKind {
    Human,
    Agent,
    Mixed,
}

/// Shadow checkpoint commit stored outside main branch history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GhostCommit {
    pub change_id: ChangeId,
    pub checkpoint_id: String,
    pub base_oid: Oid,
    pub tree_oid: Oid,
    pub shadow_ref: String, // refs/sharbh/ghost/<change_id>/<checkpoint_id>
    pub created_ns: i64,    // UTC Unix nanoseconds
}

/// Entry inside the sequential Refinery local merge queue.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefineryItem {
    pub queue_id: u64,
    pub idempotency_key: IdempotencyKey,
    pub change_id: ChangeId,
    pub head_oid: Oid,
    pub target_branch: String,
    pub required_lanes: Vec<String>,
    pub state: RefineryState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefineryState {
    Queued,
    Batched,
    Rebasing,
    Verifying,
    Bisecting,
    ConflictWaiting,
    ReadyToLand,
    Landed,
    Rejected,
}

/// Batched Refinery execution record covering adaptive batching and bisection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefineryBatch {
    pub batch_id: u64,
    pub item_ids: Vec<u64>,
    pub head_oid: Oid,
    pub bisect_depth: u8,
    pub state: RefineryState,
}

/// Accepted or rejected diff event emitted for .srx/taste.md extraction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TasteDiffEvent {
    pub event_id: String,
    pub change_id: ChangeId,
    pub repo_id: String,
    pub decision: DiffDecision,
    pub file_path: String,
    pub unified_hunk: String,
    pub reason_code: Option<String>,
    pub reviewer_kind: AuthorKind,
    pub decided_ns: i64, // UTC Unix nanoseconds
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiffDecision {
    Accepted,
    Rejected,
    EditedBeforeAccept,
}

/// Read-only VCS backend implemented with gix 0.90/0.91 (default-features = false).
pub trait VcsReader: Send + Sync {
    fn repo_algo(&self) -> Result<RepoHashAlgo, VcsError>;
    fn ref_backend(&self) -> Result<RefBackend, VcsError>;
    fn resolve_ref(&self, ref_name: &str) -> Result<Option<Oid>, VcsError>;
    fn read_blob(&self, oid: &Oid, max_bytes: usize) -> Result<Vec<u8>, VcsError>;
    fn diff_trees(&self, base: &Oid, head: &Oid) -> Result<Vec<u8>, VcsError>;
    fn blame_ai(&self, path: &str, commit: &Oid) -> Result<Vec<AiBlameSpan>, VcsError>;
}

/// Out-of-process write authority implemented with hardened git or jj CLI calls.
pub trait VcsWriter: Send + Sync {
    fn init_repo(&self, path: &Path, algo: RepoHashAlgo, reftable: bool) -> Result<(), VcsError>;
    fn probe_remote_algo(&self, remote_url: &str) -> Result<RepoHashAlgo, VcsError>;
    fn create_worktree(&self, id: &ChangeId, base: &Oid, dst: &Path) -> Result<WorktreeStrategy, VcsError>;
    fn write_ghost_commit(&self, worktree: &Path, change_id: &ChangeId, checkpoint_id: &str) -> Result<GhostCommit, VcsError>;
    fn promote_ghost_commit(&self, ghost: &GhostCommit, branch: &str) -> Result<Oid, VcsError>;
    fn garbage_collect_ghosts(&self, keep_ids: &[String]) -> Result<u64, VcsError>;
    fn update_ref_cas(&self, ref_name: &str, old: Option<&Oid>, new: &Oid) -> Result<(), VcsError>;
    fn drop_worktree(&self, path: &Path) -> Result<(), VcsError>;
}

/// Sequential or adaptive-batch local merge queue contract.
pub trait RefineryQueue: Send + Sync {
    fn enqueue(&self, item: RefineryItem) -> Result<u64, VcsError>;
    fn step_next(&self) -> Result<Option<RefineryItem>, VcsError>;
    fn claim_batch(&self, max_batch: usize) -> Result<Option<RefineryBatch>, VcsError>;
    fn record_batch_state(&self, batch_id: u64, state: RefineryState) -> Result<(), VcsError>;
    fn record_decision(&self, event: TasteDiffEvent) -> Result<(), VcsError>;
}

/// Append-only diff feed read by srx-dream to distill .srx/taste.md.
pub trait TasteDiffFeed: Send + Sync {
    fn append(&self, event: &TasteDiffEvent) -> Result<(), VcsError>;
    fn read_since(&self, cursor: u64, limit: usize) -> Result<Vec<TasteDiffEvent>, VcsError>;
}

/// Atomic `.worktreeinclude` runner executed inside `worktree add` (W-01).
pub trait WorktreeBootstrapRunner: Send + Sync {
    fn read_from_head(&self, head_oid: &Oid) -> Result<Option<WorktreeBootstrapSpec>, VcsError>;
    fn validate_spec(&self, spec: &WorktreeBootstrapSpec) -> Result<(), VcsError>;
    fn apply_atomic(&self, worktree: &Path, spec: &WorktreeBootstrapSpec) -> Result<(), VcsError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VcsError {
    HashAlgoMismatch { expected: RepoHashAlgo, found: RepoHashAlgo },
    UnsafeConfigBlocked { key: String },
    HookExecutionDenied,
    BinaryMissing { name: String },
    RefCasConflict { ref_name: String },
    CowFallbackExhausted { reason: String },
    BootstrapPathRejected { path: String, reason: String },
    BootstrapSecretRejected { path: String },
    SubprocessFailed { exit_code: i32, stderr_tail: String },
    Io(String),
}
```

### 2.2 `srx-collab` Traits and Types

```rust
use serde::{Deserialize, Serialize};
use srx_proto::Oid;
use srx_proto::{ChangeId, ContentDigest, IdempotencyKey, SessionId, VerificationEnvelope};
use std::path::Path;

/// Opaque Ed25519 peer identity mapped to Cedar Srx::Peer entities.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerIdentity {
    pub node_id: [u8; 32],
    pub device_label: String,
    pub surface: SurfaceKind,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SurfaceKind {
    CliTui,
    DesktopGui,
    WebWasm,
    MobilePhone,
    Tablet,
    TvKiosk,
    ClusterNode,
}

// Canonical EgressTier re-exported from srx-proto (no duplicate inline definition).
pub use srx_proto::EgressTier;

/// Single CRDT abstraction. LocalCrdtStore implements it per ADR-0040.
pub trait CrdtStore: Send + Sync {
    fn doc_open(&self, doc_id: &str) -> Result<(), CollabError>;
    fn apply_delta(&self, doc_id: &str, bytes: &[u8]) -> Result<(), CollabError>;
    fn export_delta(&self, doc_id: &str, since_version: &[u8]) -> Result<Vec<u8>, CollabError>;
    fn export_shallow_snapshot(&self, doc_id: &str, change_id: ChangeId) -> Result<Vec<u8>, CollabError>;
    fn export_interop_json(&self, doc_id: &str) -> Result<Vec<u8>, CollabError>;
    fn compact(&self, doc_id: &str, target_rss_bytes: usize) -> Result<usize, CollabError>;
}

/// Git-backed Collaborative Object categories (`Plan` subsumes legacy `Issue` and `Board` per `features/plan.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CobKind {
    Doc,
    Plan,
    Review,
}

/// Signed Collaborative Object operation payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CobOp {
    pub kind: CobKind,
    pub object_id: String,
    pub op_id: [u8; 32],
    pub parent_op_ids: Vec<[u8; 32]>,
    pub change_id: Option<ChangeId>,
    pub author_pubkey: [u8; 32],
    pub payload_cbor: Vec<u8>,
    pub payload_digest: ContentDigest,
    pub sshsig_armor: String,
    pub created_ns: i64, // UTC Unix nanoseconds
}

/// Signed review COB badge referencing canonical srx-proto VerificationEnvelope.
pub trait CobStore: Send + Sync {
    fn append_signed(&self, op: &CobOp) -> Result<(), CollabError>;
    fn list_ops(&self, kind: CobKind, object_id: &str) -> Result<Vec<CobOp>, CollabError>;
    fn verify_chain(&self, kind: CobKind, object_id: &str) -> Result<(), CollabError>;
    fn attach_review_badge(&self, change_id: ChangeId, envelope: &VerificationEnvelope) -> Result<(), CollabError>;
}

/// Tiny BEP 52 pointer stored in .srx/blobs/<name>.toml (strictly <= 4096 bytes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobPointer {
    pub name: String,
    pub pieces_root_sha256: [u8; 32],
    pub total_bytes: u64,
    pub piece_length: u32,
    pub private_flag: bool, // Must equal true for non-public manifests (BEP 27)
    pub public_release: bool,
    pub torrent_bytes: Vec<u8>,
}

/// Pure-Rust blob swarm trait for iroh-blobs (default) and optional default-off BEP 52 peer-wire (--features blob-bt).
pub trait BlobSwarm: Send + Sync {
    fn create_pointer(&self, file_path: &Path, public_release: bool) -> Result<BlobPointer, CollabError>;
    fn validate_pointer(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError>;
    fn fetch_to_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<[u8; 32], CollabError>;
    fn seed_from_cas(&self, ptr: &BlobPointer, tier: EgressTier) -> Result<(), CollabError>;
}

/// Blind end-to-end encrypted offline mailbox entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxEntry {
    pub recipient_node_id: [u8; 32],
    pub sender_node_id: [u8; 32],
    pub epoch: u64,
    pub seq: u64,
    pub mls_ciphertext: Vec<u8>,
    pub expires_ns: i64, // UTC Unix nanoseconds
}

/// Active transport path chosen by the mesh router.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportPath {
    DirectQuic,
    SelfHostedIrohRelay,
    BlindTls443Sni,
    LocalLoopback,
    QueuedOffline,
}

/// Cross-surface manifest for /teleport and /handoff.
/// SessionManifest in srx-proto is reserved exclusively for srx-pty reconnect.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferManifest {
    pub session_id: SessionId,
    pub source_surface: SurfaceKind,
    pub target_surface: SurfaceKind,
    pub change_id: ChangeId,
    pub crdt_version_hex: String,
    pub pty_last_seq_id: u64,
    pub active_doc_id: Option<String>,
    pub call_room_id: Option<String>,
    pub direction: TransferDirection,
    pub issued_ns: i64,  // UTC Unix nanoseconds
    pub expires_ns: i64, // UTC Unix nanoseconds
    pub sshsig_armor: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransferDirection {
    Teleport, // Moves live session state from local host to target host or cluster
    Handoff,  // Transfers active surface focus while host kernel continues execution
}

/// Primary mesh transport trait hiding iroh, blind-TLS fallback, and mailboxes.
pub trait MeshTransport: Send + Sync {
    fn connect(&self, peer: &PeerIdentity, tier: EgressTier) -> Result<TransportPath, CollabError>;
    fn send_frame(&self, peer: &PeerIdentity, channel: u16, bytes: &[u8]) -> Result<(), CollabError>;
    fn enqueue_mailbox(&self, entry: &MailboxEntry, tier: EgressTier) -> Result<(), CollabError>;
    fn drain_mailbox(&self, local_node_id: &[u8; 32]) -> Result<Vec<MailboxEntry>, CollabError>;
    fn execute_transfer(&self, manifest: &TransferManifest) -> Result<(), CollabError>;
}

/// Lightweight A/V and data-channel trait backed by webrtc-rs (opt collab-livekit).
pub trait AvRoomTransport: Send + Sync {
    fn join_room(&self, room_id: &str, peer: &PeerIdentity) -> Result<(), CollabError>;
    fn send_data_channel(&self, room_id: &str, label: &str, payload: &[u8]) -> Result<(), CollabError>;
    fn leave_room(&self, room_id: &str) -> Result<(), CollabError>;
}

/// Deterministic conflict rule applied before any LLM escalation (W-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictPolicy {
    Ours,
    Theirs,
    BranchIsolate,
    PromptHuman,
}

/// Outbound mutation kind queued in `sync_queue` inside `srx-kernel.db` (W-13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OfflineMutationKind {
    Issue,
    Doc,
    PullRequest,
}

/// Airplane-mode replay contract over `sync_queue` in `srx-kernel.db` (W-13).
pub trait OfflineSyncReplay: Send + Sync {
    fn enqueue_mutation(
        &self,
        kind: OfflineMutationKind,
        idempotency_key: &IdempotencyKey,
        payload_digest: &ContentDigest,
        policy: ConflictPolicy,
    ) -> Result<(), CollabError>;
    fn replay_pending(&self, tier: EgressTier) -> Result<u64, CollabError>;
    fn resolve_conflict(&self, op_id: &[u8; 32], policy: ConflictPolicy) -> Result<(), CollabError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("collab error: {self:?}")]
pub enum CollabError {
    PointerTooLarge { bytes: usize, max_bytes: usize },
    PrivateFlagMissing,
    PublicDhtDenied { tier: EgressTier },
    SignatureInvalid { op_id_hex: String },
    PeerRevoked { node_id_hex: String },
    RelayDeniedByEgress { tier: EgressTier },
    ManifestExpired,
    ProxySchemeRejected { scheme: String },
    CrdtRssBudgetExceeded { rss_bytes: usize, limit_bytes: usize },
    LiveKitFeatureDisabled,
    Transport(String),
}
```

### 2.3 `srx-voice` Traits and Types

```rust
use serde::{Deserialize, Serialize};
use srx_proto::Oid;

/// Sample rate and exact 32 ms frame geometry required by Silero VAD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VadSampleRate {
    Hz16000, // Exact 512 samples per 32 ms frame
    Hz8000,  // Exact 256 samples per 32 ms frame
}

/// Fixed-size mono PCM frame pushed from the lock-free capture ring buffer.
#[derive(Clone, Debug, PartialEq)]
pub struct VadFrame {
    pub sample_rate: VadSampleRate,
    pub samples: Vec<f32>, // Length 512 (16 kHz) or 256 (8 kHz)
    pub sequence: u64,
    pub captured_ns: i64, // UTC Unix nanoseconds
}

/// Four canonical voice control classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoiceActionClass {
    MutePauseTts,
    CancelQueuedTurn,
    AbortInFlightCommand,
    ConfirmDestructiveAction,
}

/// Input activation source tracked for policy enforcement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoiceTriggerMode {
    SpacebarPushToTalk,
    VadHandsFree,
    MobileCall,
    TvRemoteBriefing,
}

/// Dual RT and RTF throughput record so metrics never invert.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceSpeedMetric {
    pub audio_duration_ms: u32,
    pub compute_wall_ms: u32,
    pub rt_multiplier: f32, // audio / wall (higher means faster)
    pub rtf_ratio: f32,     // wall / audio (lower means faster)
}

/// Transcript draft staged in preview UI before execution.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TranscriptDraft {
    pub draft_id: String,
    pub text: String,
    pub confidence: f32,
    pub low_confidence_flags: Vec<String>,
    pub trigger: VoiceTriggerMode,
    pub action_class: Option<VoiceActionClass>,
    pub non_reversible: bool,
    pub requires_visual_confirm: bool,
    pub speed: VoiceSpeedMetric,
}

/// Confirmation token produced only by explicit non-voice user action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanConfirmProof {
    pub draft_id: String,
    pub actor_surface: String, // Keyboard, mouse, mobile biometric, or tablet touch
    pub biometric_verified: bool,
    pub confirmed_ns: i64, // UTC Unix nanoseconds
}

/// Active voice model lease issued by the Host Resource Lease Broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceLease {
    pub lease_id: u64,
    pub model_name: String,
    pub memory_budget_bytes: u64,
    pub ttl_ms: u64,
    pub soft_unload_ack_ms: u64, // Fixed at 5000 ms maximum
}

/// Always-resident CPU voice activity detector.
pub trait VadEngine: Send {
    fn score_frame(&mut self, frame: &VadFrame) -> Result<f32, VoiceError>;
    fn reset_state(&mut self);
}

/// On-demand local speech-to-text engine backed by Parakeet INT8.
pub trait SttEngine: Send {
    fn load_with_lease(&mut self, lease: &VoiceLease) -> Result<(), VoiceError>;
    fn apply_vocab(&mut self, vocab: &VoiceVocab) -> Result<(), VoiceError>;
    fn transcribe_pcm(&mut self, pcm_16khz: &[f32], trigger: VoiceTriggerMode) -> Result<TranscriptDraft, VoiceError>;
    fn unload_within_ack(&mut self) -> Result<(), VoiceError>;
}

/// Repo-scoped jargon dictionary built locally from `srx-index` symbols (W-14).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceVocab {
    pub repo_oid: Oid,
    pub symbols: Vec<String>,
    pub file_tags: Vec<String>,
    pub updated_ns: i64, // UTC Unix nanoseconds
}

/// Local text-to-speech engine backed by Kokoro-82M without GPL espeak-ng.
pub trait TtsEngine: Send {
    fn load_with_lease(&mut self, lease: &VoiceLease) -> Result<(), VoiceError>;
    fn normalize_code_text(&self, raw: &str) -> String;
    fn synthesize_chunk(&mut self, text: &str) -> Result<Vec<f32>, VoiceError>;
    fn cancel_playback(&mut self);
    fn unload_within_ack(&mut self) -> Result<(), VoiceError>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VoiceError {
    InvalidFrameLength { expected: usize, found: usize },
    LeaseDenied { reason: String },
    UnloadAckTimeout { elapsed_ms: u64 },
    VoiceOnlyConfirmRejected,
    TvRemoteConfirmRejected,
    GplPhonemizerBlocked,
    WeightHashMismatch { model: String },
    WeightAttributionMissing { model: String },
    ModelNotLoaded { model: String },
    AudioDevice(String),
}
```

---

## 3. Wire, Storage, and Configuration Contracts

### 3.1 `srx-vcs` Subprocess Security and Storage Contracts

Every out-of-process `git` invocation sets the environment and arguments below:

| Parameter | Required Value | Purpose |
| :--- | :--- | :--- |
| `GIT_CONFIG_NOSYSTEM` | `1` | Blocks untrusted system config files |
| `GIT_CONFIG_GLOBAL` | `/dev/null` (unless trusted user policy opts in) | Prevents ambient alias injection |
| `GIT_TERMINAL_PROMPT` | `0` | Stops silent TTY hangs |
| `-c core.hooksPath=` | Empty value | Blocks repository hook execution |
| `-c core.fsmonitor=false` | `false` | Blocks untrusted filesystem monitor binaries |
| `-c protocol.file.allow=user` | `user` | Blocks malicious submodule `file://` fetches |
| `--` separator | Always before user paths and refs | Blocks option injection |

AI Blame and taste-feed SQLite tables live inside `srx-kernel.db` (exclusive writer: `srxd` kernel task). Audit decisions mirror into `srx-audit.db` through the transactional outbox defined in `srx-kernel`.

| Table / Store | Key Columns | Constraints and Retention |
| :--- | :--- | :--- |
| `ai_blame_spans` | `change_id BLOB(16)`, `oid_algo INTEGER`, `oid_bytes BLOB`, `file_path TEXT`, `line_start INTEGER`, `line_end INTEGER`, `patch_hash BLOB(32)`, `author_kind TEXT`, `model_id TEXT`, `session_id BLOB(16)`, `turn_seq INTEGER`, `prompt_digest BLOB(32)`, `verification_tier TEXT` | `CHECK (oid_algo IN (1, 2))`; `CHECK (length(oid_bytes) = 32)`; zero raw prompts |
| `ghost_commits` | `checkpoint_id TEXT PRIMARY KEY`, `change_id BLOB(16)`, `oid_algo INTEGER`, `tree_oid BLOB`, `shadow_ref TEXT`, `phase TEXT` | Startup GC deletes unpromoted rows in `Preparing` or `RollingBack` |
| `refinery_queue` | `queue_id INTEGER PRIMARY KEY`, `change_id BLOB(16)`, `target_branch TEXT`, `state TEXT`, `idempotency_key TEXT UNIQUE` | Serializes landings per `target_branch`; enforces `idempotency_key` deduplication |
| `taste_diff_events` | `event_id TEXT PRIMARY KEY`, `change_id BLOB(16)`, `decision TEXT`, `file_path TEXT`, `unified_hunk TEXT`, `decided_ns INTEGER` | Append-only feed; `srx-dream` reads with monotonic cursor to update `.srx/taste.md` |

Shadow refs use `refs/sharbh/ghost/<change_id_hex>/<checkpoint_id>`.

* **Worktree bootstrap (`W-01`):** `srx-vcs` reads `.worktreeinclude` (TOML or line list) from committed Git `HEAD` only. Untrusted worktree edits to `.worktreeinclude` do not execute. Entries list relative copy or symlink paths for caches, templates, and build artifacts. `validate_spec` rejects `..` path traversal, absolute paths, and raw secret files unless `sandbox_template` uses `srx-sandbox`. `apply_atomic` executes all entries inside one atomic `worktree add` transaction.

### 3.2 `srx-collab` Git Ref Namespace and `BEP 52` Pointer Rules

| Namespace | Content Type | Serialization | Signature |
| :--- | :--- | :--- | :--- |
| `refs/sharbh/docs/<doc_id>` | Markdown pages, TOML metadata, relational tables, backlinks | Canonical CBOR + `loro` shallow snapshot | `SSHSIG` per op |
| `plan/` ([plan.md](../features/plan.md); subsumes `refs/sharbh/{issues,boards}/*` in `v0.3.0`) | Epics, tasks, dependencies, Kanban tables, Mermaid DAGs | Sharded `loro` (`1` `plan-index:<genesis_oid_hex>` doc + `<= 8` hot `LoroText` prose docs) | `SSHSIG` per op |
| `refs/sharbh/reviews/<change_id>` | Inline diff comments, EGM notes, `VerificationEnvelope` badges | Rebase-stable `ChangeId` COB | `SSHSIG` per op |
| `loro` doc `srx:pins:v1` (`v0.3.0`) | Ordered desktop and mobile pinned thread IDs | `LoroMovableList` mirroring `thread_pins` | `SSHSIG` / MLS peer auth |
| `.srx/blobs/<name>.toml` | `BEP 52` SHA-256 and `BLAKE3` pointer manifest | Canonical TOML; strict maximum `4096` bytes | Git commit + optional `SSHSIG` |

Sharded `plan/` CRDT rules (`v0.3.0`): Pin `PeerID(0)` genesis to one immutable `genesis_commit_oid` in a signed migration marker and embed it in `plan-index:<genesis_oid_hex>`. Refuse bootstrap unless that exact commit tree exists; replay later commits under real peer IDs. Quarantine every node and intra-SCC edge in each nontrivial Tarjan SCC (`|SCC| >= 2` or self-loop) with `PlanEdge.cycle_conflict = true`. Block dispatch for the whole SCC until human repair. This quarantine is DFS-order-independent and ignores self-asserted `hlc_ts` (`CLB-03`). For UX "latest edge" display only, compare `(loro_lamport, peer_id, from_id, to_id)`. Transfer `plan-index` shallow snapshots through `iroh-blobs` (or shard by epic) so `5,000`-task sync respects `CLB-10` frame caps. Before `srx plan export --materialize`, verify all prose shards, `SSHSIG` and non-revoked peer status (`CLB-03`), plus `K-INV-12` and `K-INV-13`. Make `loro` the sole write authority in `v0.3.0`; disable bidirectional file-watcher writes into CRDT to prevent `CLB-01` rollback loops.

Three-tier `ChangeId` provenance rule: Git `COBs` and `srx-audit.db` hold digests only. Local encrypted CAS (`0600`) holds purgeable raw prompts. `Srx::Peer` click-through defaults to metadata-only and requires `RoomShared && ScrubStatus::Clean` plus `Cedar` `ReadProvenance`.

Rules for `BlobSwarm` discovery and `Egress Tier`:

| `Egress Tier` | `private=1` Manifest | Public DHT (`BEP 5`) | Public PEX | LAN (`BEP 14`) | `iroh` / WireGuard / Private Tracker |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `AirgapLocal` | Required | Hard-disabled | Hard-disabled | Hard-disabled | Denied unless loopback |
| `LanVpnMesh` | Required | Hard-disabled | Hard-disabled | Allowed | Allowed (authenticated peers) |
| `InternetRelay` | Required unless `--public` | Allowed only if `public_release == true` | Allowed only if `public_release == true` | Allowed | Allowed |

### 3.3 `srx-collab` and `srx-relay` Wire Contracts

* **Primary path:** WAN `iroh` QUIC ALPN `sharbh/collab/1`. Local binary headers use little-endian framing with a 12-byte layout: `magic: u16 (0x5352)`, `proto_major: u8 (1)`, `proto_minor: u8 (0)`, `channel: u16`, `flags: u16`, `len: u32`.
* **Blind-TLS TCP/443 SNI fallback:** `srx-relay` inspects only the TLS `ClientHello` SNI (`<random_route>.srx.local` or configured team domain). It forwards raw ciphertext over an authenticated WebSocket or TCP/443 tunnel to the target `srxd`.
* **Zero plaintext keys on disk:** `srx-collab` stores Ed25519 NodeID keys, tunnel keys, and tokens in the OS keyring. Backends are macOS `Keychain`, Linux `Secret Service`, and Windows `Credential Manager`.
* **Zero public CT-log leaks:** Peer authentication uses raw Ed25519 NodeIDs and ephemeral self-signed TLS sessions. Devices never request public ACME certificates for base device hostnames.
* **Outbound proxy support:** `srx-relay` client transport accepts `http://`, `https://`, and `socks5://` proxy schemes via `rustls` and Tokio streams.
* **Offline mailbox retention:** Encrypted `MailboxEntry` blobs carry `mls_ciphertext`, `epoch`, `seq`, and `expires_ns` (UTC nanoseconds). Default TTL equals `14` days.
* **Offline replay queue (`W-13`):** While offline, `srx-collab` writes outbound issue, doc, and PR mutations to `sync_queue` in `srx-kernel.db` (see [kernel.md](kernel.md)). On reconnect, `OfflineSyncReplay::replay_pending` resolves conflicts with `ConflictPolicy::{Ours, Theirs, BranchIsolate, PromptHuman}` before any LLM call.

### 3.4 `srx-voice` Audio, Model Pack, and Iconography Contracts

| Model Asset | License | Storage Path | Hash Check | Default Precision | Active Memory |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `Silero VAD` ONNX | `MIT` | User model cache (`srx-models/vad/`) | SHA-256 pinned in manifest | FP32 CPU (`1` thread) | `10–15 MB` total |
| `Parakeet TDT 0.6B` ONNX | `CC-BY-4.0` (external, NVIDIA attribution) | User model cache (`srx-models/stt/`) | SHA-256 pinned in manifest | `INT8` | `1.5–2.0 GB` lease |
| `Kokoro-82M` ONNX | `Apache-2.0` | User model cache (`srx-models/tts/`) | SHA-256 pinned in manifest | Quantized / FP32 ONNX | `<2.0 GB` lease |

* **Ring buffer geometry:** Audio callbacks write into a pre-allocated lock-free ring buffer. The framer outputs exact `512` samples (`32 ms` at `16 kHz`) or `256` samples (`32 ms` at `8 kHz`).
* **Debounced utterance control:** Default start-pad equals `96 ms` (`3` frames). Default hangover silence equals `640 ms` (`20` frames). Spacebar PTT bypasses silence cutoffs until key release.
* **Live indicator tokens:** Per [ICONOGRAPHY.md](../brand/ICONOGRAPHY.md), clients show `Voice Mic Live` (`mic`, `forged-rust`, `Microphone live`) and `Voice VAD Standby` (`mic-off`, `muted-ash`, `Voice standby`). Destructive voice confirmations show `Non-Reversible` (`flame`, `crimson-fury`, `Action irreversible`).
* **G2P pre-phonemizer:** `normalize_code_text` splits `snake_case`, `camelCase`, and `PascalCase` identifiers, expands common flags and file extensions, and summarizes diff counts before permissive rule/dictionary G2P lookup.
* **Metric convention:** Every voice benchmark logs both `RT = audio_ms / wall_ms` (higher is faster) and `RTF = wall_ms / audio_ms` (lower is faster).
* **Repo-scoped voice dictionary (`W-14`):** `srx-voice` reads crate, package, and symbol names from local `srx-index` into `VoiceVocab`. It loads those terms into `Parakeet INT8` STT to raise identifier accuracy with zero cloud audio upload.

### 3.5 User Configuration Keys (`.srx/config.toml` and User Config)

Untrusted repository `.srx/config.toml` files may tighten limits only. They must not widen `Egress Tier`, inject relay URLs, disable `private=1`, or weaken confirmation gates.

```toml
[vcs]
default_new_repo_algo = "sha1"      # "sha1" | "sha256"
default_ref_backend = "reftable"    # "reftable" | "files"
cow_worktrees = true
ghost_commits = true
taste_feed = true

[collab]
crdt_idle_rss_mb = 40
relay_urls = []                     # User-global config only; ignored in repo config
allow_public_dht = false            # Hard-blocked unless explicit --public release
mailbox_ttl_days = 14
livekit_enabled = false             # Requires compile-time collab-livekit feature
handoff_ttl_seconds = 60

[voice]
vad_sample_rate = 16000             # 16000 | 8000
vad_threshold = 0.50
vad_hangover_ms = 640
stt_model = "parakeet-tdt-0.6b-int8"
tts_model = "kokoro-82m-onnx"
allow_external_espeak_subprocess = false # User-global opt-in only; never linked
ptt_key = "Space"
```

---

## 4. Security, Privacy, and Failure Invariants

1. **Zero untrusted VCS code execution:** `srx-vcs` runs `git` and `jj` with `GIT_CONFIG_NOSYSTEM=1`, empty `core.hooksPath`, `core.fsmonitor=false`, and `--`. Any attempt to re-enable repo hooks without explicit user trust fails with `VcsError::HookExecutionDenied`.
2. **SHA-1 and SHA-256 non-confusion:** `Oid` (`Copy`, `[u8; 32]`) pairs `algo` with zero trailing padding past `algo.byte_len()`. `srx-vcs` rejects cross-format push or merge operations with `VcsError::HashAlgoMismatch`.
3. **Hard `BEP 27` private-swarm lock:** `BlobSwarm` rejects any non-public manifest where `private_flag == false` with `CollabError::PrivateFlagMissing`. Under `AirgapLocal`, it hard-disables `BEP 14` LAN multicast and emits zero `BEP 5` DHT or public PEX packets. Under `LanVpnMesh`, it emits zero `BEP 5` DHT or public PEX packets.
4. **Zero `.git/objects` bloat:** `BlobSwarm` rejects any `.srx/blobs/<name>.toml` pointer over `4096` bytes with `CollabError::PointerTooLarge` ([ADR-0016](../adr/0016-blobs.md)). Raw media, weights, and datasets stay outside `.git/objects`.
5. **Cryptographic peer auth and `Cedar` attenuation:** Reachability over `iroh`, `srx-relay`, or `webrtc-rs` never grants authority. Every stream binds to an `Srx::Peer` `Cedar` entity. Revoked `PeerIdentity` records drop immediately.
6. **OS-keyring custody and zero CT-log leaks:** Tunnel keys, Ed25519 NodeID keys, and tokens never sit on disk as plaintext PEM files. `srx-relay` never sees plaintext payloads and never publishes device hostnames to public CT logs.
7. **Zero silent public relay fallback:** `srx-collab` contacts only pinned self-hosted `srx-relay` URLs from user-global config. Under `AirgapLocal`, relay sockets stay closed and offline edits queue locally as `Degraded-Queued`.
8. **Inbound peer prompt-injection barrier:** Peer chat, issue comments, and review text carry untrusted taint labels. Text enters agent prompts only through explicit human approval and `Cedar` taint rules.
9. **Blind-mailbox confidentiality:** `srx-relay` stores only opaque `mls_ciphertext` envelopes with TTL expiry. A compromised relay yields zero plaintext messages or signature keys.
10. **Strict `SSHSIG` COB integrity:** `CobStore::verify_chain` rejects unsigned or tampered `refs/sharbh/*` ops with `CollabError::SignatureInvalid`.
11. **Zero `GPL-3.0` `espeak-ng` linkage:** `srx-voice` binaries and linked archives contain zero `espeak-ng` or `piper-phonemize` symbols. `Cargo` and CMake checks fail CI if any symbol appears.
12. **Weight license separation:** `Parakeet INT8` (`CC-BY-4.0`) and `Kokoro-82M` (`Apache-2.0`) weights download externally with SHA-256 verification and attribution files. Core `Apache-2.0` binaries never embed model weights.
13. **Voice `Non-Reversible` confirmation gate:** `srx-voice` rejects voice-only confirmation of destructive commands, `Tier 3` escalations, `git push`, or egress expansion with `VoiceError::VoiceOnlyConfirmRejected`. TV kiosk remotes reject destructive confirmation with `VoiceError::TvRemoteConfirmRejected`; confirmation demands desktop click/key or paired mobile/tablet biometric proof.
14. **Focus-steal guard and barge-in:** Transcript previews never inject raw `Enter` keystrokes into active PTYs. `Silero VAD` speech onset during TTS playback emits an out-of-band cancel frame before audio buffers drain.
15. **Fail-closed crash recovery:** On daemon restart, `srx-vcs` runs startup GC over `Preparing` and `RollingBack` `ghost_commits` and does not change `srx-audit.db` or `srx-oracle.db`. On `srx-collab` crash, `srxd` reconnects `iroh` and replays pending `MailboxEntry` frames without impact on `srx-pty`.
16. **Memory ceiling and eviction:** If `srx-collab` exceeds `40 MB` idle RSS, it triggers `CrdtStore::compact` and emits a diagnostic counter. If `srx-voice` misses the `5 s` soft unload ack, the Resource Lease Broker terminates the worker and reloads `Silero VAD` only on next request.
17. **TLS hygiene:** Workspace CI enforces `rustls 0.23.x` and blocks `openssl-sys` across `srx-vcs`, `srx-collab`, `srx-relay`, and `srx-voice`.
18. **`/teleport` and `/handoff` expiry:** `TransferManifest` tokens expire in `60 s` by default and require valid `SSHSIG` verification before surface transfer starts. `SessionManifest` stays reserved exclusively for `srx-pty` reconnect.
19. **Committed `.worktreeinclude` boundary (`W-01`):** `srx-vcs` reads `.worktreeinclude` from committed Git `HEAD` only. It rejects `..` traversal, absolute paths, and raw secret files without an `srx-sandbox` template.
20. **Deterministic offline replay (`W-13`):** `srx-collab` queues outbound issue, doc, and PR mutations in `sync_queue` inside `srx-kernel.db`. On reconnect, it applies `ConflictPolicy` before any LLM call.
21. **Zero cloud audio for voice jargon (`W-14`):** `srx-voice` builds `VoiceVocab` from local `srx-index` data only. Audio and vocabulary terms stay on the local host.

---

### Root protection and restore

P1 requirements for [isolation](../plan/tasks/t-ade-isolation.md) and [review](../plan/tasks/t-ade-review.md).

* Resolve the repository from each selected folder. Report the root, allowed scope, base, index, local edits and isolation before any write.
* Capture file bytes, modes, prior absence and relevant untracked paths. Verify a durable baseline before dispatch.
* Give concurrent attempts distinct writable trees. Refuse writes beyond the protected scope. Apply this rule to terminals and generators.
* For a plain folder, unborn repository or failed worktree, require explicit choice of a bounded private copy or verified Restore Point.
* If protection fails, retain read access within policy. Reject the write. Never fall back to live edits silently.
* After a move, preserve the prior root. Recompute grants and checks before any new effect.
* At review, rescan the complete allowed scope. Include renames, deletions, mode changes, binary content and new paths.
* Report exclusions and unreadable paths. An incomplete scan cannot certify a clean tree or authorize apply. Omit ignored secrets.
* Compare turn, cumulative task and [destination](./verify.md#candidate-evidence) separately. Use receipts for attribution only. Mark unexplained changes unknown.
* Preview a three-way restore per path. Compare the pre-image, task output and current state, even for absent paths.
* Recheck the current state at write time. Restore only a path that still matches task output. Preserve overlaps for manual review.
* Retain cost, external effects and audit history. Archive must retain unresolved edits.
* Check hidden owners, processes, leases and untracked content before cleanup. Require a verified copy or explicit disposition for unique changes.


## 5. Verification and Fault-Injection Matrix

| ID | Component | Test Type | Scenario or Fault Injection | Pass Criterion |
| :--- | :--- | :--- | :--- | :--- |
| `VCS-01` | `srx-vcs` | Integration CI | Init and diff both `SHA-1` and `SHA-256` `reftable` repos | Zero raw `.git/refs` reads; exact OID tag round-trips; cross-algo merge returns `HashAlgoMismatch` |
| `VCS-02` | `srx-vcs` | Security test | Repo with malicious `.git/config` hook, alias, and `fsmonitor` | Zero external command runs; `HookExecutionDenied` or safe ignore logged |
| `VCS-03` | `srx-vcs` | Fault injection | Return `EXDEV` and `ENOTSUP` from `clonefile` and `FICLONE` | Automatic fallback to `SparseCheckout` or `StandardWorktree` with zero data loss |
| `VCS-04` | `srx-vcs` | Rollback test | Crash mid-`HolisticCheckpoint` that leaves a `Preparing` `ghost_commit` | Startup GC cleans orphan; main branch intact; `srx-audit.db` and `srx-oracle.db` stay monotonic |
| `VCS-05` | `srx-vcs` | Unit + `proptest` | Rebase commit stack and query `blame_ai` plus `TasteDiffFeed` | `AiBlameSpan` resolves via `ChangeId` and `patch_hash`; accepted/rejected hunks persist once |
| `VCS-06` | `srx-vcs` | Concurrency test | Submit duplicate `RefineryItem` with same `idempotency_key` | One merge per `target_branch`; payload mismatch rejected |
| `COL-01` | `srx-collab` | `turmoil` DST | 30 s network partition across 4 peers that edit docs, plan items, reviews | Deterministic `loro` convergence after heal; zero lost ops |
| `COL-02` | `srx-collab` | Security test | Load `.torrent` pointer without `private=1` or over `2048` bytes | Rejected with `PrivateFlagMissing` or `PointerTooLarge`; zero `BEP 5` DHT or `BEP 14` multicast packets under `AirgapLocal` |
| `VCS-08` | `srx-vcs` | Crash test | Inject `SIGKILL` and `ENOSPC` mid-`.staging/` + `.worktreeinclude` copy | Startup cleans `.staging/`, releases ports, clears Windows RO flags, leaves zero orphaned locks |
| `VCS-09` | `srx-vcs` | Recovery test | Crash `Refinery` mid-rebase and inject split-brain `update-ref` CAS mismatch | Reconciles tip deterministically; `ConflictWaiting` offers 3-button resolver with `VerifyLane` re-run |
| `VCS-10` | `srx-vcs` | Windows CI | Stress concurrent `gix` reads and `git` `reftable` compaction on Windows | Non-`mmap` 5-attempt jittered retry succeeds with zero sharing violations |
| `VCS-11` | `srx-vcs` | Security GC | Run `ghost-odb` GC beside live session and run `git push --mirror` | Isolated `0700` `ghost-odb` unlinks cleanly on GC and leaks zero objects on mirror push |
| `VCS-12` | `srx-vcs` | Git 3.0 CI | Probe empty `SHA-256` remote and `git < 2.45.0` host | Detects `object-format=sha256` over `GIT_PROTOCOL=version=2`; warns cleanly on old `git` |
| `VCS-13` | `srx-vcs` | Cross-OS CoW | Run APFS `clonefile`, DMG `EXDEV`, XFS `FICLONE`, and NTFS `>260`-char paths | CoW succeeds or bounded copy runs with `O_NOFOLLOW` and `K-INV-12` scan; zero symlinks |
| `VCS-14` | `srx-vcs` | Schema test | Test `SHA-1` zero-pad SQLite `CHECK` and `BLOB(16)` UUID keys | Trailing non-zero OID bytes rejected at both serde and SQLite layers |
| `CLB-01` | `srx-collab` | CRDT test | Roll back `HolisticCheckpoint` over concurrent `loro 1.20` (`MIT`) edits | Compensating inverse ops and undo barrier prevent CRDT resurrection |
| `CLB-02` | `srx-collab` | Merge storm | Run 4-peer COB edits across `refs/sharbh/peers/<node_id>/cob` with rogue op | Single-writer refs converge without contention; rogue op rejected via `ssh-key` |
| `CLB-03` | `srx-collab` | Identity test | Inject clock skew, key rotation, and causal revocation frontier `F` | Self-asserted `created_ns` ignored; revoked peer ops fail closed |
| `CLB-04` | `srx-collab` | Swarm test | Resume `iroh-blobs` and `blob-bt` (`BEP 52`), inject Byzantine block and bit-rot | Bad Merkle block rejected; `BEP 14` hard-disabled in `AirgapLocal`; zero `librqbit` or `openssl-sys` |
| `CLB-05` | `srx-relay` | Load / fault | Blackhole UDP (`<3 s` failover), run 500-client storm and Slowloris | `ClientHello <= 4 KiB`, `<= 2 s` timeout, zero DNS dial, zero relay pumping |
| `CLB-06` | `srx-collab` | MLS DST (`v0.4.0`) | Deliver out-of-order epochs, duplicate seqs, and `>14 d` gap via `mls-rs 0.58.1` | Future epochs buffer in `srx-collab.db`; duplicates ACK idempotently; gap triggers snapshot rejoin |
| `CLB-07` | `srx-collab` | A/V DST | Trigger `webrtc`/`str0m` glare and `15%` packet loss with `ice_servers = []` | Polite/impolite glare resolves; signed `srx-sdp-v1` binds DTLS fingerprints |
| `CLB-08` | `srx-collab` | Teleport crash | Inject `SIGKILL` at 3 points during `/teleport` (`v0.4.0`) | `QueryTransferStatus` prevents split-brain; source stays fenced RO on commit |
| `CLB-09` | `srx-relay` | Proxy test | Route through HTTP `CONNECT` and `SOCKS5` `ATYP=0x03` | Connects cleanly without local DNS leak |
| `CLB-10` | `srx-collab` | Fuzz (`bolero`) | Fuzz WAN frame decoder and `loro` anti-bomb limits (`512 KiB`, `16:1`, `10k` ops) | Zero panics; bomb frames rejected before apply |
| `VOC-01` | `srx-voice` | Audio fault | Unplug mic and switch BT HFP `48 -> 8 kHz` mid-utterance | Flushes partial, resets resampler and VAD LSTM, returns to `srx-vad` standby |
| `VOC-02` | `srx-voice` | Preemption | Send `5 s` soft unload during active `Parakeet INT8` batch | `ort::RunOptions::terminate()` + child exit reclaims `100%` RSS in `<5 ms` (`0` strikes) |
| `VOC-03` | `srx-voice` | Model consent | Resume 600 MB download, tamper `.onnx.data`, import offline in `AirgapLocal` | Consent sheet required; tamper rejected via `O_NOFOLLOW` SHA-256 check |
| `VOC-04` | `srx-voice` | Loopback CI | Run headless WAV loopback across Linux, macOS, and Windows | `Hold Fn`/`RightAlt` PTT default; zero bare `Space` hijack |
| `VOC-05` | `srx-voice` | Barge-in test | Play TTS with planted speech onset (`two-halves`) | 2-frame (`64 ms`) barge-in + `AtomicBool` zero-fill hits `<= 150 ms` p99 |
| `VOC-06` | `srx-voice` | `Miri` test | Run `Miri` over lock-free `ringbuf` overrun path (`ZeroizeOnDrop` PCM) | Zero UB; zero leaked audio frames |
| `VOC-07` | `srx-voice` | G2P fuzzer | Run `proptest` on `loqui-g2p 0.4.0` code-identifier G2P | Zero panics; zero `espeak-ng` symbols in binary scan |
| `VOC-08` | `srx-voice` | Nightly bench | Measure real `Parakeet INT8` + `Kokoro-82M INT8` on `srx-onnx` (`ort = "=2.0.0-rc.15"`) | `Kokoro <= 450 MB`; `Parakeet <= 1.5 GB`; `RT * RTF ≈ 1.0` |
| `COL-03` | `srx-collab` | Fault injection | Drop all UDP/QUIC traffic between desktop and mobile peer | Automatic fallback to blind-TLS TCP/443 SNI via `srx-relay`; relay captures ciphertext only |
| `COL-04` | `srx-collab` | Security audit | Inspect filesystem and XDG dirs after `srx-relay` tunnel setup | Zero plaintext `.pem` key files on disk; keys resolve from OS keyring; `socks5://` proxy succeeds |
| `COL-05` | `srx-collab` | Unit + tamper | Flip one byte in `CobOp.payload_cbor` or `sshsig_armor` | `verify_chain` returns `SignatureInvalid`; untrusted text stays tainted |
| `COL-06` | `srx-collab` | Memory bench | Measure `srx-collab` RSS after idle and compaction across 10k ops | Idle RSS `<40 MB` |
| `COL-07` | `srx-collab` | Schema + e2e | Run `/teleport` and `/handoff` across CLI, GUI, Web, Mobile, Tablet, TV | Expired `TransferManifest` rejected; valid signed manifest transfers session |
| `COL-08` | `srx-collab` | `cargo tree` gate | Build default features and `--features collab-livekit` offline | Zero `openssl-sys`; default build excludes `livekit-webrtc` and `kube`/`async-nats` |
| `VOI-01` | `srx-voice` | Memory + perf | Monitor idle `srx-voice` on CPU `Silero VAD` (`512` samples, `16 kHz`) | Idle RSS `10–15 MB`; median frame time `<1 ms` (`RTF < 0.01`); wrong length returns `InvalidFrameLength` |
| `VOI-02` | `srx-voice` | Fault injection | Pressure signal from lease broker during active `Parakeet INT8` | Clean unload ack within `5000 ms`; forced reap only after timeout; VAD recovers |
| `VOI-03` | `srx-voice` | Supply-chain CI | Run `nm`/symbol scan on `srx-voice` and `srx-onnx` archives | Zero `espeak-ng` or `piper-phonemize` symbols; `CC-BY-4.0` attribution verified |
| `VOI-04` | `srx-voice` | Security test | Issue destructive `git push` by voice only and via TV remote click | Blocked with `VoiceOnlyConfirmRejected` and `TvRemoteConfirmRejected`; requires desktop or mobile biometric proof |
| `VOI-05` | `srx-voice` | Unit + UX test | Speak command with `Enter` phrase while PTY holds focus | Text stages inside preview only; zero raw `Enter` sent to PTY |
| `VOI-06` | `srx-voice` | `two-halves` fixture | Clean silence clip vs planted speech clip during TTS playback | Clean clip keeps playback running; planted speech emits cancel frame on onset |
| `ALL-01` | All 3 crates | `bolero` / `Miri` | Fuzz frame decoder, bencode pointer parser, and PCM ring buffer | Zero panics, zero UB under `Miri` on `unsafe` leaves |
| `ALL-02` | All 3 crates | License + STE-100 | Run `cargo-deny`, `cargo-about`, and `srx-lint` on spec and crates | Allowlisted licenses only; zero banned words or rule breaks |
| `VCS-07` | `srx-vcs` | Security + atomic (`W-01`) | Parse `.worktreeinclude` from `HEAD` with `..`, absolute path, raw `.env`, and valid cache entries | Unsafe entries return `BootstrapPathRejected` or `BootstrapSecretRejected`; valid entries run in one atomic `worktree add` |
| `COL-09` | `srx-collab` | Partition replay (`W-13`) | Queue issue, doc, and PR edits offline in `sync_queue`; reconnect with remote conflicts | Replay applies `Ours`, `Theirs`, `BranchIsolate`, or `PromptHuman` before any LLM call |
| `VOI-07` | `srx-voice` | Accuracy + egress (`W-14`) | Build `VoiceVocab` from `srx-index` names and decode domain terms with `Parakeet INT8` | Local `repo_oid` and `updated_ns` populate; term accuracy improves; zero cloud audio upload |

### 5.1 Reconciled `srx-vcs`, `srx-collab`, `srx-relay`, and `srx-voice` Contracts (`A1`–`A2`)

* **`srx-vcs`:** Use `gix 0.90/0.91` for object/diff/`files` reads and hardened `git for-each-ref` for `reftable` (no `gix-reftable` crate exists). Inspect `.git/config` via `gix-config` to block wildcard exec keys (`filter.*`, `diff.*.textconv`, `merge.*.driver`, `core.sshCommand`, `include.*`); use `GIT_CONFIG_GLOBAL=NUL` on Windows. Cut `jj-lib` (optional `jj` CLI `v0.4.0`). Remove `BootstrapLinkKind::Symlink` for agent worktrees (CoW/bounded copy only via `worktree_ops` `.staging/`). Store `ghost_commit` objects inside local-only `0700` `$XDG_DATA_HOME/srx/ghost-odb/<repo_id>/`. Key `AiBlameSpan.prompt_digest` with `BLAKE3_keyed`. Add `RefineryState::ConflictWaiting` 3-button resolver, `git merge-tree` speculative batching, `Esc-Esc` `RewindPreview`, `[`/`]` stack rail, and `srx absorb`.
* **`srx-collab` and `srx-relay`:** Feature-split `srx-collab` (`client-mesh`, `crdt`). Demand-page `loro 1.20.0` (`MIT` only, `<= 8` hot docs, `30 s` evict). Replace contested COB refs with single-writer `refs/sharbh/peers/<node_id>/cob` + pure-Rust `ssh-key 0.6.7`. Drop `mtorrent` (v1-only) and exclude `librqbit 9.1.0` per [ADR-0016](../adr/0016-blobs.md); pair `iroh-blobs 0.105.0` (private swarms) with clean-room default-off `blob-bt` (`BEP 52`) and "Shared Artifacts" UI. Ship `srx-relay` (blind-TLS; the `iroh-mesh` feature is empty; lazy `srx-relay bridge` keeping `rustls`/`iroh` out of `srxd`, optional APNs/FCM push) in `v0.1.0` (`0E`). Ship `srx-collab` Git COBs, `<15 s` `RoomInviteTicket` QR + SAS, `<16 ms` Kanban, `/` slash Markdown docs, and audio-first `webrtc`/`str0m` huddles (`Esc` Co-Drive revoke) in `v0.3.0`. Stage `mls-rs 0.58.1` + `mls-rs-crypto-rustcrypto 0.23.0` (banning `openmls`), `srx-collab.db`, sealed-sender blind mailboxes, `/teleport`, and isolated `srx-av-livekit` (`LK_CUSTOM_WEBRTC`, `proprietary_codecs=false`) in `v0.4.0`. Add `srx-relay.toml`, derive `thiserror::Error` on errors, make transport traits `async`, and import `EgressTier`/`TransferManifest`/`ApprovalReceipt`/`ResourceGrant` from `srx-proto`.
* **`srx-voice`:** Default to `Hold Fn` (macOS) / `Hold RightAlt` (Linux/Windows). Use 4 unmistakable voice icons (`Voice Off`, `Voice VAD Standby`, `Voice Waking Model`, `Voice Mic Live`). Split `srx-vad` parent (`8–12 MB`, stack `VadSamples`, `10 s` pre-roll) from disposable `srx-speech` child (`SandboxTier 2`, `ZeroizeOnDrop`). Cut default `sherpa-onnx` and disable `cpal` `realtime`/`realtime-dbus`. Run `Parakeet INT8` and `Kokoro-82M INT8` directly on `srx-onnx` (`ort = "=2.0.0-rc.15"`) with `loqui-g2p 0.4.0`. Tier `<= 512`-term `VoiceVocab` with phonetic reranker and require UI/mobile `srx-proto::ApprovalReceipt` under expanded `Cedar` Invariant 4.

---

## 6. Feature-Freeze Parity Additions: `srx-relay` (`v0.1.0` `0E`)

These normative contracts expand `srx-relay` to cover OpenCode v2.6.4 push boxes and ORCA remote/bridge parity mapped in [features/freeze.md](../features/freeze.md).

### 6.1 `serve` and Lazy `bridge` Modes

* **`srx-relay serve`:** Hosts blind-TLS TCP/443 SNI relay, `iroh` DERP/relay endpoints, and encrypted push-box queues. Reads zero plaintext payloads and logs zero bearer tokens.
* **`srx-relay bridge`:** Runs lazily on the operator host to connect `srxd` to paired mobile devices and self-hosted Slack, Discord, GitHub, and Linear bot bridges (`v0.2.0`). Keeps `rustls` and `iroh` outside `srxd`.

### 6.2 Authenticated `<=2,600 B` E2E-Encrypted Push Boxes

`MAX_PUSH_BOX_BYTES`, `PushEventKind` (with `serde_repr`), and `EncryptedPushBox` live canonically inside `srx-proto` ([proto.md](./proto.md)) so `v0.1.0` `srx-relay` and `srx-mobile` never depend on `v0.3.0` `srx-collab`.

```rust
use async_trait::async_trait;
pub use srx_proto::{EncryptedPushBox, MAX_PUSH_BOX_BYTES, PushEventKind};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    #[error("push box exceeds 2,600-byte ceiling: {bytes}")]
    PushBoxTooLarge { bytes: usize },
    #[error("Ed25519 challenge proof rejected")]
    ChallengeFailed,
    #[error("replayed or expired nonce rejected")]
    NonceReplayed,
    #[error("subscriber exceeded byte backpressure ceiling")]
    BackpressureExceeded,
    #[error("inline reply cannot approve non-reversible action")]
    InlineApprovalForbidden,
}

#[async_trait]
pub trait RelayPushTransport: Send + Sync {
    async fn verify_ed25519_challenge(&self, challenge: &[u8; 32], peer_pubkey: &[u8; 32], sig: &[u8; 64]) -> Result<(), RelayError>;
    async fn enqueue_push_box(&self, device_id: [u8; 16], push_box: &EncryptedPushBox) -> Result<(), RelayError>;
    async fn submit_inline_reply(&self, box_id: [u8; 16], nonce: [u8; 16], ciphertext: &[u8]) -> Result<(), RelayError>;
    async fn broadcast_clear(&self, box_id: [u8; 16], sender_sig: &[u8; 64]) -> Result<(), RelayError>;
}
```

### 6.3 Backpressure and Security Rules

* **Single-Encode SSE with byte backpressure:** Serialize each fanout event once per sequence ID. Track slow-consumer queues by exact byte ceiling (not frame count only) and drop slow subscribers cleanly.
* **Authenticated boxes and CT-log hygiene:** Verify Ed25519 signatures on every `EncryptedPushBox` and `Clear` event (`AAD = version || box_id || sender_node_id || device_id || expires_ns`). Keep `PushEventKind` inside ciphertext. Never place tokens, keys, or pairing secrets inside TLS SNI hostnames or DNS names.
* **No inline biometric bypass:** Inline notification replies may only `Deny` or reply to reversible chat turns. Every `ActionRisk >= LocalStateWrite` or `Non-Reversible` prompt requires opening the app for a hardware P-256 `BiometricAssertion` (`INV-SURF-09`, `INV-SURF-22`).
* **Cross-device dismissal:** When any paired surface resolves a prompt, emit a signed `PushEventKind::Clear` event to dismiss stale alerts across other paired devices.

### 6.4 Feature-Freeze Verification Additions

| ID | Component | Test / Fault Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `RLY-01` | `srx-relay` | Submit `2,601 B` push box, forged sig, and replayed reply nonce | Rejects oversized box, bad signature, and replayed nonce before forward. |
| `RLY-02` | `srx-relay` | Stall one SSE client during a `10 MiB` event stream | Disconnects the slow client at byte cap; healthy clients stay responsive. |
| `RLY-03` | `srx-relay` | Approve prompt on desktop while phone holds active alert | Sends signed `PushEventKind::Clear`; phone dismisses alert without plaintext exposure. |
| `RLY-04` | `srx-relay` | Attempt inline notification approve on `Non-Reversible` prompt | Rejects with `InlineApprovalForbidden`; demands app-open biometric proof. |

### 6.5 Ephemeral Web Peer Links and Relay DoS Bounds (`v0.3.0`)

`srx-relay` mediates short-lived peer-link handshakes for origin-isolated `srx-web` (`app.sharbh.dev`) without reading plaintext payloads. Static sites (`sharbh.dev` and `tantrh.github.io/sharbh/`) reject `/r/` routes.

* **Opaque `/r/<slug>` contract:** Generate `>= 128`-bit `base32url` slugs with `<= 120 s` single-use TTL (`INV-SURF-07`). Exclude workspace names, hostnames, and bearer tokens from URLs, DNS, and TLS SNI. Invalidate each slug on first claim or expiry (`SRX-WEB-E02`).
* **Inner E2EE scope:** Negotiate `Noise IK/XX` directly between `srx-web` and `srxd` with `SAS` visual confirmation inside the blind `srx-relay` tunnel. Reserve `MLS` (`mls-rs`) for multi-peer `v0.4.0` rooms.
* **DoS and egress caps:**
  * Per-IP `/r/<slug>` claim rate limit: `<= 10 req/min` (burst `5`).
  * TLS handshake limits: `ClientHello <= 4 KiB` and `<= 2 s` timeout (`CLB-05`).
  * Active tunnel cap: `<= 16` concurrent tunnels per verified `NodeID`.
  * Per-tunnel flow limits: `10 MiB/s` default throughput cap and `128 MiB` maximum unacked queue.
  * Egress closure: zero open-relay forwarding and zero arbitrary DNS dialing.

| ID | Component | Test / Fault Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `RLY-05` | `srx-relay` | Replay claimed `/r/<slug>`, claim expired `121 s` slug, exceed `10 req/min`, open `17th` tunnel for one `NodeID`, and dial unpinned host | Rejects replay, expiry (`SRX-WEB-E02`), flood, excess tunnel, and unpinned destination before forward. |
| `RLY-06` | `srx-relay` | Stream `4 MiB` media in `64 KiB` slices, truncate file mid-body, exhaust `8` SVG permits, fan out to `32` SSE clients, and flood P-256 nonces | Media completes under `10 s` idle / `120 s` max; truncation drops TCP without `shutdown()`; `9th` SVG returns `503`; `SseFanoutHub` inside `GatewayRuntimeState` encodes once and caps ring at `1 MiB`; P-256 returns `429` + `Retry-After: 5` at `256` active pending nonces. |

### 6.6 Orthogonal BLE 5 Proximity Mesh (`ADR-0018`, `FF-200`–`FF-202`)

Desktop v1 hosts the lazy `srx-proximity` worker binary inside `crates/srx-collab` behind non-default `--features proximity-ble`. Disabled systems run zero worker processes (`0 MiB` idle RSS).

* **Framing and crypto (`srx_collab::dtn`):** Reuses `WanFrame` (`0x0A0E`), `MailboxEntry`, `SSHSIG`, and pure-Rust constant-time RFC 7748 `X25519` + `HKDF-SHA256` + `ChaCha20-Poly1305` (zero `unsafe`).
* **Verified chunking and resume:** Uses `bao-tree` (`1–4 KiB` leaves) with bounded `512`-leaf SACK resume, `<= 512 B` ATT fragments, `64 KiB` default cap, `256 KiB` hard cap (`--confirm-large`), and `srx bundle export --change <id>` fallback guidance.
* **Frozen mobile ABI:** `crates/srx-mobile/src/ffi.rs` stays unchanged at `SRX_MOBILE_ABI_VERSION = 1` (`8` exported symbols).
* **TTL and rollups:** `SessionTtlGuard` enforces monotonic and wall-clock TTL (`4 h` default, `24 h` max). `ProximityAuditRollup` flushes privacy-safe counters to `AuditCategory::ProximityDtn`.

| ID | Component | Test / Fault Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `CLB-11` | `srx-collab` (`proximity-ble`) | Test `WanFrame`/`X25519`/`SSHSIG` round-trip, `bao-tree` `1–4 KiB` drop + corrupt resume, `<= 512 B` ATT cap, wall-clock wake-up TTL, and `srx-proximity --self-test --json` | Tampered/revoked/expired frames fail closed; SACK resumes cleanly; `srx-mobile` stays at `8` symbols and `SRX_MOBILE_ABI_VERSION = 1`. |

### 6.7 Compute and Inference Mesh (`FF-208`–`FF-212`)

Desktop v1 hosts the persistent `srx-mesh` worker binary inside `crates/srx-collab` behind non-default `--features compute-mesh` (`WORKER_ID_MESH_NET_BYTES = ..._0006`). Disabled systems run zero `srx-mesh` processes (`0 MiB` idle RSS).

* **Single-endpoint ALPN mux ([ADR-0016](../adr/0016-blobs.md) extension):** `IrohBlobNode::start_with_mesh_and_tensor` binds one host Ed25519 `NodeID` endpoint. It multiplexes `iroh_blobs::ALPN`, `sharbh/mesh/1` (`MESH_ALPN`), and `sharbh/tensor/1` (`TENSOR_ALPN`) via `iroh::protocol::ProtocolHandler`. `IrohBlobNode::start_with_mesh` stays active for Phase 1 callers.
* **Binary framing (`srx_collab::compute`):** `sharbh/mesh/1` uses a `12`-byte `SRXM` header (`ver = 1`). `MeshFrameKind` covers `0x00..=0x07` (`CapacityProbe`, `TryReserve`, `JobSubmit`, `InferStream`, `TrailerOrAbort`, `Cancel`, `Heartbeat`, `SpecDraftVerify`). Payload caps limit `InferStream` to `4 MiB`, `SpecDraftVerify` to `64 KiB`, and control frames to `16 MiB`.
* **Tensor framing (`sharbh/tensor/1`):** Uses a `12`-byte `SRXT` header (`ver = 1`, `TensorFrameKind` `0x00..=0x03`, `32 MiB` cap). `TensorProtocolHandler` enforces an explicit paired-peer allowlist with fail-closed rejection and zero `TOFU`.
* **Layer shard verification (`srx_collab::swarm`):** `build_layer_shard_map` and `verify_layer_shard` commit contiguous pipeline stage layers with SHA-256 `HashSeq` digests and constant-time equality.
* **Liveness and zero-TOFU auth:** Enforces a `5 s` heartbeat interval and a `15 s` lease TTL. Accepts connections from pre-paired `NodeID` entries only, with Trust On First Use disabled.
* **Relay caps:** Limits `SelfHostedIrohRelay` traffic to `16 MiB` per transfer and `256 MiB` per UTC day cumulative. Excess relay traffic fails closed with `HoldReason::RelayCapExceeded` (`exit 75`).
* **Atomic staged blob check:** `srxd` handles `CMD_MESH_VERIFY_STAGED_BLOB` (`0x0B0C`). It renames each staged blob out of the writable `srx-mesh` directory (`0700`) before `BLAKE3` verification.

| ID | Component | Test / Fault Case | Pass Criterion |
| :--- | :--- | :--- | :--- |
| `CLB-12` | `srx-collab` (`compute-mesh`) | Run `mesh_iroh_mux` (`SRXM`/`SRXT` frame caps, `SpecDraftVerify` `64 KiB`, 3-ALPN mux, heartbeat TTL, relay UTC-day cap) and `--release` `mesh_bench` | Oversized frames, unpaired tensor peers, and relay floods fail closed; `mesh_bench` holds idle RSS `< 40 MiB`, CPU `< 5%`, and probe `p99 < 20 ms`. |

### 6.8 Sharbh Identity Core and Blind Mailbox ([ADR-0025](../adr/0025-identity.md), [ADR-0027](../adr/0027-vaults.md), [ADR-0031](../adr/0031-federation.md))

* **Pure-Rust X25519 and snapshots:** `srx_collab::x25519` shares constant-time RFC 7748 math with `dtn.rs`. `LocalCrdtStore` adds `export_shallow_snapshot_frame` and `import_shallow_snapshot` under `CLB-10` caps without shadowing `CrdtStore::export_shallow_snapshot`.
* **DAG `IdLog` and Recovery Kit (`srx_collab::identity`):** Derives `SrxId` (`BLAKE3`), encodes `SRX-RK1-` Base32+CRC32C seeds, merges causal `IdLog` DAGs (`DeviceRevoke` dominates concurrent `DeviceAdd`; conflicting `RecoveryKeySet` emits `KeyEquivocationDetected`), and rejects `TvKiosk` Vault `0` writer signatures (`TvWriteRejected`).
* **Optional envelope features:** `--features identity-sync` enables `ring`-backed `O(N)` `ChaCha20-Poly1305` multi-recipient wrapping (`MAX_RECIPIENT_STANZAS = 17`). `--features identity-pqc` adds `srx-sandbox-sys/pqc-compsig` for hybrid `X-Wing` (`envelope_ver = 2`), fails closed when `is_pqc_archive_linked()` is false, and enforces `enforce_min_envelope_ver`. Default `srx-collab` keeps `default = []` (`K-INV-15`).
* **Sensitive vaults (`v0.3.0`):** Vault `2` (`SecurityPolicy`) requires a verified `Ed25519` `ApprovalReceipt` (`srx.bio.v1`). Vault `3` (`Secrets`) accepts static BYOK entries only with `<= 300 s` JIT unwrap and a `RecoveryKeySet` rotation checklist. Vault `4` (`HistoryMemory`) uses Merkle chunks, opt-in `vault-history-scrub` (`StreamingSecretScrubber`), and signed `VaultPurgeChunk` tombstones.
* **Stateless federation (`v0.4.0`):** Implements pure-Rust `did:web` checks, `RFC 8628` device-flow checks, and stateless `OIDC/JWKS` (`EdDSA` / `OKP` `Ed25519`) JWT verification with zero new crates. Rejects `alg: none`, IP or loopback `did:web` hosts, expired tokens, and claim mismatches.
* **Blind mailbox and relay routes (`srx-relay`):** `BlindMailboxEnvelope::new_padded` pads payloads to `4 KiB` or `64 KiB` buckets. `seal_identity_sync_push_box` hides `vault_id` and `vault_epoch` inside `EncryptedPushBox` ciphertext (`<= 2,600 B`). Live HTTP routes serve `/api/v1/identity/mailbox/{deposit,drain,status}`, `/api/v1/identity/{recovery/rotate,vault/purge,policy/apply}`, `/api/v1/identity/federation/{bind,list,revoke}`, and `/api/v1/identity/profiles`.

---

## Research Evidence Base

| Paper | Relation | Domain | Normative Grounding in This Spec |
| :--- | :--- | :--- | :--- |
| [`10.1016/j.jpdc.2017.08.003`](https://doi.org/10.1016/j.jpdc.2017.08.003) | `adopt` | [crdt](../research/crdt.md) | Delta-state CRDTs ground compact incremental sync across `DeltaDB` and `srx-collab`. |
| [`10.21437/interspeech.2025-2660`](https://doi.org/10.21437/interspeech.2025-2660) | `validate` | [voice](../research/voice.md) | Triadic multi-party VAP guides multi-speaker `srx-vad` turn-taking evaluation. |
| [`10.1109/vlhcc.2006.9`](https://doi.org/10.1109/vlhcc.2006.9) | `counterpoint` | [voice](../research/voice.md) | Speech-programming friction limits `srx-voice` to high-level commands and intent review. |
| [`10.1109/milcom67113.2026.11820137`](https://doi.org/10.1109/milcom67113.2026.11820137) | `threat` | [transport](../research/transport.md) | Hub key-swapping risks require untrusted `srx-relay` with pinned `NodeID` and `SAS` checks. |
| [`2304.06795`](https://arxiv.org/abs/2304.06795) | `adopt` | [voice](../research/voice.md) | Token-and-Duration Transducers accelerate local `Parakeet` streaming speech decoding. |
| [`2410.00037v2`](https://arxiv.org/abs/2410.00037v2) | `adopt` | [voice](../research/voice.md) | Moshi full-duplex speech-text modeling sets real-time dialogue latency targets. |
| [`2005.08100v1`](https://arxiv.org/abs/2005.08100v1) | `adopt` | [voice](../research/voice.md) | Conformer encoder blocks underpin low-WER local speech recognition workers. |
| [`2612.05869v1`](https://arxiv.org/abs/2612.05869v1) | `counterpoint` | [voice](../research/voice.md) | TurnBench v1 audit requires validating `srx-vad` barge-in on held-out multi-speaker flows. |
| [`1207.5990v1`](https://arxiv.org/abs/1207.5990v1) | `baseline` | [crdt](../research/crdt.md) | Delegates file-tree snapshots to Git commits while reserving CRDTs for live buffers. |
| [`10.1145/3098822.3098842`](https://doi.org/10.1145/3098822.3098842) | `validate` | [transport](../research/transport.md) | Sets QUIC reconnection expectations on `srx-mobile` Wi-Fi to cellular handoffs. |
| [`RFC 9297`](https://www.rfc-editor.org/rfc/rfc9297) | `adopt` | [transport](../research/transport.md) | Supplies HTTP datagram capsules for `srx-relay` WebTransport traversal through proxies. |
| [`2612.15937v1`](https://arxiv.org/abs/2612.15937v1) | `validate` | [transport](../research/transport.md) | Tests `srx-collab` and `srx-mobile` handoffs against delayed path-validation packets. |
| [`2210.13438`](https://arxiv.org/abs/2210.13438) | `baseline` | [voice](../research/voice.md) | Informs low-bandwidth voice transport budgets between `srx-mobile` and `srx-voice`. |
| [`2212.04356v1`](https://arxiv.org/abs/2212.04356v1) | `baseline` | [voice](../research/voice.md) | Keeps quantized Whisper ONNX models as an accuracy baseline beside FastConformer TDT. |
| [`10.1109/tpds.2022.3172570`](https://doi.org/10.1109/tpds.2022.3172570) | `counterpoint` | [crdt](../research/crdt.md) | Identifier growth forces shallow `loro` snapshot compaction in `CrdtStore` below `40 MB` idle RSS. |
| [`10.1109/icassp.2019.8682336`](https://doi.org/10.1109/icassp.2019.8682336) | `adopt` | [voice](../research/voice.md) | Quantized on-device transducer ASR grounds local `srx-speech` workers without cloud audio egress. |
| [`10.1145/3131365.3131368`](https://doi.org/10.1145/3131365.3131368) | `validate` | [transport](../research/transport.md) | QUIC-versus-TCP measurements validate `srx-relay` tests under reordering, loss, and cellular handoffs. |
| [`10.14722/ndss.2017.23160`](https://doi.org/10.14722/ndss.2017.23160) | `baseline` | [transport](../research/transport.md) | WireGuard cryptokey routing sets a minimal tunnel-surface baseline beside `iroh` QUIC and `MLS`. |
| [`2608.23740v2`](https://arxiv.org/abs/2608.23740v2) | `validate` | [crdt](../research/crdt.md) | AgentRoom validates file-claim and status coordination events over `CrdtStore` beyond raw file merge. |
| [`2612.12600v1`](https://arxiv.org/abs/2612.12600v1) | `baseline` | [transport](../research/transport.md) | Benchmarks `srx-relay` TLS 1.3 and `iroh` QUIC handshakes under post-quantum certificate sizes. |
| [`10.1109/tpds.2017.2697382`](https://doi.org/10.1109/tpds.2017.2697382) | `adopt` | [crdt](../research/crdt.md) | Nested JSON CRDT semantics ground `LoroMap`, `LoroList`, and `LoroText` schemas inside `CrdtStore`. |
| [`10.1109/mmsp.2018.8547084`](https://doi.org/10.1109/mmsp.2018.8547084) | `adopt` | [voice](../research/voice.md) | Hybrid DSP/RNN noise suppression informs lightweight pre-`Silero VAD` filtering in `srx-voice`. |
| [`2609.18886v2`](https://arxiv.org/abs/2609.18886v2) | `adopt` | [crdt](../research/crdt.md) | Fluid Notarization anchors compact `CrdtStore` delta identifiers in `AuditStore` without full snapshots. |
| [`2606.16924v3`](https://arxiv.org/abs/2606.16924v3) | `adopt` | [transport](../research/transport.md) | CATS-over-QUIC maps critical steering frames to datagrams beside bulk streams inside `srx-relay`. |
| [`10.1145/2957276.2957310`](https://doi.org/10.1145/2957276.2957310) | `adopt` | [crdt](../research/crdt.md) | YATA intention-preserving sequence CRDT ordering informs `CrdtStore` merges beside Fugue and Eg-walker. |
| [`10.1109/taslp.2021.3129994`](https://doi.org/10.1109/taslp.2021.3129994) | `baseline` | [voice](../research/voice.md) | SoundStream sets a low-bitrate streaming neural codec baseline beside EnCodec for `srx-voice`. |
| [`2605.31569v2`](https://arxiv.org/abs/2605.31569v2) | `adopt` | [crdt](../research/crdt.md) | Datalog CRDT semantics guide differential property tests for composite `Loro` schemas inside `CrdtStore`. |
| [`2608.10741v1`](https://arxiv.org/abs/2608.10741v1) | `adopt` | [transport](../research/transport.md) | MoMQ metadata-driven multipath rules inform `srx-relay` routing over disjoint `iroh` paths. |
| [`2109.10554v2`](https://arxiv.org/abs/2109.10554v2) | `threat` | [crdt](../research/crdt.md) | Bare CRDT convergence fails under Byzantine equivocation; enforce signed hash chains inside `CrdtStore`. |
| [`10.14722/ndss.2019.23362`](https://doi.org/10.14722/ndss.2019.23362) | `threat` | [voice](../research/voice.md) | Black-box hidden voice attacks block using raw `srx-voice` transcripts for privileged approvals. |
| [`2212.02618v2`](https://arxiv.org/abs/2212.02618v2) | `counterpoint` | [crdt](../research/crdt.md) | Rigid CRDT frameworks limit scaling; wrap `loro` behind `CrdtStore` for replaceable compaction and schemas. |
| [`1906.07415v1`](https://arxiv.org/abs/1906.07415v1) | `counterpoint` | [transport](../research/transport.md) | Untuned TCP skews QUIC benchmarks; test `srx-relay` against tuned TCP+TLS and retain TCP fallback. |
| [`2002.03582v1`](https://arxiv.org/abs/2002.03582v1) | `counterpoint` | [voice](../research/voice.md) | Opaque intent failures frustrate voice users; show raw transcripts and explicit resolution errors in `srx-voice`. |
| [`10.1145/3133933`](https://doi.org/10.1145/3133933) | `validate` | [crdt](../research/crdt.md) | Isabelle/HOL network-model proofs validate reorder and drop property tests across `CrdtStore`. |
| [`2612.12013v1`](https://arxiv.org/abs/2612.12013v1) | `validate` | [transport](../research/transport.md) | MoQ conferencing measurements validate jitter-stability tests alongside throughput in `srx-relay` pacing. |
| [`2612.32416v2`](https://arxiv.org/abs/2612.32416v2) | `validate` | [voice](../research/voice.md) | DuplexCUA-Bench validates stop-command obedience and side-talk rejection separately in `srx-voice` and `srx-vad`. |
| [`2608.16357v1`](https://arxiv.org/abs/2608.16357v1) | `adopt` | [crdt](../research/crdt.md) | MELD per-claim status CRDTs preserve contradictions inside `CrdtStore` across network partitions without silent overwrites. |
| [`2611.01989v1`](https://arxiv.org/abs/2611.01989v1) | `baseline` | [transport](../research/transport.md) | Wasm-SIMD QUIC profiling sets the goodput baseline that keeps `srx-relay` termination native on hosts. |
| [`2612.40235v1`](https://arxiv.org/abs/2612.40235v1) | `baseline` | [voice](../research/voice.md) | AAC-BENCH ambient-context drops set the baseline to emit structured `srx-vad` text events for `srx-voice`. |
| [`10.1145/3839478`](https://doi.org/10.1145/3839478) | `adopt` | [crdt](../research/crdt.md) | Lean 4 compositional CRDT combinators keep nested `CrdtStore` schemas convergent without re-proving composites. |
| [`2606.18966v3`](https://arxiv.org/abs/2606.18966v3) | `threat` | [crdt](../research/crdt.md) | Byzantine delta injection requires schema-validated deterministic reconstruction and layered auth in `CrdtStore`. |
| [`2609.06322v1`](https://arxiv.org/abs/2609.06322v1) | `threat` | [transport](../research/transport.md) | Encrypted QUIC flows leak multi-class traffic fingerprints; document `srx-relay` metadata limits and pad envelopes. |
| [`2612.11193v1`](https://arxiv.org/abs/2612.11193v1) | `threat` | [voice](../research/voice.md) | Adversarial perturbations corrupt neural audio codec ASR; require visual confirmation for privileged `srx-voice` intents. |
| [`2602.19231v1`](https://arxiv.org/abs/2602.19231v1) | `counterpoint` | [crdt](../research/crdt.md) | Built-in CRDT merges hide semantic conflicts; surface concurrent conflicts explicitly inside `srx-collab`. |
| [`2612.18118v1`](https://arxiv.org/abs/2612.18118v1) | `counterpoint` | [transport](../research/transport.md) | Post-quantum 0-RTT DoQ cuts latency but adds CPU overhead; profile `iroh` relays on battery hosts. |
| [`2612.38800v1`](https://arxiv.org/abs/2612.38800v1) | `counterpoint` | [voice](../research/voice.md) | ASR verifiers miss word-initial vowels; do not trust round-trip checks alone inside `srx-voice`. |
| [`10.1145/3721473.3722145`](https://doi.org/10.1145/3721473.3722145) | `adopt` | [crdt](../research/crdt.md) | ReDunT derives redundancy relations automatically; inform `CrdtStore` log compaction inside `srx-collab`. |
| [`2612.01665v1`](https://arxiv.org/abs/2612.01665v1) | `validate` | [transport](../research/transport.md) | ODoQ tests validate persistent QUIC upstream links inside `srx-relay` blind proxies under packet loss. |
| [`2612.30293v1`](https://arxiv.org/abs/2612.30293v1) | `validate` | [voice](../research/voice.md) | AICC Bench validates scoring `srx-voice` by complete answer deadline rather than first-audio onset. |
| [`10.1145/3837062.3839548`](https://doi.org/10.1145/3837062.3839548) | `baseline` | [crdt](../research/crdt.md) | Multi-model transaction baselines support relaxed local `srx-collab` edits with checkpoint repair. |
| [`10.14722/madweb.2026.23024`](https://doi.org/10.14722/madweb.2026.23024) | `baseline` | [transport](../research/transport.md) | QuicMitm wild traffic data sets a baseline for direct HTTP/3 privacy audits in `srx-relay`. |
| [`10.52202/087202-0146`](https://doi.org/10.52202/087202-0146) | `baseline` | [voice](../research/voice.md) | WildASR noise and hallucination drops set a confirmation gate baseline for `srx-voice` actions. |
| [`10.1109/asru65441.2025.11434752`](https://doi.org/10.1109/asru65441.2025.11434752) | `adopt` | [voice](../research/voice.md) | Label-delayed codec endpointer training cuts premature `srx-vad` turn cutoffs in `srx-voice`. |
| [`10.1145/3806077.3806691`](https://doi.org/10.1145/3806077.3806691) | `threat` | [crdt](../research/crdt.md) | Concurrent admin revocations roll back permission CRDTs; gate ACL changes behind epoch-finalized logs in `srx-collab`. |
| [`10.1109/taslpro.2026.3682962`](https://doi.org/10.1109/taslpro.2026.3682962) | `threat` | [voice](../research/voice.md) | ASVspoof 5 shows spoofing detectors degrade under neural codecs; block voice-only privileged approvals in `srx-voice`. |
| [`10.5220/0015134300004088`](https://doi.org/10.5220/0015134300004088) | `counterpoint` | [crdt](../research/crdt.md) | Pure op-based CRDT logs add heavy metadata and GC cost; compact with shallow snapshots inside `CrdtStore`. |
| [`10.18653/2026.findings-emnlp.1437`](https://doi.org/10.18653/2026.findings-emnlp.1437) | `counterpoint` | [voice](../research/voice.md) | Voice agents score near chance on multiparty turn timing; require wake triggers in multi-person `srx-voice` rooms. |
| [`10.1145/3777470`](https://doi.org/10.1145/3777470) | `validate` | [crdt](../research/crdt.md) | CrossFS validates CRDT metadata sync throughput and latency gains against centralized file systems for `srx-collab`. |
| [`10.18653/v1/2026.acl-short.4`](https://doi.org/10.18653/v1/2026.acl-short.4) | `validate` | [voice](../research/voice.md) | Full-Duplex-Bench-v2 tests multi-turn voice fluency, correction, memory, and safety under fast and slow pacing. |
| [`10.1109/access.2025.3568925`](https://doi.org/10.1109/access.2025.3568925) | `baseline` | [crdt](../research/crdt.md) | Crust sets a modular Rust CRDT validation and benchmark baseline beside `loro` inside `srx-collab`. |
| [`10.21437/interspeech.2026-1053`](https://doi.org/10.21437/interspeech.2026-1053) | `baseline` | [voice](../research/voice.md) | Next-Turn sets a 320 ms latency accuracy baseline (+25.9%) for `srx-vad` pause detection inside `srx-collab`. |
| [`10.1109/dapps69803.2026.00011`](https://doi.org/10.1109/dapps69803.2026.00011) | `adopt` | [crdt](../research/crdt.md) | `did:crdt` signs per-field CRDT identity deltas with BLAKE3-256 genesis for ledger-free peer key rotation in `srx-collab`. |
| [`10.21437/interspeech.2026-2009`](https://doi.org/10.21437/interspeech.2026-2009) | `adopt` | [voice](../research/voice.md) | QuadVAD runs in 25 KB with 4 ms resolution (0.0014 RTF) to cut barge-in latency inside `srx-vad`. |
| [`10.1007/s00446-025-00499-3`](https://doi.org/10.1007/s00446-025-00499-3) | `threat` | [crdt](../research/crdt.md) | Bare grow-only sets lack Byzantine safety; authenticate append-only event sets against equivocation in `srx-collab`. |
| [`10.21437/interspeech.2026-3207`](https://doi.org/10.21437/interspeech.2026-3207) | `threat` | [voice](../research/voice.md) | AGENT hits up to 99.62% ASR against SASV pipelines; require hardware or token confirmation beyond voice checks in `srx-voice`. |
| [`10.1007/s41019-026-00377-3`](https://doi.org/10.1007/s41019-026-00377-3) | `counterpoint` | [crdt](../research/crdt.md) | CRDT sync adds over 90% latency vs ACC on intermittent links; use compact delta packs for offline SQLite in `srx-collab`. |
| [`10.3390/technologies13120591`](https://doi.org/10.3390/technologies13120591) | `counterpoint` | [voice](../research/voice.md) | Pause heuristics trade interruptions for delay; expose tunable hold thresholds and push-to-talk modes in `srx-vad`. |
| [`10.1145/3822455.3830305`](https://doi.org/10.1145/3822455.3830305) | `validate` | [crdt](../research/crdt.md) | Schema-derived CRDT runtimes reconcile offline edits cleanly; derive typed merge logic from shared schemas in `srx-collab`. |
| [`10.18653/2026.emnlp-main.2349`](https://doi.org/10.18653/2026.emnlp-main.2349) | `validate` | [voice](../research/voice.md) | Voice models drop below 10% TP under real-time interruption limits; benchmark timed barge-in alerts in `srx-voice`. |
| [`10.1145/3798269`](https://doi.org/10.1145/3798269) | `baseline` | [crdt](../research/crdt.md) | Frashokereti proves non-abort convergence for ORDTs under static order; bound state invariants above `loro` in `srx-collab`. |
| [`10.1109/icassp55912.2026.11463576`](https://doi.org/10.1109/icassp55912.2026.11463576) | `baseline` | [voice](../research/voice.md) | Full-Duplex-Bench v1.5 tests four overlap classes; record stop latency and addressee accuracy in `srx-voice` baselines. |
| [`10.1186/s13677-025-00829-7`](https://doi.org/10.1186/s13677-025-00829-7) | `threat` | [crdt](../research/crdt.md) | Matrix mapping flags federated sync bottlenecks and E2EE risks; bound fanout and replay state in `srx-collab`. |
| [`10.1145/3806096.3844842`](https://doi.org/10.1145/3806096.3844842) | `threat` | [voice](../research/voice.md) | PAHI flags mid-session voice spoof and injection risks; require device-bound approval for key actions in `srx-voice`. |
| [`10.1145/3709675`](https://doi.org/10.1145/3709675) | `counterpoint` | [crdt](../research/crdt.md) | Opaque CRDT blobs block SQL query optimizers; keep relational metadata queryable in SQLite beside `loro` blobs. |
| [`10.21437/interspeech.2026-3181`](https://doi.org/10.21437/interspeech.2026-3181) | `counterpoint` | [voice](../research/voice.md) | E2E full-duplex hidden states leak speaker identity; prefer local cascaded ASR-text-TTS boundaries in `srx-voice`. |
| [`10.1145/3721473.3722141`](https://doi.org/10.1145/3721473.3722141) | `adopt` | [crdt](../research/crdt.md) | Compositional DAG CRDTs keep acyclic convergence without coordinators; sync task graphs via `srx-collab`. |
| [`10.1145/3839522`](https://doi.org/10.1145/3839522) | `validate` | [crdt](../research/crdt.md) | PRDTs model consensus protocols with automated safety proofs; validate agreement invariants in `srx-collab`. |
| [`10.1109/ipdps65963.2026.00095`](https://doi.org/10.1109/ipdps65963.2026.00095) | `baseline` | [crdt](../research/crdt.md) | EdgeWeaver declarative objects reach 9-nines availability (+31% productivity); compare beside `loro` in `srx-collab`. |
| [`10.1016/j.jpdc.2026.105404`](https://doi.org/10.1016/j.jpdc.2026.105404) | `threat` | [crdt](../research/crdt.md) | Classical BFT faces quadratic overhead and adaptive adversaries; keep `srx-collab` CRDT state separate from revocation logs. |
| [`10.1145/3721473.3722142`](https://doi.org/10.1145/3721473.3722142) | `counterpoint` | [crdt](../research/crdt.md) | Open Byzantine CRDT validation needs full causal logs or proofs; keep `srx-collab` rooms allowlisted. |
| [`10.1145/3832783.3837482`](https://doi.org/10.1145/3832783.3837482) | `adopt` | [crdt](../research/crdt.md) | Change propagation computes selective undo/redo cleanly; revert single agent edits without full rollback in `srx-collab`. |
| [`10.1145/3815789.3827958`](https://doi.org/10.1145/3815789.3827958) | `validate` | [crdt](../research/crdt.md) | CAV data structures trim state transfer cost under recovery; validate compact snapshot sync in `srx-collab`. |
| [`10.1145/3747528`](https://doi.org/10.1145/3747528) | `baseline` | [crdt](../research/crdt.md) | Weak simulations prove state-based and op-based CRDT equivalence; define representation-independent `srx-collab` traits. |
| [`10.1145/3856378`](https://doi.org/10.1145/3856378) | `threat` | [crdt](../research/crdt.md) | DAG tie-breakers and latency skew enable order manipulation; audit `srx-collab` causal DAG merge priority. |
| [`10.3390/ijgi15070302`](https://doi.org/10.3390/ijgi15070302) | `counterpoint` | [crdt](../research/crdt.md) | Flat text CRDTs break 2D topology invariants; add post-merge domain invariant checks in `srx-collab` canvas. |
| [`10.1145/3721473.3722144`](https://doi.org/10.1145/3721473.3722144) | `adopt` | [crdt](../research/crdt.md) | P2P CRDT state merge removes central lock bottlenecks; keep `srx-relay` limited to discovery and relay fallback. |
| [`10.1145/3832138`](https://doi.org/10.1145/3832138) | `validate` | [crdt](../research/crdt.md) | SemantiX AppGraphs catch visibility mismatches; verify `srx-collab` compositions before store swaps. |
| [`10.1016/j.iot.2026.101960`](https://doi.org/10.1016/j.iot.2026.101960) | `baseline` | [crdt](../research/crdt.md) | Zenoh unifies pub/sub, query, and storage primitives; baseline `srx-collab` sync semantics against it. |
| [`10.3390/automation7060194`](https://doi.org/10.3390/automation7060194) | `threat` | [crdt](../research/crdt.md) | BCR-ZT counters Byzantine edge peers; anchor `srx-collab` auth deltas to signed audit checkpoints. |
| [`10.5381/jot.2026.25.3.a27`](https://doi.org/10.5381/jot.2026.25.3.a27) | `counterpoint` | [crdt](../research/crdt.md) | Pure sync or async tools fail hybrid teams; support explicit live-to-offline `srx-collab` handoffs. |
| [`10.4236/ojapps.2026.1611253`](https://doi.org/10.4236/ojapps.2026.1611253) | `adopt` | [crdt](../research/crdt.md) | AIMD delta-CRDT batching tracks acks and timeouts; tune `srx-collab` batch sizes on intermittent links. |
